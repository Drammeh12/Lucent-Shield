// The account lock-out from Bash Cloud's shield.
//
// When someone attacks Lucent Shield (hosted on Bash Cloud) again after two warnings,
// Bash Cloud locks their browser out and sends this app one message, over its private
// channel, with the attacker's session cookie and this app's own key
// (BASHCLOUD_SHIELD_KEY). Lucent Shield then switches that account off, so signing in
// from another browser or phone does not get them back in. An admin can switch it back
// on from the admin page. Admin accounts are never locked this way.
import { timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { store } from "./store.ts";
import { sessionOf, endSessionsOf } from "./sessions.ts";
import { isAdminUser } from "./access.ts";
import { record } from "./ledger.ts";

export const LOCKOUT_PATH = "/.well-known/bash-cloud/lockout";
export const LOCK_REASON = "Locked out by Lucent Shield: attacked this site again after two warnings";

function keyOk(req: IncomingMessage): boolean {
  const want = (process.env.BASHCLOUD_SHIELD_KEY ?? "").trim();
  const got = String(req.headers["x-bashcloud-shield-key"] ?? "");
  if (!want || got.length !== want.length) return false;
  return timingSafeEqual(Buffer.from(got), Buffer.from(want));
}

export function lockoutRoute(req: IncomingMessage, res: ServerResponse): void {
  const send = (status: number, body: unknown) => { res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" }); res.end(JSON.stringify(body)); };
  // Only Bash Cloud knows the key; to anyone else this address does not exist.
  if (req.method !== "POST" || !keyOk(req)) return send(404, { error: "not found" });
  req.resume();
  const s = sessionOf(req);
  if (!s) return send(200, { locked: false, reason: "no signed-in account on that request" });
  if (isAdminUser(s.user)) return send(200, { locked: false, reason: "admin accounts are never locked" });
  if (!s.user.disabled) {
    store.setDisabled(s.user.id, { by: "Lucent Shield", reason: LOCK_REASON });
    store.logLogin({ ip: "bash-cloud", email: s.user.email, event: "locked-by-shield", ok: true });
    record({ action: "account.locked-by-shield", target: s.user.email, detail: { user: s.user.id } });
  }
  endSessionsOf(s.user.id);
  console.log(`shield: locked account ${s.user.email} after two warnings`);
  send(200, { locked: true });
}
