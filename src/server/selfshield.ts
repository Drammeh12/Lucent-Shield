// Lucent Shield guarding its own front door. An attacker probing Lucent Shield's
// own login or sign-up (SQL injection, script injection and the like) gets the
// same treatment Lucent Shield gives the apps it protects: a warning, a final
// warning, then that browser and network locked out, and every attempt logged.
//
// Scope is deliberately narrow: only the pages reachable WITHOUT logging in
// (login, sign-up, single sign-on, password steps). The dashboard itself is a
// security tool whose own data legitimately contains attack strings (scan
// targets, findings), so it is never inspected here.
import type { IncomingMessage, ServerResponse } from "node:http";
import { LucentGuard, message as guardMessage } from "../../sdk/node/lucent-guard.mjs";
import { readText, clientIp } from "./http.ts";
import { store } from "./store.ts";
import { record } from "./ledger.ts";

const GUARDED = new Set(["/api/login", "/api/signup", "/api/login/code", "/api/login/passkey", "/api/v1/sso/bashcloud"]);

// Offline block mode: self-contained warn/warn/lock in memory, no network.
const guard = new LucentGuard({ enabled: true });

/** Returns true when it has handled (blocked) the request. */
export async function selfShield(req: IncomingMessage, res: ServerResponse, path: string, method: string): Promise<boolean> {
  if (method !== "POST" || !GUARDED.has(path)) return false;
  const h = (n: string) => String(req.headers[n] ?? "").slice(0, 400);
  let body = "";
  try { body = await readText(req, 256 * 1024); } catch { return false; }
  const ip = clientIp(req);
  const decision = await guard.decide({
    method, path, query: "", ip, h,
    cookie: h("cookie"), authorization: h("authorization"),
    body, contentType: h("content-type"), req,
  }) as unknown as { who: { dev: string | null; ids: string[] }; refuse: { status: number; verdict: Record<string, unknown> } | null };
  const { refuse, who } = decision;
  if (!refuse) return false;
  // Only once an attack is seen do we mark the browser, so a refreshed page keeps its
  // place in the count. Clean logins set no cookie (nothing to track, no banner needed).
  if (!who.dev) { const prev = res.getHeader("Set-Cookie"); res.setHeader("Set-Cookie", [...(Array.isArray(prev) ? prev : prev ? [String(prev)] : []), guard.markCookie(true)]); }
  const v = refuse.verdict as { rule?: string; kind?: string; locked?: boolean; strike?: number; of?: number };
  if (v.rule || v.kind) {
    store.logLogin({ ip, email: "", event: "attack", ok: false });
    record({ action: "self.attack-blocked", detail: { path, rule: String(v.rule ?? v.kind ?? "attack").slice(0, 120), locked: !!v.locked } });
  }
  res.writeHead(refuse.status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify({ error: guardMessage(v), blockedBy: "Lucent Shield", ...(v.strike && !v.locked ? { warning: v.strike, of: v.of } : {}), ...(v.locked ? { locked: true } : {}) }));
  return true;
}
