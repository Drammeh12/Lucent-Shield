// Lucent Shield Guard: blocking for apps hosted anywhere (Vercel, Railway, their own servers).
// The guard file in the app (sdk/node/lucent-guard.mjs) spots the attack and refuses it; this
// counts the attacks per visitor across every copy of the app and keeps the lock-out list:
// the first and second attack get a warning, the third within a day locks that browser,
// session and phone on its network out. Visitors are known only by one-way fingerprints made
// with the app's key: never what they typed, never a bare network address as a block.
import type { IncomingMessage, ServerResponse } from "node:http";
import { createHash } from "node:crypto";
import { db } from "../db.ts";
import { store, type Asset } from "../store.ts";
import { json, readBody, limiter } from "../http.ts";
import { entitlement, monitorActive } from "../plans.ts";
import { isAdminUser } from "../access.ts";
import { record } from "../ledger.ts";
import { fromGuard } from "../live.ts";
import { audit, need, sees, type Ctx } from "./ctx.ts";

export const GUARD_STRIKES = 3;
const WINDOW_MS = 24 * 60 * 60_000;
const WATCH_MS = 7 * 24 * 60 * 60_000;
const WATCH_ID = /^[a-f0-9]{32}$/;
const ID = /^(dev|ses|sig):[a-f0-9]{32}$/;
const hash = (k: string) => createHash("sha256").update(k).digest("hex");
const perApp = limiter(3000, 60_000);

function appFromKey(req: IncomingMessage): { asset: Asset; orgId: string } | { error: number; message: string } {
  const key = String(req.headers.authorization ?? "").replace(/^Bearer\s+/i, "").trim();
  const row = /^lsk_[A-Za-z0-9_-]{43}$/.test(key) ? (db.prepare("SELECT asset_id, org_id FROM app_keys WHERE key_hash = ?").get(hash(key)) as { asset_id: string; org_id: string } | undefined) : undefined;
  if (!row) return { error: 401, message: "Unknown app key. Make a new one in Lucent Shield." };
  const asset = store.get(row.asset_id), org = store.org(row.org_id);
  if (!asset || !org) return { error: 401, message: "This app was removed from Lucent Shield." };
  if (!monitorActive(entitlement(org, !!asset.ownerId && isAdminUser(store.user(asset.ownerId))))) return { error: 402, message: "This organisation's trial or plan has ended: the guard keeps blocking attacks on its own, but lock-outs are not shared." };
  return { asset, orgId: org.id };
}

const what = (id: string) => (id.startsWith("dev:") ? "Browser" : id.startsWith("ses:") ? "Logged-in session" : "Phone on its network");
const clip = (s: unknown, n: number) => String(s ?? "").replace(/[\u0000-\u001f]/g, " ").slice(0, n);

export async function guardPublicRoutes(req: IncomingMessage, res: ServerResponse, path: string, method: string): Promise<boolean> {
  if (path !== "/api/v1/guard/strike" && path !== "/api/v1/guard/bans") return false;
  const app = appFromKey(req);
  if ("error" in app) { json(res, app.error, { error: app.message }); return true; }
  if (!perApp(app.asset.id)) { json(res, 429, { error: "Too many reports. The guard keeps blocking on its own." }); return true; }
  const now = Date.now();
  if (path === "/api/v1/guard/bans" && method === "GET") {
    const rows = db.prepare("SELECT id, until, reason FROM guard_bans WHERE asset_id = ? AND (until IS NULL OR until > ?)").all(app.asset.id, now) as { id: string; until: number | null; reason: string }[];
    json(res, 200, { bans: rows.map((r) => ({ id: r.id, until: r.until === null ? null : new Date(r.until).toISOString(), ...(r.reason === "stolen-session" ? { reason: "stolen-session" } : {}) })), at: new Date(now).toISOString() });
    return true;
  }
  if (path === "/api/v1/guard/strike" && method === "POST") {
    let b: any;
    try { b = await readBody(req, 16 * 1024); } catch { json(res, 413, { error: "Too large." }); return true; }
    const ids = [...new Set((Array.isArray(b?.ids) ? b.ids : []).map(String).filter((x: string) => ID.test(x)))].slice(0, 8) as string[];
    if (!ids.length) { json(res, 400, { error: "No visitor fingerprints." }); return true; }
    const asset = app.asset;
    // A signed-in session used from a second device: that session (and only it) is ended for good.
    // The person is not an attacker and is not counted as one; they simply sign in again.
    if (b?.kind === "stolen-session") {
      const sessions = ids.filter((x) => x.startsWith("ses:"));
      if (!sessions.length) { json(res, 400, { error: "No session fingerprint." }); return true; }
      for (const id of sessions) db.prepare("INSERT INTO guard_bans (asset_id, id, until, at, reason) VALUES (?, ?, NULL, ?, 'stolen-session') ON CONFLICT(asset_id, id) DO UPDATE SET until = NULL, at = excluded.at, reason = 'stolen-session'").run(asset.id, id, now);
      const rule = clip(b?.rule, 120) || "A signed-in session was used from a second device";
      db.prepare("INSERT INTO guard_events (asset_id, at, kind, rule, path, method, ip, strike, locked) VALUES (?, ?, 'stolen-session', ?, ?, ?, ?, 0, 1)")
        .run(asset.id, new Date(now).toISOString(), rule, clip(b?.path, 200), clip(b?.method, 10), clip(b?.ip, 64));
      record({ action: "guard.session-ended", orgId: app.orgId, target: asset.target, detail: { asset: asset.id, sessions: sessions.length } });
      if (asset.orgId) store.addAlert({ orgId: asset.orgId, assetId: asset.id, assetName: asset.name, type: "new-issues", message: `Lucent Shield: a signed-in session on "${asset.name}" was used from a second device, which usually means it was stolen. That session was ended; the real person only needs to sign in again.` });
      json(res, 200, { locked: true, ended: sessions.length });
      return true;
    }
    let n = 0;
    const tx = db.prepare("INSERT INTO guard_strikes (asset_id, id, at) VALUES (?, ?, ?)");
    for (const id of ids) {
      tx.run(asset.id, id, now);
      const c = (db.prepare("SELECT COUNT(*) AS c FROM guard_strikes WHERE asset_id = ? AND id = ? AND at > ?").get(asset.id, id, now - WINDOW_MS) as { c: number }).c;
      n = Math.max(n, c);
    }
    if (Math.random() < 0.02) { db.prepare("DELETE FROM guard_strikes WHERE at < ?").run(now - WINDOW_MS); db.prepare("DELETE FROM guard_watch WHERE until < ?").run(now); }
    // Locked out of another app this week: no first warning here, straight to the final one.
    const watch = WATCH_ID.test(String(b?.watch ?? "")) ? String(b.watch) : null;
    const watched = !!watch && !!db.prepare("SELECT 1 FROM guard_watch WHERE watch = ? AND until > ?").get(watch, now);
    if (watched) n += GUARD_STRIKES - 2;
    // Attack tools and traps: locked out at once.
    const locked = n >= GUARD_STRIKES || b?.instant === true;
    if (locked) {
      // Everything this attacker was seen as in the last day (the same browser earlier on another
      // network, an earlier session) is locked too, not only what this last request carried.
      const ph = ids.map(() => "?").join(",");
      const linked = (db.prepare(`SELECT DISTINCT id FROM guard_strikes WHERE asset_id = ? AND at IN (SELECT at FROM guard_strikes WHERE asset_id = ? AND id IN (${ph}) AND at > ?)`).all(asset.id, asset.id, ...ids, now - WINDOW_MS) as { id: string }[]).map((r) => r.id);
      for (const id of new Set([...ids, ...linked])) {
        db.prepare("INSERT INTO guard_bans (asset_id, id, until, at) VALUES (?, ?, ?, ?) ON CONFLICT(asset_id, id) DO UPDATE SET until = excluded.until, at = excluded.at").run(asset.id, id, null, now); // permanent for every identity, until the owner reinstates them
        db.prepare("DELETE FROM guard_strikes WHERE asset_id = ? AND id = ?").run(asset.id, id);
      }
      if (watch) db.prepare("INSERT INTO guard_watch (watch, until) VALUES (?, ?) ON CONFLICT(watch) DO UPDATE SET until = excluded.until").run(watch, now + WATCH_MS);
      record({ action: "guard.locked-out", orgId: app.orgId, target: asset.target, detail: { asset: asset.id, rule: clip(b?.rule, 120) } });
    }
    db.prepare("INSERT INTO guard_events (asset_id, at, kind, rule, path, method, ip, strike, locked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(asset.id, new Date(now).toISOString(), clip(b?.kind, 20) || "attack", clip(b?.rule, 120), clip(b?.path, 200), clip(b?.method, 10), clip(b?.ip, 64), Math.min(n, GUARD_STRIKES), locked ? 1 : 0);
    await fromGuard(asset, { locked, rule: clip(b?.rule, 120), path: clip(b?.path, 200) }).catch(() => {});
    json(res, 200, { strike: Math.min(n, GUARD_STRIKES), of: GUARD_STRIKES, locked });
    return true;
  }
  json(res, 405, { error: "Method not allowed." });
  return true;
}

/** For the app's owner: who is locked out, recent attacks, and lifting a lock-out. */
export async function guardRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org } = ctx;
  const m = path.match(/^\/api\/v1\/assets\/([0-9a-f-]{36})\/guard(\/unblock)?$/);
  if (!m) return false;
  const asset = store.get(m[1]);
  if (!asset || asset.orgId !== org.id || !sees(ctx, asset.id)) { json(res, 404, { error: "Not found." }); return true; }
  const now = Date.now();
  if (!m[2] && method === "GET") {
    const bans = db.prepare("SELECT id, until, at, reason FROM guard_bans WHERE asset_id = ? AND (until IS NULL OR until > ?) ORDER BY at DESC LIMIT 200").all(asset.id, now) as any[];
    const events = db.prepare("SELECT at, kind, rule, path, method, ip, strike, locked FROM guard_events WHERE asset_id = ? ORDER BY at DESC LIMIT 50").all(asset.id) as any[];
    const day = new Date(now - 86_400_000).toISOString();
    const count = (db.prepare("SELECT COUNT(*) AS c FROM guard_events WHERE asset_id = ? AND at > ?").get(asset.id, day) as { c: number }).c;
    json(res, 200, { blocked: bans.map((b) => ({ id: b.id, what: b.reason === "stolen-session" ? "Signed-in session, ended: used from a second device" : what(b.id), until: b.until === null ? null : new Date(b.until).toISOString(), since: new Date(b.at).toISOString() })), recent: events.map((e) => ({ ...e, locked: !!e.locked })), blocked24h: count });
    return true;
  }
  if (m[2] && method === "POST") {
    if (!need(ctx, "assets.write")) return true;
    const b = await readBody(req) as any;
    const id = String(b?.id ?? "");
    if (!ID.test(id)) { json(res, 400, { error: "Which block?" }); return true; }
    // Reinstating a person lifts everything banned in the same incident (their browser, sessions
    // and connection signature were banned together), so they are fully let back in.
    const ban = db.prepare("SELECT at FROM guard_bans WHERE asset_id = ? AND id = ?").get(asset.id, id) as { at: number } | undefined;
    const linked = ban ? (db.prepare("SELECT id FROM guard_bans WHERE asset_id = ? AND at = ?").all(asset.id, ban.at) as { id: string }[]).map((x) => x.id) : [id];
    let lifted = 0;
    for (const x of linked) {
      lifted += Number(db.prepare("DELETE FROM guard_bans WHERE asset_id = ? AND id = ?").run(asset.id, x).changes);
      db.prepare("DELETE FROM guard_strikes WHERE asset_id = ? AND id = ?").run(asset.id, x);
    }
    const r = { changes: lifted };
    audit(ctx, "guard.unblocked", asset.target, { asset: asset.id, what: what(id) });
    json(res, 200, { ok: true, lifted: Number(r.changes) > 0 });
    return true;
  }
  json(res, 405, { error: "Method not allowed." });
  return true;
}
