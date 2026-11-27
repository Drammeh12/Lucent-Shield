// The platform admin's view of the whole installation (LUCENT_ADMIN_EMAIL only).
import { SOVEREIGN, outbound } from "../sovereign.ts";
import { store, publicUser } from "../store.ts";
import { isAdminUser, ADMIN_EMAIL } from "../access.ts";
import { json, readBody } from "../http.ts";
import { entitlement, quote, editionInfo, editions } from "../plans.ts";
import { activeSessions } from "../sessions.ts";
import { verify } from "../ledger.ts";
import { keyStatus, rotate } from "../oidc.ts";
import { connectionStatus } from "../bashcloud.ts";
import { jsonBackups } from "../db.ts";
import { VERSION } from "../../engine.ts";
import { audit, type Ctx } from "./ctx.ts";
import { noteBashCloud } from "./assets.ts";
import { SIGNUPS_OPEN } from "./auth.ts";

const STARTED = Date.now();

async function overview() {
  const assets = store.list();
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byKind: Record<string, number> = { repo: 0, web: 0, artifact: 0 };
  const byShield: Record<string, number> = { secure: 0, at_risk: 0, exposed: 0, scanning: 0, new: 0 };
  for (const a of assets) {
    byKind[a.kind] = (byKind[a.kind] ?? 0) + 1;
    byShield[a.shield] = (byShield[a.shield] ?? 0) + 1;
    for (const k of Object.keys(sev) as (keyof typeof sev)[]) sev[k] += a.counts?.[k] ?? 0;
  }
  const logins = store.listLogins(100);
  const users = store.listUsers();
  const orgs = store.listOrgs();
  const dayAgo = Date.now() - 86_400_000;
  const mem = process.memoryUsage();
  const ledger = verify();
  const bc = await connectionStatus();
  const orgName = new Map(orgs.map((o) => [o.id, o.name]));
  return {
    totals: {
      users: users.length,
      orgs: orgs.length,
      assets: assets.length, byKind, byShield, severity: sev,
      scans: store.scanCount(),
      monitored: assets.filter((a) => a.monitor).length,
      webUnverified: assets.filter((a) => a.kind === "web" && !a.verified).length,
      failedLogins24h: logins.filter((l) => !l.ok && new Date(l.at).getTime() > dayAgo).length,
    },
    verifyRequests: assets.filter((a) => a.kind === "web" && !a.verified && a.verifyRequest?.status === "pending")
      .map((a) => ({ id: a.id, name: a.name, target: a.target, org: orgName.get(a.orgId ?? "") ?? null, owner: users.find((u) => u.id === a.ownerId)?.email ?? null, ...a.verifyRequest })),
    users: users.map((u) => ({ ...publicUser(u), admin: isAdminUser(u), orgs: store.orgsFor(u.id).length, bashCloud: store.identitiesOf(u.id).some((i) => i.provider === "bashcloud") })),
    orgs: orgs.map((o) => {
      const e = entitlement(o, false);
      return { id: o.id, name: o.name, kind: o.kind, members: store.members(o.id).length, assets: assets.filter((a) => a.orgId === o.id).length, planName: e.name, planCode: e.code, planEnds: e.endsAt, trial: o.trial ?? null, bashCloud: e.bashCloud, createdAt: o.createdAt };
    }),
    editions: editions().filter((e) => e.ngn !== null || ["enterprise", "sovereign", "mssp"].includes(e.code)).map((e) => ({ code: e.code, name: e.name, priced: e.ngn !== null })),
    assets: assets.map(({ findings, verifyToken, verifyRequest, ...a }) => ({ ...a, org: orgName.get(a.orgId ?? "") ?? null, owner: users.find((u) => u.id === a.ownerId)?.email ?? null })),
    authorizations: store.listAuthorizations(200),
    logins,
    alerts: store.listAlerts(undefined, 50),
    ledger: { ok: ledger.ok, entries: ledger.entries, checkpoints: ledger.checkpoints, problem: ledger.problem },
    bashcloud: { state: bc.connected ? "connected" : bc.configured ? "error" : "not-configured", url: bc.url, keySource: bc.keySource, lastError: bc.lastError, lastEventAt: bc.lastEventAt, lastSsoAt: bc.lastSsoAt, recentEvents: bc.recentEvents },
    system: {
      version: VERSION, node: process.version,
      uptimeSec: Math.round((Date.now() - STARTED) / 1000),
      memoryMb: Math.round(mem.rss / 1e6),
      activeSessions: activeSessions(),
      database: "SQLite (lucent.db in the data directory)",
      jsonBackups: jsonBackups(),
      settings: {
        signupsOpen: SIGNUPS_OPEN,
        adminEmail: !!ADMIN_EMAIL,
        httpsCookies: process.env.LUCENT_PUBLIC_URL?.startsWith("https://") || process.env.TRUST_PROXY === "1",
        githubToken: !!process.env.LUCENT_GITHUB_TOKEN,
        alertWebhook: !!process.env.LUCENT_ALERT_WEBHOOK,
        internalTargetsAllowed: process.env.LUCENT_ALLOW_INTERNAL === "1",
        ledgerKeyFromEnv: !!process.env.LUCENT_LEDGER_KEY,
        signingKeyFromEnv: !!process.env.LUCENT_SIGNING_KEY,
        sovereign: SOVEREIGN,
      },
      outbound: outbound(),
    },
  };
}

export async function adminRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, user, admin } = ctx;
  if (!path.startsWith("/api/admin/")) return false;
  if (!admin) { json(res, 403, { error: "Admins only." }); return true; }

  // The key clouds use to check Lucent Shield's tokens: see it, and replace it.
  if (path === "/api/admin/oidc" && method === "GET") { json(res, 200, keyStatus()); return true; }
  if (path === "/api/admin/oidc/rotate" && method === "POST") {
    const body = await readBody(req);
    const atOnce = body.atOnce === true;
    let status;
    try { status = rotate(atOnce); } catch (e: any) { json(res, e.status ?? 500, { error: e.message }); return true; }
    const detail = { atOnce, current: status.current.kid, next: status.next?.kid ?? null, activeAt: status.next?.activeAt ?? null };
    audit(ctx, "oidc.key-rotated", status.issuer ?? "signing key", detail, null);
    json(res, 200, status);
    return true;
  }

  // Ownership reviewed by a person: approve or decline a request.
  const vr = path.match(/^\/api\/admin\/verify\/([0-9a-f-]{36})$/);
  if (vr && method === "POST") {
    const a = store.get(vr[1]);
    if (!a || a.kind !== "web" || !a.verifyRequest) { json(res, 404, { error: "No request for that asset." }); return true; }
    const body = await readBody(req);
    const approve = body.approve === true;
    const reason = String(body.reason ?? "").trim().slice(0, 300);
    store.reviewVerifyRequest(a.id, approve, reason, user.email);
    if (a.orgId) {
      if (approve) { const v = store.get(a.id); if (v) await noteBashCloud(a.orgId, v); }
      store.addEvent({ orgId: a.orgId, assetId: a.id, assetName: a.name, type: approve ? "verified" : "added", text: approve ? `Ownership of ${a.name} confirmed by the Lucent Shield team` : `Ownership of ${a.name} could not be confirmed${reason ? `: ${reason}` : ""}` });
    }
    store.logAuthorization({ orgId: a.orgId, assetId: a.id, name: a.name, kind: a.kind, target: a.target, ip: ctx.ip, userId: user.id, email: user.email, reference: approve ? "Ownership approved on manual review" : "Ownership declined on manual review" });
    audit(ctx, approve ? "ownership.approved" : "ownership.declined", a.target, { asset: a.id, reason }, a.orgId);
    json(res, 200, { ok: true });
    return true;
  }
  if (path === "/api/admin/overview" && method === "GET") { json(res, 200, await overview()); return true; }

  // Until online payment is on: after a customer pays, the admin sets their plan here.
  // The amount is worked out by the server (Bash Cloud discount included) and recorded.
  if (path === "/api/admin/plan" && method === "POST") {
    const body = await readBody(req);
    const org = store.org(String(body.orgId ?? ""));
    if (!org) { json(res, 404, { error: "No such organisation." }); return true; }
    const code = String(body.plan ?? "");
    const cycle = body.cycle === "annual" ? "annual" : "monthly";
    const periods = Math.floor(Number(body.periods ?? 1));
    let detail: Record<string, unknown>;
    if (code === "community") {
      store.updateOrg(org.id, (o) => { delete o.plan; });
      detail = { edition: "community" };
    } else {
      const ed = editionInfo(code);
      if (!ed || !(periods >= 1 && periods <= 24)) { json(res, 400, { error: "Choose an edition and 1 to 24 periods." }); return true; }
      const price = quote(org, code, cycle);
      const days = (cycle === "annual" ? 365 : 30) * periods;
      // More time on the same edition adds on; a different edition starts today.
      const from = org.plan?.edition === ed.code ? Math.max(Date.now(), Date.parse(org.plan.paidUntil)) : Date.now();
      store.updateOrg(org.id, (o) => { o.plan = { edition: ed.code as any, cycle, paidUntil: new Date(from + days * 86_400_000).toISOString(), amount: price ? { ngn: price.ngn * periods, usd: Math.round(price.usd * periods * 100) / 100 } : undefined }; });
      detail = { edition: ed.code, cycle, periods, charged: price ? { ngn: price.ngn * periods, usd: price.usd * periods, discount: price.discount } : "by contract" };
    }
    store.logAuthorization({ orgId: org.id, assetId: "-", name: "Plan change", kind: "plan", target: org.name, ip: ctx.ip, userId: user.id, email: user.email, reference: JSON.stringify(detail) });
    audit(ctx, "plan.changed", org.name, detail, org.id);
    json(res, 200, { ok: true });
    return true;
  }
  if (path === "/api/admin/audit.json" && method === "GET") {
    json(res, 200, store.listAuthorizations(), { "Content-Disposition": `attachment; filename="lucent-authorizations-${new Date().toISOString().slice(0, 10)}.json"` });
    return true;
  }
  json(res, 404, { error: "not found" });
  return true;
}
