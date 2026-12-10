// Lucent Shield web app: serves the dashboard and the API.
//
// The server is split by job: auth (accounts, sign-in, Bash Cloud single
// sign-on), assets (scanning and monitoring), orgs (members and roles), ledger
// (the Trust Ledger), integrations (Bash Cloud events and connection states)
// and admin (the platform admin's view). This file only wires them together.
// Start:  npm run web      then open http://localhost:4600

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { IMPORTED, getMeta, setMeta } from "./db.ts";
import { store } from "./store.ts";
import { record, list as ledgerList } from "./ledger.ts";
import { ADMIN_EMAIL, isAdminUser } from "./access.ts";
import { startMonitor } from "./monitor.ts";
import { lockoutRoute, LOCKOUT_PATH } from "./lockout.ts";
import { selfShield } from "./selfshield.ts";
import { startExternalTrial } from "./plans.ts";
import { syncScan } from "./findings.ts";
import { findingRoutes } from "./routes/findings.ts";
import { incidentRoutes } from "./routes/incidents.ts";
import { healerRoutes, signingKeyBody } from "./routes/healer.ts";
import { complianceRoutes } from "./routes/compliance.ts";
import { departmentRoutes } from "./routes/departments.ts";
import { cloudRoutes } from "./routes/cloud.ts";
import { overviewRoutes } from "./routes/overview.ts";
import { sdkRoutes, sdkPublicRoutes } from "./routes/sdk.ts";
import { guardRoutes, guardPublicRoutes } from "./routes/guard.ts";
import { billingRoutes, billingPublicRoutes } from "./routes/billing.ts";
import { agentRoutes, agentPublicRoutes } from "./routes/agents.ts";
import { scopeFor } from "./departments.ts";
import { SOVEREIGN } from "./sovereign.ts";
import { discovery, jwks } from "./oidc.ts";
import { incidentHooks } from "./detective.ts";
import { suggest } from "./healer.ts";
import { json, clientIp, sameSite, HTTPS, CSP } from "./http.ts";
import { sessionOf, activeOrg } from "./sessions.ts";
import { VERSION } from "../engine.ts";
import { publicRoutes, accountRoutes, REQUIRE_2FA, SIGNUPS_OPEN, secured } from "./routes/auth.ts";
import { assetRoutes } from "./routes/assets.ts";
import { orgRoutes } from "./routes/orgs.ts";
import { ledgerRoutes } from "./routes/ledger.ts";
import { adminRoutes } from "./routes/admin.ts";
import { integrationRoutes, integrationPublicRoutes } from "./routes/integrations.ts";
import type { Ctx } from "./routes/ctx.ts";

const UI_DIR = fileURLToPath(new URL("../ui/", import.meta.url));
const PORT = Number(process.env.PORT) || 4600;

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".webp": "image/webp",
};

// Public pages reachable without logging in. /sso/bashcloud is the app itself,
// which reads the signed message from the address and signs the person in.
const PAGES: Record<string, string> = {
  "/about": "about.html",
  "/terms": "terms.html",
  "/privacy": "privacy.html",
  "/trust": "trust.html",
  "/companies": "companies.html",
  "/sso/bashcloud": "index.html",
};

function serveStatic(res: ServerResponse, path: string) {
  const name = path === "/" ? "index.html" : path.replace(/^\//, "");
  if (name.includes("..")) return json(res, 400, { error: "bad path" });
  const file = UI_DIR + name;
  if (!existsSync(file)) return json(res, 404, { error: "not found" });
  const ext = name.slice(name.lastIndexOf("."));
  res.writeHead(200, { "Content-Type": TYPES[ext] ?? "application/octet-stream", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": CSP });
  res.end(readFileSync(file));
}

async function api(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
  const path = url.pathname;
  const method = req.method ?? "GET";
  // Lucent Shield guards its own front door: attacks on login/sign-up are blocked and logged.
  if (await selfShield(req, res, path, method)) return;
  if (await publicRoutes(req, res, path, method)) return;
  if (await integrationPublicRoutes(req, res, path, method)) return;
  if (await agentPublicRoutes(req, res, path, method)) return;
  if (await sdkPublicRoutes(req, res, path, method)) return;
  if (await guardPublicRoutes(req, res, path, method)) return;
  if (await billingPublicRoutes(req, res, path, method)) return;

  const s = sessionOf(req);
  if (!s) return json(res, 401, { error: "Please log in." });
  // State-changing requests must come from our own page (CSRF defence, on top
  // of the SameSite=Lax session cookie).
  if (method !== "GET" && !sameSite(req)) return json(res, 403, { error: "Blocked." });
  const active = activeOrg(s);
  if (!active) return json(res, 403, { error: "Your account has no organisation. Contact support." });
  const ctx: Ctx = { req, res, url, path, method, ip: clientIp(req), token: s.token, session: s.session, user: s.user, admin: isAdminUser(s.user), org: active.org, role: active.role, scope: scopeFor(active.org.id, s.user.id, active.role) };

  if (await accountRoutes(ctx)) return;
  // Nothing else works until the account's authenticator app is set up.
  if (REQUIRE_2FA && !secured(s.user)) return json(res, 403, { error: "Set up your authenticator app or a passkey first.", code: "2fa_required" });

  // The favicon of a site, fetched server-side so the page can show it under its strict CSP.
  if (path === "/api/favicon" && method === "GET") return favicon(res, url);

  for (const route of [overviewRoutes, sdkRoutes, guardRoutes, billingRoutes, healerRoutes, adminRoutes, orgRoutes, ledgerRoutes, integrationRoutes, findingRoutes, incidentRoutes, complianceRoutes, departmentRoutes, cloudRoutes, agentRoutes, assetRoutes]) if (await route(ctx)) return;
  json(res, 404, { error: "Unknown endpoint." });
}

async function favicon(res: ServerResponse, url: URL): Promise<void> {
  const u = url.searchParams.get("u") ?? "";
  let host = "";
  try { host = new URL(/^https?:\/\//.test(u) ? u : "https://" + u).hostname; } catch {}
  if (!host) return json(res, 400, { error: "bad host" });
  // A sovereign installation makes no outside calls: the dashboard shows a plain icon instead.
  if (SOVEREIGN) return json(res, 404, { error: "no icon" });
  try {
    const r = await fetch(`https://www.google.com/s2/favicons?domain=${encodeURIComponent(host)}&sz=128`, { signal: AbortSignal.timeout(5000) });
    if (!r.ok) throw new Error("no icon");
    const buf = Buffer.from(await r.arrayBuffer());
    res.writeHead(200, { "Content-Type": r.headers.get("content-type") ?? "image/png", "Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff" });
    res.end(buf);
  } catch {
    json(res, 404, { error: "no icon" });
  }
}

/** One-time work after upgrading: the ledger's first entry, and trials for people who had accounts before trials existed. */
function upgradeTasks(): void {
  if (!ledgerList({ limit: 1 }).length) record({ action: "ledger.started", detail: { version: VERSION, importedFromJson: IMPORTED ?? null } });
  else if (IMPORTED) record({ action: "data.imported", detail: { from: "JSON files", ...IMPORTED } });
  if (!getMeta("trials_backfilled")) {
    for (const o of store.listOrgs()) {
      if (o.kind !== "personal" || o.trial || o.plan || !o.createdBy) continue;
      const u = store.user(o.createdBy);
      if (u) startExternalTrial(o, u.email);
    }
    setMeta("trials_backfilled", new Date().toISOString());
  }
  // Findings became records in 0.21: start them from each asset's last assessment.
  if (!getMeta("findings_backfilled")) {
    for (const a of store.list()) if (a.orgId && a.lastScanAt) syncScan(a, a.findings, a.lastScanAt);
    setMeta("findings_backfilled", new Date().toISOString());
  }
}

const server = createServer(async (req, res) => {
  // Lucent Shield protects itself first: strict headers on every response.
  if (HTTPS) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  try {
    const url = new URL(req.url ?? "/", "http://x");
    const path = url.pathname;
    // Lucent Shield as an OpenID Connect issuer, for clouds that trust it instead of a stored secret.
    if (path === "/.well-known/openid-configuration") { const d = discovery(); return d ? json(res, 200, d, { "Cache-Control": "public, max-age=3600", "Access-Control-Allow-Origin": "*" }) : json(res, 404, { error: "Not an issuer: no public HTTPS address." }); }
    if (path === "/.well-known/jwks.json") return discovery() ? json(res, 200, jwks(), { "Cache-Control": "public, max-age=3600", "Access-Control-Allow-Origin": "*" }) : json(res, 404, { error: "Not an issuer." });
    if (path === "/.well-known/security.txt") { res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff" }); res.end(`Contact: mailto:Saleem@bashcloud.io\nExpires: 2027-12-31T23:00:00.000Z\nPreferred-Languages: en\nPolicy: Please report security problems in Lucent Shield privately to the address above. We reply within 72 hours and credit researchers who report in good faith.\n`); return; }
    if (path === "/.well-known/lucent-signing-key") return json(res, 200, signingKeyBody(), { "Cache-Control": "public, max-age=3600" });
    if (path === LOCKOUT_PATH) return lockoutRoute(req, res);
    if (path.startsWith("/api/")) return await api(req, res, url);
    if (path === "/agent/lucent-agent.mjs" || path === "/agent/kubernetes.yaml") { await agentPublicRoutes(req, res, path, req.method ?? "GET"); return; }
    if (path.startsWith("/sdk/")) { if (!(await sdkPublicRoutes(req, res, path, req.method ?? "GET"))) json(res, 404, { error: "not found" }); return; }
    if (PAGES[path]) return serveStatic(res, "/" + PAGES[path]);
    return serveStatic(res, path);
  } catch (err) {
    if (!res.headersSent) json(res, 500, { error: "Server error." });
    console.error("Request failed:", err instanceof Error ? err.message : err);
  }
});

// Deep scans (clone + dependency lookup) can take a while; don't cut them off.
server.requestTimeout = 15 * 60_000;
// Keep idle connections open longer than clients and proxies do, so a reused connection
// is never closed by us at the same moment it is sent a new request ("fetch failed").
server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;

upgradeTasks();
// Self-Healer proposes repairs for incidents it can act on.
incidentHooks.push((inc) => { suggest(inc); });
// LUCENT_HOST=127.0.0.1 keeps it reachable only through a proxy on the same server (Caddy, nginx).
server.listen(PORT, (process.env.LUCENT_HOST ?? "").trim() || undefined, () => {
  console.log(`Lucent Shield v${VERSION} running on http://localhost:${PORT}`);
  if (IMPORTED) console.log(`  moved the old data files into the database: ${JSON.stringify(IMPORTED)}`);
  if (!ADMIN_EMAIL) console.log("  no admin yet: set LUCENT_ADMIN_EMAIL (and LUCENT_ADMIN_PASSWORD to create that account)");
  else console.log(store.userByEmail(ADMIN_EMAIL) ? "  admin account ready" : "  admin account not created yet: sign up with the admin email and LUCENT_ADMIN_PASSWORD");
  if (!SIGNUPS_OPEN) console.log("  new sign-ups are closed (LUCENT_SIGNUPS=closed)");
  startMonitor();
});
