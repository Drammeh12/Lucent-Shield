// An organisation's assets: adding, proving ownership, scanning, monitoring,
// reports; plus its activity, alerts and plan.
import { liveView } from "../live.ts";
import { resolveTxt } from "node:dns/promises";
import { store, type Asset } from "../store.ts";
import { scanOptionsFor } from "../access.ts";
import { json, readBody } from "../http.ts";
import { entitlement, scanBlocked, monitorBlocked, planView, hostedOnBashCloud } from "../plans.ts";
import { summary } from "../monitor.ts";
import { isBlockedHost } from "../../scanners/web.ts";
import { isGitUrl, VERSION, type AssetKind } from "../../engine.ts";
import { assess } from "../assess.ts";
import { classify } from "../../catalog.ts";
import { toHtml, toMarkdown, toJson, type ReportContext } from "../../report.ts";
import { sortFindings, type Finding, type ScanResult } from "../../types.ts";
import { audit, need, sees, type Ctx } from "./ctx.ts";
import { db } from "../db.ts";
import * as D from "../departments.ts";

// Proof of domain ownership: the operator either serves a file with the token
// at /.well-known/lucent-verify.txt, or publishes a DNS TXT record
// "lucent-verify=<token>". Either one proves they control the site.
export async function verifyDomain(target: string, token: string): Promise<{ ok: boolean; method?: string }> {
  if (!token) return { ok: false };
  let u: URL;
  try { u = new URL(target.includes("://") ? target : `https://${target}`); } catch { return { ok: false }; }
  if (await isBlockedHost(u.hostname)) return { ok: false };
  // Many hosts send example.com to www.example.com or the reverse; one such hop within the same domain is followed.
  const bare = (h: string) => h.replace(/^www\./, "");
  const bases = [`${u.protocol}//${u.host}`];
  if (u.protocol === "https:") bases.push(`http://${u.host}`);
  for (const base of bases) {
    let url = `${base}/.well-known/lucent-verify.txt`;
    for (let hop = 0; hop < 3; hop++) {
      try {
        const r = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(8000) });
        if (r.status >= 300 && r.status < 400 && r.headers.get("location")) {
          const next = new URL(r.headers.get("location")!, url);
          if (bare(next.hostname) !== bare(u.hostname) || !next.pathname.endsWith("/.well-known/lucent-verify.txt")) break;
          url = next.href;
          continue;
        }
        if (r.ok) { const t = (await r.text()).slice(0, 2000).trim(); if (t.includes(token)) return { ok: true, method: "file" }; }
      } catch { /* try next */ }
      break;
    }
  }
  try {
    const records = await resolveTxt(u.hostname);
    for (const parts of records) { if (parts.join("").includes(`lucent-verify=${token}`)) return { ok: true, method: "dns" }; }
  } catch { /* no record */ }
  return { ok: false };
}

/**
 * After a website's ownership is proven or it is scanned: if Bash Cloud hosts
 * it, the organisation gets Bash Cloud prices. Only a verified site counts, so
 * nobody can claim someone else's.
 */
export async function noteBashCloud(orgId: string, asset: Asset): Promise<void> {
  const org = store.org(orgId);
  if (!org || org.bashCloud || asset.kind !== "web" || !asset.verified) return;
  let host: string;
  try { host = new URL(asset.target.includes("://") ? asset.target : `https://${asset.target}`).hostname.toLowerCase(); } catch { return; }
  if (!(await hostedOnBashCloud(host, !!asset.shielded))) return;
  store.updateOrg(orgId, (o) => { o.bashCloud ??= { since: new Date().toISOString(), host }; });
  store.addEvent({ orgId, assetId: asset.id, assetName: asset.name, type: "verified", text: `${host} is hosted on Bash Cloud: Bash Cloud prices now apply` });
}

const strip = ({ findings, verifyToken, live, ...a }: Asset) => ({ ...a, live: liveView({ ...a, live, findings, verifyToken } as Asset) });

export async function assetRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, user, org, admin } = ctx;

  // Members limited to departments see only their departments' assets, alerts and activity.
  const alerts = () => store.listAlerts(org.id).filter((a) => sees(ctx, a.assetId));
  const unread = () => (ctx.scope ? alerts().filter((a) => !a.read).length : store.unreadAlerts(org.id));
  if (path === "/api/activity" && method === "GET") { json(res, 200, { events: store.events(org.id, ctx.scope ? 300 : 50).filter((e) => sees(ctx, e.assetId)).slice(0, 50) }); return true; }
  if (path === "/api/alerts" && method === "GET") { json(res, 200, { alerts: alerts(), unread: unread() }); return true; }
  if (path === "/api/alerts/read-all" && method === "POST") {
    if (ctx.scope) for (const a of alerts()) db.prepare("UPDATE alerts SET read = 1 WHERE id = ? AND org_id = ?").run(a.id, org.id);
    else store.markAlertsRead(org.id);
    json(res, 200, { ok: true });
    return true;
  }

  if (path === "/api/assets" && method === "GET") {
    const all = store.list(org.id);
    const list = all.filter((a) => sees(ctx, a.id));
    json(res, 200, { assets: list.map(strip), unread: unread(), totalScans: user.scans ?? 0, plan: planView(store.org(org.id)!, admin, all.filter((a) => a.monitor).length, store.members(org.id).length) });
    return true;
  }

  if (path === "/api/assets" && method === "POST") {
    if (!need(ctx, "assets.write")) return true;
    const body = await readBody(req);
    const name = String(body.name ?? "").trim().slice(0, 100);
    const kind = String(body.kind ?? "") as AssetKind;
    const target = String(body.target ?? "").trim().slice(0, 2000);
    if (!name || !target || !["repo", "web", "artifact"].includes(kind)) { json(res, 400, { error: "Give it a name, a kind and a target." }); return true; }
    if (kind === "web" && body.authorized !== true) { json(res, 400, { error: "Confirm you own or are authorised to test this site before adding it." }); return true; }
    // Folders and files on this server are the platform admin's only: anyone else could read the server itself.
    if (!admin && kind === "artifact") { json(res, 403, { error: "Forensic examination is not available on your account." }); return true; }
    if (!admin && kind === "repo" && !(isGitUrl(target) && /^https:\/\//i.test(target))) { json(res, 400, { error: "Enter the repository's web address, for example https://github.com/you/your-repo." }); return true; }
    // A department: required for members limited to departments (one of theirs), optional for everyone else.
    const departmentId = body.departmentId ? String(body.departmentId) : null;
    if (departmentId && !D.get(org.id, departmentId)) { json(res, 400, { error: "That department was not found." }); return true; }
    if (ctx.scope && !(departmentId && ctx.scope.departments.has(departmentId))) { json(res, 400, { error: "Choose one of your departments for this asset." }); return true; }
    const asset = store.add({ orgId: org.id, ownerId: user.id, name, kind, target, authorized: kind === "web" ? true : !!body.authorized });
    if (departmentId) { store.updateAsset(asset.id, (a) => { a.departmentId = departmentId; }); asset.departmentId = departmentId; }
    store.addEvent({ orgId: org.id, assetId: asset.id, assetName: asset.name, type: "added", text: `Added ${asset.name}${kind === "web" ? ". Waiting for proof of ownership" : ""}` });
    audit(ctx, "asset.added", target, { asset: asset.id, kind });
    const { findings, ...rest } = asset;
    json(res, 200, { asset: rest });
    return true;
  }

  const m = path.match(/^\/api\/assets\/([0-9a-f-]{36})(\/scan|\/monitor|\/verify|\/verify-request|\/report)?$/);
  if (!m) return false;
  const id = m[1];
  const asset = store.get(id);
  // Another organisation's asset looks exactly like one that does not exist.
  if (!asset || asset.orgId !== org.id || !sees(ctx, asset.id)) { json(res, 404, { error: "Not found." }); return true; }
  const sub = m[2];

  // For owners who cannot change files or DNS: ask a person at Lucent Shield to confirm.
  if (sub === "/verify-request" && method === "POST") {
    if (!need(ctx, "assets.write")) return true;
    if (asset.kind !== "web") { json(res, 400, { error: "Only websites need ownership verification." }); return true; }
    if (asset.verified) { json(res, 200, { verified: true }); return true; }
    const body = await readBody(req);
    const note = String(body.note ?? "").trim().slice(0, 1000);
    const contact = String(body.contact ?? "").trim().slice(0, 200);
    if (note.length < 15) { json(res, 400, { error: "Tell us a little about how you are connected to this website." }); return true; }
    if (!contact) { json(res, 400, { error: "Give a phone number or email we can reach you on." }); return true; }
    store.setVerifyRequest(asset.id, { note, contact });
    store.addEvent({ orgId: org.id, assetId: asset.id, assetName: asset.name, type: "added", text: `Asked the Lucent Shield team to confirm ownership of ${asset.name}` });
    audit(ctx, "ownership.review-requested", asset.target, { asset: asset.id });
    json(res, 200, { ok: true, pending: true });
    return true;
  }

  if (sub === "/verify" && method === "POST") {
    if (!need(ctx, "assets.write")) return true;
    if (asset.kind !== "web") { json(res, 400, { error: "Only websites need ownership verification." }); return true; }
    if (asset.verified) { json(res, 200, { verified: true, method: "already" }); return true; }
    const r = await verifyDomain(asset.target, asset.verifyToken);
    if (!r.ok) { json(res, 200, { verified: false }); return true; }
    const v = store.setVerified(id, true, r.method);
    store.addEvent({ orgId: org.id, assetId: id, assetName: asset.name, type: "verified", text: `Ownership of ${asset.name} proven (${r.method === "dns" ? "DNS record" : "file on the site"})` });
    audit(ctx, "ownership.verified", asset.target, { asset: id, method: r.method });
    if (v) await noteBashCloud(org.id, v);
    json(res, 200, { verified: true, method: r.method });
    return true;
  }

  if (sub === "/scan" && method === "POST") {
    if (!need(ctx, "assets.write")) return true;
    // Every scan needs explicit, per-run authorization, even after the asset was added.
    const body = await readBody(req);
    if (body.authorized !== true) { json(res, 403, { error: "Explicit authorization is required to run this test. Confirm you own or are authorised to test this target." }); return true; }
    if (asset.kind === "host") { json(res, 400, { error: "Servers report through their agent every few minutes. There is nothing to start from here." }); return true; }
    if (asset.kind === "web" && !asset.authorized) { json(res, 403, { error: "Not authorised to scan this site." }); return true; }
    if (asset.kind === "web" && !asset.verified) { json(res, 403, { error: "Verify that you own this domain before scanning it." }); return true; }
    if (asset.kind === "artifact" && (body.legal !== true || !String(body.reference ?? "").trim())) { json(res, 403, { error: "Forensic examination requires a legal attestation and an authorization reference." }); return true; }
    const ent = entitlement(store.org(org.id)!, admin);
    const over = scanBlocked(ent);
    if (over) { json(res, 402, { error: over, code: "plan_limit" }); return true; }
    if (!store.beginScan(id)) { json(res, 409, { error: "This asset is already being scanned. Wait for it to finish." }); return true; }
    try {
      const reference = String(body.reference ?? "").trim().slice(0, 200) || undefined;
      store.logAuthorization({ orgId: org.id, assetId: asset.id, name: asset.name, kind: asset.kind, target: asset.target, ip: ctx.ip, userId: user.id, email: user.email, reference });
      audit(ctx, "authorization.granted", asset.target, { asset: id, scope: "one assessment", reference });
      const result = await assess(asset, user.id);
      const updated = store.saveScan(id, result, user.id);
      if (ent.period !== "none") store.countScan(org.id, ent.period);
      if (updated) {
        store.addEvent({ orgId: org.id, assetId: id, assetName: asset.name, type: "scan", shield: updated.shield, text: `Scanned ${asset.name}: ${summary(updated)}` });
        audit(ctx, "assessment.completed", asset.target, { asset: id, counts: updated.counts, state: updated.shield });
        await noteBashCloud(org.id, updated);
      }
      json(res, 200, { asset: updated });
    } finally {
      store.endScan(id);
    }
    return true;
  }

  // Monitor = continuous re-scanning: a standing authorization, confirmed and recorded.
  if (sub === "/monitor" && method === "POST") {
    if (!need(ctx, "assets.write")) return true;
    const body = await readBody(req);
    const on = body.on !== false;
    if (on) {
      if (body.authorized !== true) { json(res, 403, { error: "Confirm you authorise Lucent Shield to keep checking this asset." }); return true; }
      if (asset.kind === "web" && !asset.verified) { json(res, 403, { error: "Verify that you own this domain first." }); return true; }
      if (!asset.lastScanAt) { json(res, 400, { error: "Scan it first, then monitor it." }); return true; }
      if (asset.shield === "new") { json(res, 400, { error: "The last scan could not reach it. Scan it again first." }); return true; }
      if (asset.kind === "artifact") { json(res, 400, { error: "Forensic artifacts are examined once, not monitored." }); return true; }
      if (asset.kind === "host") { json(res, 400, { error: "A server is watched for as long as its agent runs." }); return true; }
      if (!asset.monitor) {
        const over = monitorBlocked(entitlement(store.org(org.id)!, admin), store.list(org.id).filter((a) => a.monitor).length);
        if (over) { json(res, 402, { error: over, code: "plan_limit" }); return true; }
      }
      store.logAuthorization({ orgId: org.id, assetId: asset.id, name: asset.name, kind: asset.kind, target: asset.target, ip: ctx.ip, userId: user.id, email: user.email, reference: "Continuous monitoring (Monitor)" });
    }
    const updated = store.setMonitor(id, on);
    if (updated && updated.monitor !== asset.monitor) {
      store.addEvent({ orgId: org.id, assetId: id, assetName: asset.name, type: on ? "protect-on" : "protect-off", text: on ? `Monitoring turned on for ${asset.name}` : `Monitoring paused for ${asset.name}` });
      audit(ctx, on ? "monitoring.enabled" : "monitoring.paused", asset.target, { asset: id });
    }
    json(res, 200, { asset: updated && strip(updated) });
    return true;
  }

  // Downloadable report of the last scan: ?format=html|md|json
  if (sub === "/report" && method === "GET") {
    if (!asset.lastScanAt) { json(res, 404, { error: "Scan this asset first." }); return true; }
    const format = ctx.url.searchParams.get("format") ?? "html";
    const view = format === "html" && ctx.url.searchParams.get("view") === "1";
    const result: ScanResult = { tool: "Lucent Shield", version: VERSION, target: asset.target, mode: asset.kind === "web" || asset.kind === "cloud" || asset.kind === "host" ? asset.kind : "repo",
      startedAt: asset.lastScanAt, finishedAt: asset.lastScanAt, filesScanned: asset.filesScanned ?? 0, findings: asset.findings };
    const auth = store.authorizationFor(asset.id, asset.lastScanAt);
    const rctx: ReportContext = { assetName: asset.name, kind: asset.kind, verified: asset.verified, view, authorization: auth ? { at: auth.at, ip: auth.ip, reference: auth.reference } : null };
    const slug = asset.name.replace(/[^A-Za-z0-9.-]+/g, "-").slice(0, 60) || "asset";
    const [body, type, ext] = format === "json" ? [toJson(result, rctx), "application/json; charset=utf-8", "json"]
      : format === "md" ? [toMarkdown(result, rctx), "text/markdown; charset=utf-8", "md"]
      : [toHtml(result, rctx), "text/html; charset=utf-8", "html"];
    audit(ctx, "report.exported", asset.target, { asset: id, format });
    res.writeHead(200, {
      "Content-Type": type,
      "Content-Disposition": `${view ? "inline" : "attachment"}; filename="lucent-shield-assessment-${slug}-${asset.lastScanAt.slice(0, 10)}.${ext}"`,
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": `default-src 'none'; style-src 'unsafe-inline'; img-src data:${view ? "; script-src 'self'" : ""}; frame-ancestors 'none'`,
      "Cache-Control": "no-store",
    });
    res.end(body);
    return true;
  }

  if (!sub && method === "GET") {
    const findings = sortFindings(asset.findings).map((f: Finding) => ({ ...f, ...(classify(f.rule) ?? {}) }));
    // The verification token is only for people who can act on it.
    json(res, 200, { asset: { ...asset, verifyToken: ctx.role === "viewer" || ctx.role === "auditor" ? "" : asset.verifyToken, findings } });
    return true;
  }
  if (!sub && method === "DELETE") {
    if (!need(ctx, "assets.write")) return true;
    store.remove(id);
    store.addEvent({ orgId: org.id, assetId: id, assetName: asset.name, type: "removed", text: `Removed ${asset.name}` });
    audit(ctx, "asset.removed", asset.target, { asset: id });
    json(res, 200, { ok: true });
    return true;
  }
  return false;
}
