// Integrations: Bash Cloud (signed deployment events, connecting an app) and
// the honest state of every other integration.
import type { IncomingMessage, ServerResponse } from "node:http";
import { store } from "../store.ts";
import { json, readText, clientIp, limiter } from "../http.ts";
import { record } from "../ledger.ts";
import { entitlement, scanBlocked, monitorBlocked, hostedOnBashCloud } from "../plans.ts";
import { verifyToken, TokenError, connectionStatus, noteEvent, registerApp, recordStandingPermission, applyDeployEvent, STANDING } from "../bashcloud.ts";
import { scanOptionsFor } from "../access.ts";
import { summary } from "../monitor.ts";
import { runScan } from "../../engine.ts";
import { signal } from "../detective.ts";
import { fromBashCloud } from "../live.ts";
import { audit, need, orgWide, sees, type Ctx } from "./ctx.ts";

const eventLimit = limiter(600, 60_000);
/** What Bash Cloud may send. Anything else is stored and ignored. */
const SIGNALS = ["deploy.succeeded", "deploy.failed", "app.crashed", "app.restarted", "shield.attacks"];

/** Bash Cloud posts signed deployment events here. No session: the signature is the proof. */
export async function integrationPublicRoutes(req: IncomingMessage, res: ServerResponse, path: string, method: string): Promise<boolean> {
  if (path !== "/api/v1/integrations/bashcloud/events" || method !== "POST") return false;
  const ip = clientIp(req);
  if (!eventLimit(ip)) { json(res, 429, { error: "Too many events." }); return true; }
  const raw = (await readText(req, 64 * 1024)).trim();
  let token = raw;
  if (raw.startsWith("{")) { try { token = String(JSON.parse(raw).token ?? ""); } catch { token = ""; } }
  let p;
  try { p = await verifyToken(token, "event"); }
  catch (err) {
    if (err instanceof TokenError) { record({ action: "integration.event-rejected", ip, target: "bashcloud", detail: { reason: err.message } }); json(res, 401, { error: err.message }); return true; }
    throw err;
  }
  noteEvent();
  const id = `evt:${p.jti}`;
  const type = p.event?.type ?? "unknown";
  const userId = store.identity("bashcloud", p.sub);
  // The same event twice (a retry, or a replay) changes nothing.
  if (!store.saveEvent({ id, provider: "bashcloud", type, subject: p.sub, status: userId ? "done" : "pending", doc: p })) { json(res, 200, { ok: true, duplicate: true }); return true; }
  if (!SIGNALS.includes(type)) { store.markEvent(id, "ignored"); json(res, 200, { ok: true, ignored: true }); return true; }
  if (!userId) {
    // Only deployments wait for someone to link their account; telemetry about apps we do not know yet is not kept.
    if (type !== "deploy.succeeded") store.markEvent(id, "ignored");
    json(res, 202, { ok: true, pending: type === "deploy.succeeded" }); return true;
  }
  const user = store.user(userId)!;
  const org = store.personalOrg(userId);
  if (!org) { store.markEvent(id, "ignored"); json(res, 200, { ok: true, ignored: true }); return true; }
  if (type !== "deploy.succeeded") {
    const assetId = p.app ? store.hostedAsset("bashcloud", p.app.id, org.id) : undefined;
    const asset = assetId ? store.get(assetId) : undefined;
    if (!asset) { store.markEvent(id, "ignored"); json(res, 200, { ok: true, ignored: true }); return true; }
    const inc = signal({ orgId: org.id, asset, source: "bashcloud", type, data: p.data ?? {} });
    // On the map at once, before anyone opens the incident.
    await fromBashCloud(asset, type, p.data ?? {}).catch((e) => console.error("live:", e instanceof Error ? e.message : e));
    if (inc && inc.signals === 1) record({ action: "incident.opened", orgId: org.id, target: asset.target, detail: { incident: inc.id, title: inc.diagnosis.title, classification: inc.classification, severity: inc.severity }, ip });
    json(res, 200, { ok: true, incident: inc?.id ?? null });
    return true;
  }
  const what = applyDeployEvent(p, user, org);
  const deployed = p.app ? store.hostedAsset("bashcloud", p.app.id, org.id) : undefined;
  const deployedAsset = deployed ? store.get(deployed) : undefined;
  if (deployedAsset) await fromBashCloud(deployedAsset, "deploy.succeeded", {}).catch(() => {});
  record({ action: "integration.deploy-event", orgId: org.id, target: p.app?.url ?? null, detail: { provider: "bashcloud", event: p.jti, result: what }, ip });
  json(res, 200, { ok: true, result: what });
  return true;
}

/** Deployment events that arrived before the person linked their account are applied once they do. */
export function applyPending(userId: string): number {
  const links = store.identitiesOf(userId).filter((i) => i.provider === "bashcloud");
  const user = store.user(userId);
  const org = store.personalOrg(userId);
  if (!user || !org) return 0;
  let n = 0;
  for (const l of links) for (const e of store.pendingEvents("bashcloud", l.subject)) {
    if (e.type === "deploy.succeeded") { applyDeployEvent(e.doc, user, org); n++; }
    store.markEvent(e.id, "done");
  }
  return n;
}

const CATALOG = [
  { key: "github", name: "GitHub and GitLab", state: "available", how: "Scan any public repository by its address. Private GitHub repositories: the platform admin can set a read-only token. Pull-request fixes are planned." },
  { key: "website", name: "Any website", state: "available", how: "Add the address and prove you own it (DNS record, a file, or a review by our team), then scan and monitor it." },

  { key: "sdk", name: "SDKs for Node.js and Python", state: "available", how: "Your app tells Detective about failed sign-ins, refused requests and errors. Make a key from the app's card on the Assets page." },
  { key: "sdk-more", name: "SDKs for Go and Java", state: "available", how: "The same summaries from Go (net/http middleware) and Java 11 or newer. One file each, no libraries." },
  { key: "obeyme", name: "ObeyMe (sovereign AI control)", state: "available", how: "ObeyMe, Bash Lucent's control layer for AI models and agents, reports unknown agent keys, refused agent actions and AI provider failures here. Add ObeyMe as an asset, make an app key on its card, then set LUCENT_SHIELD_URL and LUCENT_SHIELD_APP_KEY where ObeyMe runs." },
];

export async function integrationRoutes(ctx: Ctx): Promise<boolean> {
  const { res, path, method, org, user, admin, session } = ctx;
  if (!path.startsWith("/api/v1/integrations")) return false;

  if (path === "/api/v1/integrations" && method === "GET") {
    const bc = await connectionStatus();
    const hosted = store.list(org.id).filter((a) => a.provider === "bashcloud");
    json(res, 200, {
      bashcloud: {
        state: bc.connected ? "connected" : bc.configured ? "error" : "not-configured",
        detail: bc.connected ? `Signed messages from Bash Cloud are checked with its public key (${bc.keySource === "env" ? "set by the administrator" : "fetched from Bash Cloud"}).` : bc.configured ? bc.lastError : "This installation is not connected to Bash Cloud yet.",
        linked: store.identitiesOf(user.id).some((i) => i.provider === "bashcloud"),
        apps: hosted.length,
        lastEventAt: bc.lastEventAt,
        ...(admin ? { admin: { url: bc.url, keySource: bc.keySource, keyFetchedAt: bc.keyFetchedAt, lastError: bc.lastError, lastSsoAt: bc.lastSsoAt, recentEvents: bc.recentEvents } } : {}),
      },
      clouds: store.list(org.id).filter((a) => a.kind === "cloud" && sees(ctx, a.id)).map((a) => ({ id: a.id, name: a.name, provider: a.cloud?.provider ?? "aws", accountId: a.cloud?.accountId, keyHint: a.cloud?.keyHint, method: a.cloud?.method ?? "key", roleArn: a.cloud?.roleArn, regions: a.cloud?.regions ?? [], lastScanAt: a.lastScanAt, shield: a.shield, counts: a.counts })),
      servers: store.list(org.id).filter((a) => a.kind === "host" && sees(ctx, a.id)).map((a) => ({ id: a.id, name: a.name, hostname: a.host?.hostname, docker: a.host?.docker, os: a.host?.os, agentVersion: a.host?.agentVersion, platform: a.host?.platform ?? "docker", lastReportAt: a.host?.lastReportAt ?? null, silentSince: a.host?.silentSince ?? null, containers: a.host?.containers.length ?? 0, shield: a.shield, counts: a.counts })),
      others: CATALOG,
    });
    return true;
  }

  // Connects the app the person brought from Bash Cloud. Every step is real and
  // reported as it happened; nothing is shown as done that was not done.
  if (path === "/api/v1/integrations/bashcloud/integrate" && method === "POST") {
    if (!need(ctx, "assets.write") || !orgWide(ctx)) return true;
    const app = session.pendingApp;
    if (!app) { json(res, 400, { error: "There is no Bash Cloud app waiting. Open Lucent Shield from your app in Bash Cloud." }); return true; }
    const steps: { key: string; label: string; ok: boolean; detail: string }[] = [];
    const step = (key: string, label: string, ok: boolean, detail: string) => { steps.push({ key, label, ok, detail }); return ok; };
    const bc = await connectionStatus();
    if (!step("connect", "Connecting to Bash Cloud", bc.connected, bc.connected ? "Bash Cloud's signing key is in place." : bc.lastError ?? "Not connected.")) { json(res, 200, { ok: false, steps }); return true; }
    const host = new URL(app.url).hostname;
    const live = await hostedOnBashCloud(host, false);
    if (!step("verify", "Verifying the deployment", live, live ? `${host} is live on Bash Cloud.` : `${host} is not answering on Bash Cloud. Check that the app is running, then try again.`)) { json(res, 200, { ok: false, steps }); return true; }
    const { asset, created } = registerApp(org, app, user, ctx.ip);
    step("register", "Registering the application", true, created ? `${asset.name} was added to ${org.name}.` : `${asset.name} was already connected; its deployment details were updated.`);
    recordStandingPermission(org, asset, user, ctx.ip, STANDING);
    step("permission", "Recording your permission", true, "Saved in the authorization trail and the Trust Ledger.");
    const ent = entitlement(store.org(org.id)!, admin);
    const over = scanBlocked(ent);
    let scanned = store.get(asset.id)!;
    if (over) step("assess", "Running the first security assessment", false, over);
    else if (!store.beginScan(asset.id)) step("assess", "Running the first security assessment", false, "An assessment of this app is already running.");
    else {
      try {
        const result = await runScan("web", asset.target, scanOptionsFor(user.id));
        scanned = store.saveScan(asset.id, result, user.id)!;
        if (ent.period !== "none") store.countScan(org.id, ent.period);
        store.addEvent({ orgId: org.id, assetId: asset.id, assetName: asset.name, type: "scan", shield: scanned.shield, text: `Scanned ${asset.name}: ${summary(scanned)}` });
        audit(ctx, "assessment.completed", asset.target, { asset: asset.id, counts: scanned.counts, state: scanned.shield });
        step("assess", "Running the first security assessment", scanned.shield !== "new", scanned.shield === "new" ? "The app could not be reached for the assessment. Try a scan again later." : `Found: ${summary(scanned)}.`);
      } finally { store.endScan(asset.id); }
    }
    if (scanned.lastScanAt && scanned.shield !== "new" && !scanned.monitor) {
      const mo = monitorBlocked(ent, store.list(org.id).filter((a) => a.monitor).length);
      if (!mo) {
        store.setMonitor(asset.id, true);
        store.logAuthorization({ orgId: org.id, assetId: asset.id, name: asset.name, kind: "web", target: asset.target, ip: ctx.ip, userId: user.id, email: user.email, reference: "Continuous monitoring (turned on when connecting from Bash Cloud)" });
        audit(ctx, "monitoring.enabled", asset.target, { asset: asset.id });
        step("monitor", "Turning on monitoring", true, "Lucent Shield will watch it live, every few seconds, and alert you the moment something goes wrong.");
      } else step("monitor", "Turning on monitoring", false, mo);
    }
    session.pendingApp = undefined;
    applyPending(user.id);
    const { findings, verifyToken, ...a } = store.get(asset.id)!;
    json(res, 200, { ok: true, steps, asset: a });
    return true;
  }

  if (path === "/api/v1/integrations/bashcloud/later" && method === "POST") {
    session.pendingApp = undefined;
    json(res, 200, { ok: true });
    return true;
  }
  return false;
}
