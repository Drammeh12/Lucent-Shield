// Servers with the Lucent Shield agent: adding one (a token shown once), replacing
// its token, the reports the agent sends, and the agent program itself.
import type { IncomingMessage, ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { store } from "../store.ts";
import { json, readBody, limiter } from "../http.ts";
import { entitlement, monitorBlocked, monitorActive } from "../plans.ts";
import { isAdminUser } from "../access.ts";
import { record } from "../ledger.ts";
import { VERSION } from "../../engine.ts";
import { issueToken, tokenOwner, clean, toResult, AGENT_VERSION } from "../agents.ts";
import * as D from "../departments.ts";
import { audit, need, sees, type Ctx } from "./ctx.ts";

const AGENT_FILE = fileURLToPath(new URL("../../../agent/lucent-agent.mjs", import.meta.url));
const KUBE_FILE = fileURLToPath(new URL("../../../agent/kubernetes.yaml", import.meta.url));
export const REPORT_EVERY_SEC = Math.max(30, Number(process.env.LUCENT_AGENT_INTERVAL_SEC) || 300);
const perToken = limiter(6, 60_000);

const publicUrl = (req: IncomingMessage) => (process.env.LUCENT_PUBLIC_URL ?? "").trim().replace(/\/+$/, "") || `${process.env.TRUST_PROXY === "1" ? "https" : "http"}://${req.headers.host ?? "localhost"}`;
function howToRun(base: string, token: string, platform: "docker" | "kubernetes" = "docker", name = "cluster") {
  if (platform === "kubernetes") return {
    kubernetes: `kubectl create namespace lucent-shield\nkubectl -n lucent-shield create secret generic lucent-agent \\\n  --from-literal=token=${token} --from-literal=cluster=${name.replace(/[^\w.-]/g, "-")}\nkubectl apply -f ${base}/agent/kubernetes.yaml`,
    proxy: `kubectl proxy --port=8001 &\ncurl -fsSL ${base}/agent/lucent-agent.mjs -o lucent-agent.mjs\nLUCENT_URL=${base} LUCENT_AGENT_TOKEN=${token} KUBERNETES_API_URL=http://127.0.0.1:8001 LUCENT_CLUSTER_NAME=${name.replace(/[^\w.-]/g, "-")} node lucent-agent.mjs`,
  };
  return {
    docker: `curl -fsSL ${base}/agent/lucent-agent.mjs -o /opt/lucent-agent.mjs\ndocker run -d --name lucent-agent --restart unless-stopped \\\n  -e LUCENT_URL=${base} -e LUCENT_AGENT_TOKEN=${token} \\\n  -v /var/run/docker.sock:/var/run/docker.sock:ro \\\n  -v /opt/lucent-agent.mjs:/agent.mjs:ro \\\n  node:22-alpine node /agent.mjs`,
    node: `curl -fsSL ${base}/agent/lucent-agent.mjs -o lucent-agent.mjs\nLUCENT_URL=${base} LUCENT_AGENT_TOKEN=${token} node lucent-agent.mjs`,
  };
}

/** Routes the agent and the public reach without signing in. */
export async function agentPublicRoutes(req: IncomingMessage, res: ServerResponse, path: string, method: string): Promise<boolean> {
  // The cluster manifest: a read-only role, and the agent with the same program, as a locked-down pod.
  if (path === "/agent/kubernetes.yaml" && method === "GET") {
    const script = readFileSync(AGENT_FILE, "utf8").split("\n").map((l) => `    ${l}`).join("\n");
    const yaml = readFileSync(KUBE_FILE, "utf8").replace("__LUCENT_URL__", publicUrl(req)).replace("__AGENT_SCRIPT__", script);
    res.writeHead(200, { "Content-Type": "application/yaml; charset=utf-8", "Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff" });
    res.end(yaml);
    return true;
  }
  if (path === "/agent/lucent-agent.mjs" && method === "GET") {
    res.writeHead(200, { "Content-Type": "text/javascript; charset=utf-8", "Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff" });
    res.end(readFileSync(AGENT_FILE));
    return true;
  }
  if (path !== "/api/v1/agent/report" || method !== "POST") return false;
  const token = String(req.headers.authorization ?? "").replace(/^Bearer\s+/i, "").trim();
  const owner = tokenOwner(token);
  if (!owner) { json(res, 401, { error: "Unknown agent token. Add the server again in Lucent Shield, or replace its token." }); return true; }
  if (!perToken(owner.assetId)) { json(res, 429, { error: "Reporting too often.", retryAfterSec: 60 }); return true; }
  const asset = store.get(owner.assetId);
  const org = store.org(owner.orgId);
  if (!asset || !org || asset.kind !== "host") { json(res, 401, { error: "This server was removed from Lucent Shield." }); return true; }
  const ent = entitlement(org, !!asset.ownerId && isAdminUser(store.user(asset.ownerId)));
  if (!monitorActive(ent)) { json(res, 402, { error: "This organisation's trial or plan has ended, so reports are not accepted. Choose a plan in Lucent Shield.", intervalSec: 3600 }); return true; }
  let body: any;
  try { body = await readBody(req, 1024 * 1024); } catch { json(res, 413, { error: "Report too large." }); return true; }
  const report = clean(body);
  const first = !asset.host?.lastReportAt;
  const wasSilent = !!asset.host?.silentSince;
  const updated = store.saveScan(asset.id, toResult(asset.target, report, VERSION));
  store.updateAsset(asset.id, (a) => {
    a.host = {
      hostname: report.host.hostname, os: report.host.os, kernel: report.host.kernel, docker: report.host.docker, rootless: report.host.rootless,
      platform: report.platform, agentVersion: report.agentVersion, lastReportAt: new Date().toISOString(), silentSince: null, images: report.images,
      containers: report.kubernetes
        ? report.kubernetes.pods.slice(0, 200).map((p) => ({ name: `${p.namespace}/${p.name}`, image: p.containers.map((c) => c.image).join(", ").slice(0, 300), state: "pod", ports: [] }))
        : report.containers.slice(0, 200).map((c) => ({ name: c.name, image: c.image, state: c.state, ports: c.ports.map((p) => `${p.hostIp || "0.0.0.0"}:${p.hostPort}→${p.containerPort}`).slice(0, 10) })),
    };
  });
  if (first || wasSilent) {
    store.addEvent({ orgId: org.id, assetId: asset.id, assetName: asset.name, type: "scan", shield: updated?.shield, text: first ? `First report from the agent on ${asset.name}: ${report.kubernetes ? `${report.kubernetes.pods.length} pods` : `${report.containers.length} containers`}` : `The agent on ${asset.name} is reporting again` });
    record({ action: first ? "agent.first-report" : "agent.reporting-again", orgId: org.id, target: asset.target, detail: { asset: asset.id, hostname: report.host.hostname, agentVersion: report.agentVersion, containers: report.containers.length } });
  }
  json(res, 200, { ok: true, intervalSec: REPORT_EVERY_SEC, latestAgent: AGENT_VERSION });
  return true;
}

export async function agentRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org, user, admin } = ctx;
  if (!path.startsWith("/api/v1/agents")) return false;
  if (!need(ctx, "assets.write")) return true;

  if (path === "/api/v1/agents" && method === "POST") {
    const body = await readBody(req);
    const name = String(body.name ?? "").trim().slice(0, 100);
    const platform = body.platform === "kubernetes" ? "kubernetes" : "docker";
    if (name.length < 2) { json(res, 400, { error: "Give the server a name, for example web-1 or Lagos office." }); return true; }
    if (body.authorized !== true) { json(res, 400, { error: "Confirm the server is yours, or that you are allowed to review it." }); return true; }
    const departmentId = body.departmentId ? String(body.departmentId) : null;
    if (departmentId && !D.get(org.id, departmentId)) { json(res, 400, { error: "That department was not found." }); return true; }
    if (ctx.scope && !(departmentId && ctx.scope.departments.has(departmentId))) { json(res, 400, { error: "Choose one of your departments for this server." }); return true; }
    // A server with an agent is watched all the time, so it counts as a monitored asset.
    const over = monitorBlocked(entitlement(store.org(org.id)!, admin), store.list(org.id).filter((a) => a.monitor).length);
    if (over) { json(res, 402, { error: over, code: "plan_limit" }); return true; }
    const asset = store.add({ orgId: org.id, ownerId: user.id, name, kind: "host", target: `agent:${Math.random().toString(36).slice(2, 10)}`, authorized: true });
    store.updateAsset(asset.id, (a) => { a.verified = true; a.verifiedBy = "agent"; a.monitor = true; a.departmentId = departmentId; a.host = { platform, hostname: "", os: "", kernel: "", docker: "", rootless: false, agentVersion: "", lastReportAt: null, images: 0, containers: [] }; });
    const token = issueToken(asset.id, org.id);
    store.logAuthorization({ orgId: org.id, assetId: asset.id, name, kind: "host", target: asset.target, ip: ctx.ip, userId: user.id, email: user.email, reference: "Agent installed by the server's owner (standing permission)" });
    store.addEvent({ orgId: org.id, assetId: asset.id, assetName: name, type: "added", text: `Added server ${name}. Waiting for its agent` });
    audit(ctx, "agent.created", asset.target, { asset: asset.id, name });
    json(res, 200, { asset: { ...store.get(asset.id)!, findings: undefined }, token, platform, run: howToRun(publicUrl(req), token, platform, name), intervalSec: REPORT_EVERY_SEC });
    return true;
  }

  const m = path.match(/^\/api\/v1\/agents\/([0-9a-f-]{36})\/token$/);
  if (m && method === "POST") {
    const asset = store.get(m[1]);
    if (!asset || asset.orgId !== org.id || asset.kind !== "host" || !sees(ctx, asset.id)) { json(res, 404, { error: "Not found." }); return true; }
    const token = issueToken(asset.id, org.id);
    audit(ctx, "agent.token-replaced", asset.target, { asset: asset.id });
    const platform = asset.host?.platform === "kubernetes" ? "kubernetes" : "docker";
    json(res, 200, { token, platform, run: howToRun(publicUrl(req), token, platform, asset.name), note: "The old token stopped working. Restart the agent with the new one." });
    return true;
  }
  return false;
}
