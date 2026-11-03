// Detective: signals from Bash Cloud and from assessments become incidents by
// fixed rules, with evidence, cause, alternatives and next steps. Background
// noise does not; related signals join one incident; nothing is confirmed as a
// security incident except by an owner or admin with a reason.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { generateKeyPairSync, sign, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, "..");
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
let proc: ChildProcess, bc: Server, base = "", bcUrl = "", dataDir = "", leakEnv = false;

const token = (p: Record<string, unknown>) => { const b = Buffer.from(JSON.stringify(p)).toString("base64url"); return `bc1.${b}.${sign(null, Buffer.from(`bc1.${b}`), privateKey).toString("base64url")}`; };
const who = { sub: "usr_ops", email: "ops@example.com" };
function msg(typ: "sso" | "event", extra: Record<string, unknown> = {}) {
  const iat = Math.floor(Date.now() / 1000);
  return token({ iss: "bashcloud", aud: "lucent-shield", typ, iat, exp: iat + 120, jti: randomUUID(), sub: who.sub, email: who.email, email_verified: true, name: "Ops", ...extra });
}
const app = (commit = "aaa1111") => ({ id: "svc_shop", slug: "shop", name: "Shop", url: bcUrl, domains: [], repo: "https://github.com/ops/shop", commit });
async function call(path: string, method = "GET", body?: unknown, cookie = "", raw?: string) {
  const r = await fetch(base + path, { method, headers: { ...(body || raw ? { "content-type": raw ? "text/plain" : "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: raw ?? (body ? JSON.stringify(body) : undefined) });
  return { status: r.status, data: await r.json().catch(() => null), cookie: (r.headers.getSetCookie?.() ?? []).map((c) => c.split(";")[0]).find((c) => c.startsWith("ls=")) ?? "" };
}
const send = (type: string, data?: Record<string, unknown>, a = app()) => call("/api/v1/integrations/bashcloud/events", "POST", undefined, "", msg("event", { app: a, event: { type }, ...(data ? { data } : {}) }));
const attacks = (total: number, blocked: number, extra: Record<string, unknown> = {}) => ({ total, blocked, mode: blocked < total ? "watch" : "block", from: new Date(Date.now() - 60_000).toISOString(), to: new Date().toISOString(), byKind: { attack: total }, byRule: { "SQL injection (UNION SELECT)": total }, sources: [{ ip: "203.0.113.9", count: total }], samples: [{ at: new Date().toISOString(), ip: "203.0.113.9", rule: "SQL injection (UNION SELECT)", method: "GET", path: "/?id=1 UNION SELECT <script>", blocked: true }], ...extra });

before(async () => {
  bc = createServer((req, res) => {
    if (req.url === "/.well-known/bashcloud-signing-key") { res.writeHead(200, { "content-type": "application/json" }); return res.end(JSON.stringify({ alg: "Ed25519", key: (publicKey.export({ format: "der", type: "spki" }) as Buffer).toString("base64") })); }
    if (req.url?.startsWith("/api/public/hosted")) { res.writeHead(200, { "content-type": "application/json" }); return res.end('{"hosted":true}'); }
    if (req.url === "/.env" && leakEnv) { res.writeHead(200, { "content-type": "text/plain" }); return res.end("DATABASE_URL=postgres://shop:hunter2@db/shop\n"); }
    if (req.url !== "/") { res.writeHead(404); return res.end("not found"); }
    res.writeHead(200, { "content-type": "text/html", "x-protected-by": "Lucent Shield" });
    res.end("<!doctype html><title>Shop</title>");
  });
  await new Promise<void>((r) => bc.listen(0, "127.0.0.1", r));
  bcUrl = `http://127.0.0.1:${(bc.address() as { port: number }).port}`;
  dataDir = mkdtempSync(join(tmpdir(), "ls-det-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0", LUCENT_ALLOW_INTERNAL: "1", LUCENT_BASHCLOUD_URL: bcUrl };
  delete env.LUCENT_LIMITS;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); bc?.close(); rmSync(dataDir, { recursive: true, force: true }); });

test("signals become explained incidents; noise does not; people decide what is confirmed", async () => {
  const s = await call("/api/v1/sso/bashcloud", "POST", { token: msg("sso", { app: app() }) });
  const cookie = s.cookie;
  const integ = await call("/api/v1/integrations/bashcloud/integrate", "POST", {}, cookie);
  assert.equal(integ.data?.ok, true, JSON.stringify(integ) + JSON.stringify(s));
  const incidents = async (status = "active") => (await call(`/api/v1/incidents?status=${status}`, "GET", undefined, cookie)).data;

  // A handful of blocked probes is the internet's background noise: kept, but no incident.
  assert.equal((await send("shield.attacks", attacks(3, 3))).data.incident, null);
  assert.equal((await incidents()).total, 0);
  assert.equal((await call("/api/v1/incidents/metrics", "GET", undefined, cookie)).data.attacksBlocked24h, 3);

  // A sustained attack from one source opens one incident; more of it joins the same one.
  const first = await send("shield.attacks", attacks(40, 40));
  assert.ok(first.data.incident);
  await send("shield.attacks", attacks(10, 10));
  let list = await incidents();
  assert.equal(list.total, 1);
  let inc = (await call(`/api/v1/incidents/${first.data.incident}`, "GET", undefined, cookie)).data.incident;
  assert.equal(inc.classification, "suspicious_activity");
  assert.equal(inc.severity, "medium");
  assert.equal(inc.signals, 2);
  assert.equal(inc.diagnosis.method, "rules");
  assert.ok(inc.diagnosis.alternatives.length >= 1 && inc.diagnosis.nextSteps.length >= 1);
  assert.match(inc.diagnosis.summary, /50 attack requests/);
  // Attacks let through in watch mode raise it and ask for a person.
  await send("shield.attacks", attacks(5, 2));
  inc = (await call(`/api/v1/incidents/${first.data.incident}`, "GET", undefined, cookie)).data.incident;
  assert.equal(inc.severity, "high");
  assert.equal(inc.diagnosis.humanReview.needed, true);
  assert.ok(inc.diagnosis.nextSteps.some((x: string) => /watch to block/.test(x)));
  assert.equal(inc.signalList[0].data.samples[0].path, "/?id=1 UNION SELECT <script>", "telemetry is kept as text, never as markup");

  // A crash soon after a deployment points at the new version.
  await send("deploy.succeeded", undefined, app("bbb2222"));
  const crash = await send("app.crashed", { error: "TypeError: cannot read properties of undefined", commit: "bbb2222" });
  const avail = (await call(`/api/v1/incidents/${crash.data.incident}`, "GET", undefined, cookie)).data.incident;
  assert.equal(avail.classification, "application_defect");
  assert.equal(avail.diagnosis.confidence.level, "high");
  assert.ok(avail.diagnosis.evidence.some((e: any) => /after version bbb2222/.test(e.text)));
  assert.ok(avail.diagnosis.nextSteps.some((x: string) => /Roll back/.test(x)));

  // A new serious weakness after that deployment.
  const asset = (await call("/api/assets", "GET", undefined, cookie)).data.assets[0];
  leakEnv = true;
  assert.equal((await call(`/api/assets/${asset.id}/scan`, "POST", { authorized: true }, cookie)).status, 200);
  list = await incidents();
  const weak = list.incidents.find((i: any) => i.rule === "weakness");
  assert.ok(weak, "a new critical finding after a deployment opens an incident");
  assert.equal(weak.severity, "critical");
  assert.match(weak.diagnosis.title, /after a deployment/);

  // People handle it. Confirming needs a reason; resolving something high needs a note.
  const p = `/api/v1/incidents/${first.data.incident}`;
  assert.equal((await call(p, "PATCH", { classification: "confirmed_incident" }, cookie)).status, 400);
  assert.equal((await call(p, "PATCH", { classification: "confirmed_incident", note: "Access log shows rows read from the users table." }, cookie)).data.incident.classification, "confirmed_incident");
  await send("shield.attacks", attacks(30, 30));
  assert.equal((await call(p, "GET", undefined, cookie)).data.incident.classification, "confirmed_incident", "rules never overwrite a person's classification");
  assert.equal((await call(p, "PATCH", { status: "resolved" }, cookie)).status, 400);
  const done = (await call(p, "PATCH", { status: "resolved", note: "Shield set to block; password reset for all users." }, cookie)).data.incident;
  assert.equal(done.status, "resolved");
  assert.ok(done.timeline.some((e: any) => e.kind === "classified") && done.timeline.some((e: any) => e.kind === "status"));
  const ledger = (await call("/api/v1/ledger?limit=200", "GET", undefined, cookie)).data.entries.map((e: any) => e.action);
  assert.ok(ledger.includes("incident.confirmed") && ledger.includes("incident.resolved") && ledger.includes("incident.opened"));
  assert.equal((await call("/api/v1/incidents/metrics", "GET", undefined, cookie)).data.resolved90, 1);

  // A new incident rings the bell; other organisations see nothing.
  assert.ok((await call("/api/alerts", "GET", undefined, cookie)).data.alerts.some((a: any) => a.type === "incident"));
  const other = (await call("/api/signup", "POST", { name: "Eve", email: "eve@example.com", password: "Eve-Long-Password-1" })).cookie;
  assert.equal((await call(p, "GET", undefined, other)).status, 404);
  assert.equal((await call(p, "PATCH", { status: "open" }, other)).status, 404);
  // Telemetry about an app Lucent Shield does not know is ignored.
  assert.equal((await send("app.crashed", { error: "x" }, { ...app(), id: "svc_unknown" })).data.ignored, true);
});
