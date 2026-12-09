// Self-Healer's rules: who may approve what, critical assets, automatic runs only
// when the policy allows, emergency switches, retries, idempotency, isolation,
// and repairs suggested by Detective. Bash Cloud is a stand-in here that checks
// Lucent Shield's signature on every request.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { generateKeyPairSync, sign, verify, createPublicKey, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, "..");
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
let proc: ChildProcess, bc: Server, base = "", bcUrl = "", dataDir = "";
const actions: any[] = [];
let failNext = 0;

const token = (p: Record<string, unknown>) => { const b = Buffer.from(JSON.stringify(p)).toString("base64url"); return `bc1.${b}.${sign(null, Buffer.from(`bc1.${b}`), privateKey).toString("base64url")}`; };
const msg = (typ: string, sub: string, email: string, extra: Record<string, unknown> = {}) => { const iat = Math.floor(Date.now() / 1000); return token({ iss: "bashcloud", aud: "lucent-shield", typ, iat, exp: iat + 120, jti: randomUUID(), sub, email, email_verified: true, name: email.split("@")[0], ...extra }); };
const app = (commit: string) => ({ id: "svc_h", slug: "h", name: "Shop", url: bcUrl, domains: [], commit });

async function call(path: string, method = "GET", body?: unknown, cookie = "", raw?: string) {
  const r = await fetch(base + path, { method, headers: { ...(body || raw ? { "content-type": raw ? "text/plain" : "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: raw ?? (body ? JSON.stringify(body) : undefined) });
  return { status: r.status, data: await r.json().catch(() => null), cookie: (r.headers.getSetCookie?.() ?? []).map((c) => c.split(";")[0]).find((c) => c.startsWith("ls=")) ?? "" };
}
const settle = async (cookie: string, id: string) => {
  for (let i = 0; i < 100; i++) {
    const r = (await call(`/api/v1/remediations/${id}`, "GET", undefined, cookie)).data.remediation;
    if (!["approved", "executing"].includes(r.status)) return r;
    await new Promise((res) => setTimeout(res, 100));
  }
  throw new Error("did not settle");
};

before(async () => {
  bc = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", async () => {
      if (req.url === "/.well-known/bashcloud-signing-key") { res.writeHead(200, { "content-type": "application/json" }); return res.end(JSON.stringify({ alg: "Ed25519", key: (publicKey.export({ format: "der", type: "spki" }) as Buffer).toString("base64") })); }
      if (req.url?.startsWith("/api/public/hosted")) { res.writeHead(200, { "content-type": "application/json" }); return res.end('{"hosted":true}'); }
      if (req.url === "/api/lucent/actions") {
        // Like Bash Cloud: check Lucent Shield's signature with its published key.
        const k = await (await fetch(base + "/.well-known/lucent-signing-key")).json();
        const [v, b, s] = body.split(".");
        const ok = (v === "ls1" || v === "ls2") && verify(null, Buffer.from(`${v}.${b}`), createPublicKey({ key: Buffer.from(k.key, "base64"), format: "der", type: "spki" }), Buffer.from(s, "base64url"));
        if (!ok) { res.writeHead(401); return res.end('{"ok":false,"error":"bad signature"}'); }
        const a = JSON.parse(Buffer.from(b, "base64url").toString("utf8"));
        actions.push(a);
        if (failNext > 0) { failNext--; res.writeHead(503, { "content-type": "application/json" }); return res.end('{"ok":false,"error":"busy"}'); }
        res.writeHead(200, { "content-type": "application/json" });
        return res.end(JSON.stringify({ ok: true, result: {}, before: { shieldMode: "watch", commit: "cccc333", running: true } }));
      }
      if (req.url !== "/") { res.writeHead(404); return res.end(); }
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<title>Shop</title>");
    });
  });
  await new Promise<void>((r) => bc.listen(0, "127.0.0.1", r));
  bcUrl = `http://127.0.0.1:${(bc.address() as { port: number }).port}`;
  dataDir = mkdtempSync(join(tmpdir(), "ls-heal-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0", LUCENT_ALLOW_INTERNAL: "1", LUCENT_BASHCLOUD_URL: bcUrl, LUCENT_HEALTH_WAIT_MS: "1000", LUCENT_ADMIN_EMAIL: "boss@example.com", LUCENT_ADMIN_PASSWORD: "Boss-Long-Password-1" };
  delete env.LUCENT_LIMITS; delete env.LUCENT_AUTOMATION;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); bc?.close(); rmSync(dataDir, { recursive: true, force: true }); });

test("who may approve what, critical assets, policy, switches, retries and Detective's suggestions", async () => {
  // The owner arrives from Bash Cloud and connects the app.
  const owner = (await call("/api/v1/sso/bashcloud", "POST", { token: msg("sso", "usr_own", "own@example.com", { app: app("bbbb222") }) })).cookie;
  assert.equal((await call("/api/v1/integrations/bashcloud/integrate", "POST", {}, owner)).data.ok, true);
  const assetId = (await call("/api/assets", "GET", undefined, owner)).data.assets[0].id;
  const prop = (cookie: string, body: Record<string, unknown>) => call("/api/v1/remediations", "POST", { assetId, reason: "Testing the rules.", ...body }, cookie);

  // Low risk: one approval. Proposing the same thing twice gives the same record.
  const a1 = (await prop(owner, { action: "shield.block" })).data.remediation;
  assert.equal(a1.risk, "low");
  assert.equal(a1.status, "proposed");
  assert.equal((await prop(owner, { action: "shield.block" })).data.remediation.id, a1.id, "idempotent");
  const done = await settle(owner, (await call(`/api/v1/remediations/${a1.id}/approve`, "POST", {}, owner)).data.remediation.id);
  assert.equal(done.status, "succeeded");
  assert.equal(actions.at(-1).action, "shield.block");
  assert.equal(actions.at(-1).sub, "usr_own", "Bash Cloud is told whose app it is");
  assert.deepEqual(done.rollbackRef, { action: "shield.set", params: { mode: "watch" }, note: "put the shield back to watch." });
  assert.ok(done.validation.ok && done.health.before && done.health.after);

  // High risk: the proposer cannot approve their own.
  const iso = (await prop(owner, { action: "isolate" })).data.remediation;
  assert.equal(iso.risk, "high");
  assert.match((await call(`/api/v1/remediations/${iso.id}/approve`, "POST", {}, owner)).data.error, /Someone other than the person who proposed it/);
  assert.equal((await call(`/api/v1/remediations/${iso.id}/cancel`, "POST", { reason: "Not needed" }, owner)).data.remediation.status, "cancelled");

  // A failure at Bash Cloud is retried once, then recorded; nothing else is attempted.
  failNext = 5;
  const before = actions.length;
  const rs = (await prop(owner, { action: "restart" })).data.remediation;
  const failed = await settle(owner, (await call(`/api/v1/remediations/${rs.id}/approve`, "POST", {}, owner)).data.remediation.id);
  assert.equal(failed.status, "failed");
  assert.equal(failed.execution.attempts, 2);
  assert.equal(actions.length - before, 2, "exactly two attempts");
  failNext = 0;

  // Critical asset: two different owners or admins, not the proposer, and a recovery plan.
  assert.equal((await call("/api/v1/automation", "PATCH", { criticalAssets: [assetId] }, owner)).data.policy.criticalAssets[0], assetId);
  const crit = (await prop(owner, { action: "restart" })).data.remediation;
  assert.equal(crit.risk, "critical");
  assert.equal(crit.policy.approvalsNeeded, 2);
  assert.match((await call(`/api/v1/remediations/${crit.id}/approve`, "POST", {}, owner)).data.error, /Someone other/);
  await call("/api/v1/automation", "PATCH", { criticalAssets: [] }, owner);

  // Policy: low-risk repairs proposed by Detective may run at once, if the organisation says so.
  assert.equal((await call("/api/v1/automation", "PATCH", { autoLow: true }, owner)).data.policy.autoLow, true);
  // Detective: attacks got through in watch mode, so it proposes blocking; the policy lets it run.
  const now = new Date().toISOString();
  const ev = await call("/api/v1/integrations/bashcloud/events", "POST", undefined, "", msg("event", "usr_own", "own@example.com", { app: app("bbbb222"), event: { type: "shield.attacks" }, data: { total: 30, blocked: 20, mode: "watch", from: now, to: now, byKind: { attack: 30 }, byRule: { "SQL injection (UNION SELECT)": 30 }, sources: [{ ip: "203.0.113.7", count: 30 }], samples: [] } }));
  const incId = ev.data.incident;
  const sug = (await call(`/api/v1/remediations?incident=${incId}`, "GET", undefined, owner)).data.remediations[0];
  assert.equal(sug.action, "shield.block");
  assert.equal(sug.proposedBy.email, "Detective");
  assert.equal(sug.policy.decision, "auto");
  assert.equal((await settle(owner, sug.id)).status, "succeeded");

  // Detective: a crash right after a deployment proposes rolling back to the version before (medium: waits for approval).
  await call("/api/v1/integrations/bashcloud/events", "POST", undefined, "", msg("event", "usr_own", "own@example.com", { app: app("dddd444"), event: { type: "deploy.succeeded" } }));
  const crash = await call("/api/v1/integrations/bashcloud/events", "POST", undefined, "", msg("event", "usr_own", "own@example.com", { app: app("dddd444"), event: { type: "app.crashed" }, data: { error: "TypeError: x is undefined", commit: "dddd444" } }));
  const rb = (await call(`/api/v1/remediations?incident=${crash.data.incident}`, "GET", undefined, owner)).data.remediations[0];
  assert.equal(rb.action, "rollback");
  assert.equal(rb.params.commit, "bbbb222", "back to the version that ran before");
  assert.equal(rb.status, "proposed", "medium risk waits for a person");

  // The platform admin's switch stops everything, everywhere.
  const boss = (await call("/api/signup", "POST", { name: "Boss", email: "boss@example.com", password: "Boss-Long-Password-1" })).cookie;
  assert.equal((await call("/api/admin/automation", "POST", { enabled: false }, owner)).status, 403);
  assert.equal((await call("/api/admin/automation", "POST", { enabled: false }, boss)).data.globalOff, true);
  const n = actions.length;
  assert.equal((await call(`/api/v1/remediations/${rb.id}/approve`, "POST", {}, owner)).data.remediation.status !== "succeeded", true);
  assert.equal((await settle(owner, rb.id)).status, "blocked");
  assert.equal(actions.length, n, "nothing reached Bash Cloud");
  await call("/api/admin/automation", "POST", { enabled: true }, boss);

  // Another organisation sees and touches nothing.
  const eve = (await call("/api/signup", "POST", { name: "Eve", email: "eve@example.com", password: "Eve-Long-Password-1" })).cookie;
  assert.equal((await call(`/api/v1/remediations/${rb.id}`, "GET", undefined, eve)).status, 404);
  assert.equal((await call(`/api/v1/remediations/${rb.id}/approve`, "POST", {}, eve)).status, 404);
  assert.equal((await call("/api/v1/remediations", "POST", { assetId, action: "restart", reason: "Nothing to see here" }, eve)).status, 404);
});
