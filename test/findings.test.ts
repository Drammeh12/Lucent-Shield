// Findings with a life: opened by a scan, worked on by people, confirmed fixed
// only by a later scan, reopened if they come back. Recorded in the ledger.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, "..");
let proc: ChildProcess, base = "", dataDir = "", code = "";
const KEY = ["AKIA", "Q7RZ4MNB2KX8WPLD"].join("");

async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, data: await r.json().catch(() => null), cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}
before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "ls-find-"));
  code = mkdtempSync(join(tmpdir(), "ls-code-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0", LUCENT_ADMIN_EMAIL: "boss@example.com", LUCENT_ADMIN_PASSWORD: "Boss-Long-Password-1" };
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); rmSync(dataDir, { recursive: true, force: true }); rmSync(code, { recursive: true, force: true }); });

test("a finding is opened by a scan, handled by people, confirmed fixed by a scan, and reopened if it returns", async () => {
  // The platform admin may scan a folder on the server, which keeps this test offline.
  const boss = (await call("/api/signup", "POST", { name: "Boss", email: "boss@example.com", password: "Boss-Long-Password-1" })).cookie;
  const team = (await call("/api/orgs", "POST", { name: "Kola Team" }, boss)).data.org;
  const dev = (await call("/api/signup", "POST", { name: "Dev", email: "dev@example.com", password: "Dev-Long-Password-1" })).cookie;
  await call("/api/orgs/current/invites", "POST", { email: "dev@example.com", role: "security" }, boss);
  const inv = (await call("/api/auth", "GET", undefined, dev)).data.invites[0];
  await call(`/api/invites/${inv.id}/accept`, "POST", {}, dev);
  const devId = (await call("/api/orgs/current/members", "GET", undefined, boss)).data.members.find((m: any) => m.email === "dev@example.com").userId;

  writeFileSync(join(code, "config.js"), `module.exports = { aws: "${KEY}" };\n`);
  const asset = (await call("/api/assets", "POST", { name: "core", kind: "repo", target: code, authorized: true }, boss)).data.asset;
  const scan = async () => assert.equal((await call(`/api/assets/${asset.id}/scan`, "POST", { authorized: true }, boss)).status, 200);
  await scan();

  let list = (await call("/api/v1/findings", "GET", undefined, boss)).data;
  const key = list.findings.find((f: any) => f.rule === "secret.aws-access-key");
  assert.ok(key, "the leaked key is a tracked finding");
  assert.equal(key.status, "open");
  assert.equal(key.assetName, "core");
  // Moving the code down a few lines does not make it a new finding.
  writeFileSync(join(code, "config.js"), `// settings\n\n\nmodule.exports = { aws: "${KEY}" };\n`);
  await scan();
  list = (await call("/api/v1/findings", "GET", undefined, boss)).data;
  assert.equal(list.findings.filter((f: any) => f.rule === "secret.aws-access-key").length, 1);

  // People work on it: assign, start, comment. Nobody can just declare it fixed.
  const path = `/api/v1/findings/${key.id}`;
  assert.equal((await call(path, "PATCH", { assigneeId: devId }, boss)).data.finding.assigneeEmail, "dev@example.com");
  assert.equal((await call(path, "PATCH", { status: "in_progress" }, dev)).data.finding.status, "in_progress");
  assert.match((await call(path, "PATCH", { status: "fixed" }, dev)).data.error, /only when an assessment no longer finds it/);
  assert.equal((await call(path, "PATCH", { status: "accepted", reason: "It is only a test key" }, dev)).status, 403, "only an owner or admin accepts a risk");
  assert.equal((await call(path, "PATCH", { status: "accepted", reason: "no" }, boss)).status, 400, "a reason is required");
  assert.equal((await call(`${path}/comments`, "POST", { text: "Rotating the key in AWS now." }, dev)).status, 200);
  assert.equal((await call("/api/v1/findings?assignee=me", "GET", undefined, dev)).data.total, 1);

  // The secret is removed; the next scan confirms the fix.
  writeFileSync(join(code, "config.js"), "module.exports = { aws: process.env.AWS_KEY };\n");
  await scan();
  let f = (await call(path, "GET", undefined, dev)).data.finding;
  assert.equal(f.status, "fixed");
  assert.ok(f.fixedAt);
  assert.deepEqual(f.history.map((e: any) => e.kind), ["opened", "assigned", "status", "comment", "fixed"]);
  const m = (await call("/api/v1/findings/metrics", "GET", undefined, boss)).data;
  assert.equal(m.fixedLast30, 1);
  assert.equal(m.fixesMeasured, 1);
  assert.equal(typeof m.meanDaysToFix, "number");

  // It comes back: reopened, with its history kept.
  writeFileSync(join(code, "config.js"), `module.exports = { aws: "${KEY}" };\n`);
  await scan();
  f = (await call(path, "GET", undefined, boss)).data.finding;
  assert.equal(f.status, "open");
  assert.equal(f.history.at(-1).kind, "reopened");
  assert.equal(f.assigneeEmail, "dev@example.com", "the owner is kept");

  // Risk accepted by the owner, with a reason, in the ledger.
  assert.equal((await call(path, "PATCH", { status: "accepted", reason: "Key is disabled in AWS; file kept for history." }, boss)).data.finding.status, "accepted");
  const ledger = (await call("/api/v1/ledger?limit=100", "GET", undefined, boss)).data.entries;
  assert.ok(ledger.some((e: any) => e.action === "finding.risk-accepted" && e.detail.reason.includes("disabled")));
  assert.ok(ledger.some((e: any) => e.action === "finding.assigned"));

  // Another organisation cannot see or touch it.
  const outsider = (await call("/api/signup", "POST", { name: "Eve", email: "eve@example.com", password: "Eve-Long-Password-1" })).cookie;
  assert.equal((await call(path, "GET", undefined, outsider)).status, 404);
  assert.equal((await call(path, "PATCH", { status: "open" }, outsider)).status, 404);
  assert.equal((await call("/api/v1/findings?status=all", "GET", undefined, outsider)).data.total, 0);
  assert.ok(team.id);
});
