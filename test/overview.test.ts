// The Overview's figures come from real records: nothing is shown before there
// is something behind it, departments limit what is counted, and search finds
// only what the person may see.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

let proc: ChildProcess, base = "", dataDir = "";
before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "ls-ov-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0" };
  delete env.LUCENT_LIMITS;
  proc = spawn(process.execPath, [...process.execArgv, join(import.meta.dirname, "..", "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); rmSync(dataDir, { recursive: true, force: true }); });
async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, data: await r.json().catch(() => null), cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}
const person = async (n: string) => (await call("/api/signup", "POST", { name: n, email: `${n.toLowerCase()}@example.com`, password: `${n}-Long-Password-1` })).cookie;

test("overview: real figures only, limited by department; search respects access", async () => {
  const ada = await person("Ada");
  let o = (await call("/api/v1/overview", "GET", undefined, ada)).data;
  assert.equal(o.assets.total, 0);
  assert.equal(o.posture, null, "no percentage before anything is assessed");
  assert.equal(o.repairs.successPercent, null);
  assert.equal(o.findings.meanDaysToFix, null);
  assert.equal(o.scans.last, null);
  assert.equal(o.compliance.length, 4);
  assert.ok(o.compliance.every((c: any) => !("compliant" in c) && c.total > 0));

  await call("/api/orgs", "POST", { name: "Kola Bank" }, ada);
  const retail = (await call("/api/v1/departments", "POST", { name: "Retail" }, ada)).data.department;
  const mk = async (name: string, departmentId?: string) => (await call("/api/assets", "POST", { name, kind: "repo", target: `https://github.com/kola/${name}`, authorized: true, departmentId }, ada)).data.asset;
  const a = await mk("cards-api", retail.id), b = await mk("treasury-core");
  // Give each a past assessment straight in the database (no network here).
  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  const at = new Date().toISOString();
  const setScan = (id: string, shield: string, counts: object) => db.prepare("UPDATE assets SET doc = json_set(doc, '$.lastScanAt', ?, '$.shield', ?, '$.counts', json(?)) WHERE id = ?").run(at, shield, JSON.stringify({ critical: 0, high: 0, medium: 0, low: 0, info: 0, ...counts }), id);
  setScan(a.id, "secure", {}); setScan(b.id, "exposed", { critical: 1 });
  db.close();
  o = (await call("/api/v1/overview", "GET", undefined, ada)).data;
  assert.deepEqual(o.posture, { percent: 50, of: 2 });
  assert.equal(o.assets.health.healthy, 1);
  assert.equal(o.assets.health.critical, 1);
  assert.equal(o.assets.groups.code.count, 2);
  assert.equal(o.assets.addedLast7Days, 2);
  assert.ok(o.activity.some((e: any) => /Added cards-api/.test(e.text)));

  // Someone limited to Retail sees only Retail's numbers, and no compliance.
  await call("/api/orgs/current/invites", "POST", { email: "bola@example.com", role: "viewer" }, ada);
  const bola = await person("Bola");
  const inv = (await call("/api/auth", "GET", undefined, bola)).data.invites[0];
  await call(`/api/invites/${inv.id}/accept`, "POST", {}, bola);
  const bid = (await call("/api/orgs/current/members", "GET", undefined, ada)).data.members.find((m: any) => m.email === "bola@example.com").userId;
  await call(`/api/v1/departments/${retail.id}/members`, "POST", { userId: bid }, ada);
  await call(`/api/orgs/current/members/${bid}`, "PATCH", { scoped: true }, ada);
  const ob = (await call("/api/v1/overview", "GET", undefined, bola)).data;
  assert.equal(ob.assets.total, 1);
  assert.deepEqual(ob.posture, { percent: 100, of: 1 });
  assert.equal(ob.compliance, null);
  assert.equal(ob.ledger, null);
  assert.ok(!JSON.stringify(ob).includes("treasury-core"));

  // Search.
  assert.deepEqual((await call("/api/v1/search?q=treasury", "GET", undefined, ada)).data.assets.map((x: any) => x.name), ["treasury-core"]);
  assert.equal((await call("/api/v1/search?q=treasury", "GET", undefined, bola)).data.assets.length, 0);
  assert.equal((await call("/api/v1/search?q=t", "GET", undefined, ada)).data.assets.length, 0, "at least two letters");
  const out = await person("Eze");
  assert.equal((await call("/api/v1/search?q=cards", "GET", undefined, out)).data.assets.length, 0);
});
