// Departments and delegated administration: members limited to their
// departments see only those assets; leads run their part of the organisation
// but cannot reach outside it, promote themselves, or change roles.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, "..");
let proc: ChildProcess, base = "", dataDir = "";

async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, data: await r.json().catch(() => null), cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}
before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "ls-dept-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0" };
  delete env.LUCENT_LIMITS;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); rmSync(dataDir, { recursive: true, force: true }); });

const person = async (name: string) => (await call("/api/signup", "POST", { name, email: `${name.toLowerCase()}@example.com`, password: `${name}-Long-Password-1` })).cookie;
const join_ = async (c: string) => { const i = (await call("/api/auth", "GET", undefined, c)).data.invites[0]; assert.equal((await call(`/api/invites/${i.id}/accept`, "POST", {}, c)).status, 200); };
const repo = async (c: string, name: string, departmentId?: string) => call("/api/assets", "POST", { name, kind: "repo", target: `https://github.com/kola/${name}`, authorized: true, departmentId }, c);
const names = async (c: string) => (await call("/api/assets", "GET", undefined, c)).data.assets.map((a: any) => a.name).sort();

test("departments: limited members, delegated leads, and no way out of the department", async () => {
  const ada = await person("Ada"), bola = await person("Bola"), chi = await person("Chi"), dan = await person("Dan"), out = await person("Eze");
  await call("/api/orgs", "POST", { name: "Kola Bank" }, ada);
  const mk = async (name: string, parentId?: string, c = ada) => call("/api/v1/departments", "POST", { name, parentId }, c);
  const retail = (await mk("Retail")).data.department, treasury = (await mk("Treasury")).data.department;
  const cards = (await mk("Cards", retail.id)).data.department;
  assert.equal((await mk("retail")).status, 400, "no two siblings with the same name");
  let deep = cards.id;
  for (const n of ["L3", "L4"]) deep = (await mk(n, deep)).data.department.id;
  assert.equal((await mk("L5", deep)).status, 400, "at most four levels");

  const a = (await repo(ada, "cards-api", cards.id)).data.asset, b = (await repo(ada, "treasury-core", treasury.id)).data.asset;
  await repo(ada, "unsorted");

  // Bola: security, lead of Retail, limited to his departments.
  await call("/api/orgs/current/invites", "POST", { email: "bola@example.com", role: "security" }, ada); await join_(bola);
  await call("/api/orgs/current/invites", "POST", { email: "dan@example.com", role: "viewer" }, ada); await join_(dan);
  const members = (await call("/api/orgs/current/members", "GET", undefined, ada)).data.members;
  const uid = (e: string) => members.find((m: any) => m.email === e)?.userId;
  assert.equal((await call(`/api/v1/departments/${retail.id}/members`, "POST", { userId: uid("dan@example.com"), lead: true }, ada)).status, 400, "a viewer cannot lead");
  assert.equal((await call(`/api/v1/departments/${retail.id}/members`, "POST", { userId: uid("bola@example.com"), lead: true }, ada)).status, 200);
  assert.equal(await names(bola).then((x) => x.length), 3, "not limited yet: sees everything");
  assert.equal((await call(`/api/orgs/current/members/${uid("bola@example.com")}`, "PATCH", { scoped: true }, ada)).status, 200);
  assert.equal((await call(`/api/orgs/current/members/${uid("ada@example.com")}`, "PATCH", { scoped: true }, ada)).status, 400, "owners are never limited");

  // Limited: only Retail and below.
  assert.deepEqual(await names(bola), ["cards-api"]);
  assert.equal((await call(`/api/assets/${b.id}`, "GET", undefined, bola)).status, 404);
  assert.equal((await call(`/api/assets/${b.id}/scan`, "POST", { authorized: true }, bola)).status, 404);
  assert.equal((await call("/api/v1/remediations", "POST", { assetId: b.id, action: "restart", reason: "test it" }, bola)).status, 404);
  assert.equal((await call("/api/v1/findings", "GET", undefined, bola)).status, 200);
  assert.equal((await call("/api/v1/incidents/metrics", "GET", undefined, bola)).status, 200);
  assert.equal((await call("/api/v1/ledger", "GET", undefined, bola)).data.code, "department_scope");
  assert.equal((await call("/api/v1/compliance", "GET", undefined, bola)).status, 403);
  const auth = (await call("/api/auth", "GET", undefined, bola)).data.departments;
  assert.equal(auth.limited, true);
  assert.deepEqual(auth.forAssets.map((d: any) => d.name).sort(), ["Cards", "L3", "L4", "Retail"]);
  const seen = (await call("/api/v1/departments", "GET", undefined, bola)).data.departments.map((d: any) => d.name);
  assert.ok(!seen.includes("Treasury"), "other departments are invisible");
  assert.equal((await call(`/api/v1/departments/${treasury.id}`, "PATCH", { name: "Mine" }, bola)).status, 404);

  // New assets must go into one of his departments.
  assert.equal((await repo(bola, "x")).status, 400);
  assert.equal((await repo(bola, "x", treasury.id)).status, 400);
  assert.equal((await repo(bola, "cards-web", cards.id)).status, 200);

  // Delegated: he creates inside Retail, not at the top; renames below him, not his own.
  assert.equal((await mk("Branches", undefined, bola)).status, 403);
  const loans = (await mk("Loans", retail.id, bola)).data.department;
  assert.ok(loans?.id);
  assert.equal((await call(`/api/v1/departments/${loans.id}`, "PATCH", { name: "Lending" }, bola)).status, 200);
  assert.equal((await call(`/api/v1/departments/${retail.id}`, "PATCH", { name: "Bola's" }, bola)).status, 403);
  assert.equal((await call(`/api/v1/departments/${loans.id}`, "DELETE", undefined, bola)).status, 403, "only owners and admins delete");

  // He invites into his department, never above his own role; the person arrives limited.
  assert.equal((await call(`/api/v1/departments/${cards.id}/invites`, "POST", { email: "chi@example.com", role: "admin" }, bola)).status, 400);
  assert.equal((await call(`/api/v1/departments/${treasury.id}/invites`, "POST", { email: "chi@example.com", role: "viewer" }, bola)).status, 404);
  assert.equal((await call(`/api/v1/departments/${cards.id}/invites`, "POST", { email: "chi@example.com", role: "security" }, bola)).status, 200);
  await join_(chi);
  assert.deepEqual(await names(chi), ["cards-api", "cards-web"]);
  const chiId = (await call("/api/orgs/current/members", "GET", undefined, ada)).data.members.find((m: any) => m.email === "chi@example.com");
  assert.equal(chiId.scoped, true);
  assert.equal(chiId.departments[0].name, "Cards");

  // He names Chi lead of Cards (below him); Chi cannot name leads in Cards or reach Retail.
  assert.equal((await call(`/api/v1/departments/${cards.id}/members`, "POST", { userId: chiId.userId, lead: true }, bola)).status, 200);
  assert.equal((await call(`/api/v1/departments/${cards.id}/members`, "POST", { userId: uid("dan@example.com"), lead: true }, chi)).status, 403, "a lead does not name leads beside themselves");
  assert.equal((await call(`/api/v1/departments/${retail.id}/members/${uid("bola@example.com")}`, "DELETE", undefined, chi)).status, 404);
  assert.equal((await call(`/api/v1/departments/${cards.id}/members`, "POST", { userId: uid("dan@example.com") }, chi)).status, 200, "a lead adds members");
  // Nobody below an admin changes roles or limits.
  assert.equal((await call(`/api/orgs/current/members/${chiId.userId}`, "PATCH", { scoped: false }, bola)).status, 403);
  assert.equal((await call(`/api/orgs/current/members/${chiId.userId}`, "PATCH", { role: "admin" }, bola)).status, 403);

  // Moving assets: only between departments he leads.
  assert.equal((await call("/api/v1/departments/assign", "POST", { assetId: a.id, departmentId: loans.id }, bola)).status, 200);
  assert.deepEqual(await names(chi), ["cards-web"], "Chi no longer sees it");
  assert.equal((await call("/api/v1/departments/assign", "POST", { assetId: a.id, departmentId: treasury.id }, bola)).status, 403);
  assert.equal((await call("/api/v1/departments/assign", "POST", { assetId: b.id, departmentId: loans.id }, bola)).status, 404);

  // Deleting: not with departments inside; otherwise assets move up.
  assert.equal((await call(`/api/v1/departments/${retail.id}`, "DELETE", undefined, ada)).status, 400);
  const del = await call(`/api/v1/departments/${loans.id}`, "DELETE", undefined, ada);
  assert.equal(del.data.movedAssets, 1);
  assert.equal((await call(`/api/assets/${a.id}`, "GET", undefined, ada)).data.asset.departmentId, retail.id);

  // Lifting the limit; leaving the organisation removes department places.
  assert.equal((await call(`/api/orgs/current/members/${uid("bola@example.com")}`, "PATCH", { scoped: false }, ada)).status, 200);
  assert.equal((await names(bola)).length, 4);
  assert.equal((await call(`/api/orgs/current/members/${chiId.userId}`, "DELETE", undefined, ada)).status, 200);
  const cardsNow = (await call("/api/v1/departments", "GET", undefined, ada)).data.departments.find((d: any) => d.id === cards.id);
  assert.ok(!cardsNow.members.some((m: any) => m.email === "chi@example.com"));
  // Making someone an admin lifts their limit.
  await call(`/api/orgs/current/members/${uid("dan@example.com")}`, "PATCH", { scoped: true }, ada);
  await call(`/api/orgs/current/members/${uid("dan@example.com")}`, "PATCH", { role: "admin" }, ada);
  assert.equal((await names(dan)).length, 4);

  // Everything is in the ledger.
  const led = (await call("/api/v1/ledger?limit=200", "GET", undefined, ada)).data.entries.map((e: any) => e.action);
  for (const x of ["department.created", "department.lead-named", "member.limited-to-departments", "asset.department-changed", "department.deleted", "member.limit-lifted"]) assert.ok(led.includes(x), x);

  // Another organisation sees none of it.
  assert.equal((await call("/api/v1/departments", "GET", undefined, out)).data.departments.length, 0);
  assert.equal((await call(`/api/v1/departments/${retail.id}`, "PATCH", { name: "x" }, out)).status, 404);
  assert.equal((await call(`/api/v1/departments/${retail.id}/members`, "POST", { userId: "x", lead: false }, out)).status, 404);
});
