// Organisations and roles: every rule checked by the server, and no way into
// another organisation's data by changing an id.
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
  dataDir = mkdtempSync(join(tmpdir(), "ls-orgs-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0" };
  delete env.LUCENT_LIMITS;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); rmSync(dataDir, { recursive: true, force: true }); });

const person = async (name: string) => (await call("/api/signup", "POST", { name, email: `${name.toLowerCase()}@example.com`, password: `${name}-Long-Password-1` })).cookie;

test("teams: invitations, roles enforced by the server, separation of duties, and isolation", async () => {
  const owner = await person("Amaka");
  const viewer = await person("Bisi");
  const auditor = await person("Chika");
  const outsider = await person("Dayo");

  // The personal workspace is for one person.
  assert.equal((await call("/api/orgs/current/invites", "POST", { email: "bisi@example.com", role: "viewer" }, owner)).status, 400);
  const org = (await call("/api/orgs", "POST", { name: "Kola Bank Security" }, owner)).data.org;
  assert.equal((await call("/api/auth", "GET", undefined, owner)).data.org.id, org.id, "creating it switches to it");
  const repo = (await call("/api/assets", "POST", { name: "core", kind: "repo", target: "https://github.com/kola/core" }, owner)).data.asset;

  for (const [email, role] of [["bisi@example.com", "viewer"], ["chika@example.com", "auditor"]]) {
    assert.equal((await call("/api/orgs/current/invites", "POST", { email, role }, owner)).status, 200);
  }
  const inv = (c: string) => call("/api/auth", "GET", undefined, c).then((r) => r.data.invites[0]);
  assert.equal((await call(`/api/invites/${(await inv(viewer)).id}/accept`, "POST", {}, viewer)).status, 200);
  assert.equal((await call(`/api/invites/${(await inv(auditor)).id}/accept`, "POST", {}, auditor)).status, 200);
  // Someone else cannot accept an invitation that is not theirs.
  await call("/api/orgs/current/invites", "POST", { email: "someone@example.com", role: "admin" }, owner);
  const theirs = (await call("/api/orgs/current/members", "GET", undefined, owner)).data.invites.find((i: any) => i.email === "someone@example.com");
  assert.equal((await call(`/api/invites/${theirs.id}/accept`, "POST", {}, outsider)).status, 404);

  // A viewer sees the assets but changes nothing and cannot read the ledger.
  assert.equal((await call("/api/assets", "GET", undefined, viewer)).data.assets.length, 1);
  assert.equal((await call(`/api/assets/${repo.id}/scan`, "POST", { authorized: true }, viewer)).status, 403);
  assert.equal((await call("/api/assets", "POST", { name: "x", kind: "repo", target: "https://github.com/a/b" }, viewer)).status, 403);
  assert.equal((await call(`/api/assets/${repo.id}`, "DELETE", undefined, viewer)).status, 403);
  assert.equal((await call("/api/v1/ledger", "GET", undefined, viewer)).status, 403);
  assert.equal((await call("/api/orgs/current/invites", "POST", { email: "x@example.com", role: "viewer" }, viewer)).status, 403);
  // An auditor reads the ledger and exports it, but changes nothing.
  const led = await call("/api/v1/ledger", "GET", undefined, auditor);
  assert.equal(led.status, 200);
  assert.ok(led.data.entries.some((e: any) => e.action === "member.joined"));
  assert.ok(led.data.entries.every((e: any) => e.orgId === org.id), "only this organisation's entries");
  assert.equal((await call("/api/v1/ledger/export", "GET", undefined, auditor)).status, 200);
  assert.equal((await call(`/api/assets/${repo.id}/monitor`, "POST", { on: true, authorized: true }, auditor)).status, 403);

  // Roles: nobody changes their own; an admin cannot touch an owner; the last owner stays.
  const members = (await call("/api/orgs/current/members", "GET", undefined, owner)).data.members;
  const id = (email: string) => members.find((m: any) => m.email === email).userId;
  assert.equal((await call(`/api/orgs/current/members/${id("amaka@example.com")}`, "PATCH", { role: "viewer" }, owner)).status, 400, "not your own role");
  assert.equal((await call(`/api/orgs/current/members/${id("bisi@example.com")}`, "PATCH", { role: "admin" }, owner)).status, 200);
  assert.equal((await call(`/api/orgs/current/members/${id("amaka@example.com")}`, "PATCH", { role: "viewer" }, viewer)).status, 403, "an admin cannot demote an owner");
  assert.equal((await call(`/api/orgs/current/members/${id("bisi@example.com")}`, "PATCH", { role: "owner" }, viewer)).status, 400, "an admin cannot make owners");
  assert.equal((await call(`/api/orgs/current/members/${id("amaka@example.com")}`, "DELETE", undefined, owner)).status, 400, "the last owner cannot leave");

  // Isolation: the outsider changes ids in requests and gets nothing.
  assert.equal((await call(`/api/assets/${repo.id}`, "GET", undefined, outsider)).status, 404);
  assert.equal((await call(`/api/assets/${repo.id}/scan`, "POST", { authorized: true }, outsider)).status, 404);
  assert.equal((await call("/api/orgs/switch", "POST", { orgId: org.id }, outsider)).status, 404);
  assert.equal((await call("/api/assets", "GET", undefined, outsider)).data.assets.length, 0);
  assert.ok((await call("/api/v1/ledger", "GET", undefined, outsider)).data.entries.every((e: any) => e.orgId !== org.id));

  // Deleting the organisation needs its name typed, and only an owner can.
  assert.equal((await call("/api/orgs/current", "DELETE", { confirm: "Kola Bank Security" }, viewer)).status, 403);
  assert.equal((await call("/api/orgs/current", "DELETE", { confirm: "wrong" }, owner)).status, 400);
  assert.equal((await call("/api/orgs/current", "DELETE", { confirm: "Kola Bank Security" }, owner)).status, 200);
  assert.equal((await call(`/api/assets/${repo.id}`, "GET", undefined, viewer)).status, 404, "its assets went with it");
});
