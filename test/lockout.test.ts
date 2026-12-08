// The account lock-out: after two warnings, Bash Cloud's shield tells Lucent Shield which
// session attacked it, and Lucent Shield switches that account off. Only Bash Cloud (which
// holds the key) can send this, and admin accounts are never locked.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, "..");
const KEY = "k".repeat(64);
const ADMIN = { email: "owner@example.com", password: "Admin-Staple-Lantern-4" };
let proc: ChildProcess, base = "", dataDir = "";

before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "ls-lock-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], {
    env: { ...process.env, PORT: String(port), LUCENT_REQUIRE_2FA: "0", LUCENT_ADMIN_EMAIL: ADMIN.email, LUCENT_ADMIN_PASSWORD: ADMIN.password, LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", BASHCLOUD_SHIELD_KEY: KEY },
    stdio: "ignore",
  });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); rmSync(dataDir, { recursive: true, force: true }); });

const lockout = (cookie: string, key = KEY) => fetch(base + "/.well-known/bash-cloud/lockout", { method: "POST", headers: { "content-type": "application/json", cookie, "x-bashcloud-shield-key": key }, body: "{}" });
async function login(email: string, password: string) {
  const r = await fetch(base + "/api/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email, password }) });
  return { status: r.status, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0], data: await r.json().catch(() => null) };
}

test("Bash Cloud's lock-out switches the attacker's account off; nobody else can send it", async () => {
  const pw = "Mallory-Correct-Horse-9";
  const su = await fetch(base + "/api/signup", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: "Mallory", email: "mallory@example.com", password: pw, terms: true }) });
  assert.equal(su.status, 200, "signed up");
  const cookie = (su.headers.get("set-cookie") ?? "").split(";")[0];
  assert.equal((await fetch(base + "/api/assets", { headers: { cookie } })).status, 200);

  // Without Bash Cloud's key, the address does not exist.
  assert.equal((await lockout(cookie, "x".repeat(64))).status, 404);
  assert.equal((await fetch(base + "/.well-known/bash-cloud/lockout", { method: "POST", headers: { cookie } })).status, 404);
  assert.equal((await fetch(base + "/api/assets", { headers: { cookie } })).status, 200, "still signed in");

  const r = await lockout(cookie);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).locked, true);
  assert.equal((await fetch(base + "/api/assets", { headers: { cookie } })).status, 401, "signed out at once");
  const again = await login("mallory@example.com", pw);
  assert.equal(again.status, 403, "cannot sign back in, from any browser or phone");
  assert.match(again.data.error, /locked out because it attacked this site again after two warnings/);

  // The admin is never locked this way, and can switch the account back on.
  const adm = await fetch(base + "/api/signup", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: "Saleem", email: ADMIN.email, password: ADMIN.password, terms: true }) });
  assert.equal(adm.status, 200);
  const admin = { cookie: (adm.headers.get("set-cookie") ?? "").split(";")[0] };
  const notAdmin = await lockout(admin.cookie);
  assert.equal((await notAdmin.json()).locked, false);
  assert.equal((await fetch(base + "/api/assets", { headers: { cookie: admin.cookie } })).status, 200);
  const users = await (await fetch(base + "/api/admin/overview", { headers: { cookie: admin.cookie } })).json();
  const m = users.users.find((u: any) => u.email === "mallory@example.com");
  assert.ok(m.disabled, "shown as switched off on the admin page");
  const on = await fetch(base + `/api/admin/users/${m.id}/enable`, { method: "POST", headers: { cookie: admin.cookie, "content-type": "application/json", origin: base }, body: JSON.stringify({ reason: "Checked: it was a test" }) });
  assert.equal(on.status, 200);
  assert.equal((await login("mallory@example.com", pw)).status, 200, "back in after the admin switched it on");
});
