// Passkeys: log in with a fingerprint, face or device PIN.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SoftPasskey } from "./softauth.ts";

const ROOT = join(import.meta.dirname, "..");
let proc: ChildProcess, base = "", dataDir = "";
async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, data: await r.json().catch(() => null), cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}
before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "ls-pk-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000" };
  delete env.LUCENT_REQUIRE_2FA;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); rmSync(dataDir, { recursive: true, force: true }); });

test("a passkey secures a new account, logs in alone or after the password, and is refused elsewhere", async () => {
  const s = await call("/api/signup", "POST", { name: "Ngozi", email: "ngozi@example.com", password: "Ngozi-Long-Password-1" });
  const cookie = s.cookie;
  assert.equal((await call("/api/assets", "GET", undefined, cookie)).data.code, "2fa_required");
  const phone = new SoftPasskey();
  const o = await call("/api/account/passkeys/options", "POST", {}, cookie);
  assert.equal(o.status, 200, JSON.stringify(o.data));
  const add = await call("/api/account/passkeys", "POST", { credential: phone.create(o.data.options, base), name: "Ngozi's phone" }, cookie);
  assert.equal(add.status, 200, JSON.stringify(add.data));
  assert.equal(add.data.user.passkeys.length, 1);
  assert.equal((await call("/api/assets", "GET", undefined, cookie)).status, 200, "a passkey counts as two-step login");
  assert.equal((await call("/api/account/passkeys/options", "POST", { password: "nope" }, cookie)).status, 400, "adding another needs the password");

  // Alone.
  const lo = await call("/api/login/passkey/options", "POST", {});
  const li = await call("/api/login/passkey", "POST", { credential: phone.get(lo.data.options, base) });
  assert.equal(li.status, 200, JSON.stringify(li.data));
  assert.equal((await call("/api/auth", "GET", undefined, li.cookie)).data.user.email, "ngozi@example.com");

  // After the password.
  const pw = await call("/api/login", "POST", { email: "ngozi@example.com", password: "Ngozi-Long-Password-1" });
  assert.deepEqual(pw.data.methods, { code: false, passkey: true });
  const so = await call("/api/login/passkey/options", "POST", { ticket: pw.data.ticket });
  assert.equal(so.data.options.allowCredentials.length, 1);
  const fin = await call("/api/login/passkey", "POST", { ticket: pw.data.ticket, credential: phone.get(so.data.options, base) });
  assert.equal(fin.status, 200, JSON.stringify(fin.data));

  // A fake login page cannot use it.
  const lo2 = await call("/api/login/passkey/options", "POST", {});
  assert.match((await call("/api/login/passkey", "POST", { credential: phone.get(lo2.data.options, "https://lucent-shield-login.ng") })).data.error, /different website/);

  // Removed: it no longer logs in.
  const id = add.data.user.passkeys[0].id;
  assert.equal((await call(`/api/account/passkeys/${id}`, "DELETE", undefined, cookie)).data.user.passkeys.length, 0);
  const lo3 = await call("/api/login/passkey/options", "POST", {});
  assert.match((await call("/api/login/passkey", "POST", { credential: phone.get(lo3.data.options, base) })).data.error, /not linked/);
});
