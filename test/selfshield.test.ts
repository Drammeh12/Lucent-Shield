// Lucent Shield guarding its own front door: attacks on login/sign-up are
// blocked, escalate to a lock-out, and are logged, while normal use is untouched.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, "..");
let proc: ChildProcess, base = "", dir = "";
async function post(path: string, body: unknown, ff: string) {
  const r = await fetch(base + path, { method: "POST", headers: { "content-type": "application/json", origin: base, "user-agent": "Mozilla/5.0 Chrome/120", "x-forwarded-for": ff }, body: JSON.stringify(body) });
  return { status: r.status, data: await r.json().catch(() => ({})) };
}
before(async () => {
  dir = mkdtempSync(join(tmpdir(), "ls-self-"));
  const port = 21000 + Math.floor(Math.random() * 20000);
  base = `http://127.0.0.1:${port}`;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env: { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dir, LUCENT_TICK_MS: "3600000", TRUST_PROXY: "1" }, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); rmSync(dir, { recursive: true, force: true }); });

test("SQL injection on Lucent Shield's own login: warn, warn, lock", async () => {
  const warn1 = await post("/api/login", { email: "' OR 1=1 --", password: "x" }, "60.1.1.1");
  assert.equal(warn1.status, 403); assert.equal(warn1.data.warning, 1);
  const warn2 = await post("/api/login", { email: "' OR 1=1 --", password: "x" }, "60.1.1.1");
  assert.equal(warn2.data.warning, 2);
  const locked = await post("/api/login", { email: "' OR 1=1 --", password: "x" }, "60.1.1.1");
  assert.equal(locked.status, 403); assert.equal(locked.data.locked, true);
  // Still locked on the next ordinary request.
  assert.equal((await post("/api/login", { email: "ada@x.ng", password: "normal" }, "60.1.1.1")).data.locked, true);
});

test("script injection on sign-up is blocked", async () => {
  const r = await post("/api/signup", { name: "<script>alert(1)</script>", email: "a@x.ng", password: "Long-Enough-Pass-1" }, "60.2.2.2");
  assert.equal(r.status, 403); assert.equal(r.data.blockedBy, "Lucent Shield");
});

test("normal use is never blocked", async () => {
  // A wrong password is a normal 401, not a block.
  assert.equal((await post("/api/login", { email: "nobody@x.ng", password: "just-wrong" }, "60.3.3.3")).status, 401);
  // An apostrophe in a real name (O'Brien) is not mistaken for SQL injection.
  assert.equal((await post("/api/signup", { name: "O'Brien", email: "obrien@x.ng", password: "Strong-Pass-2026x" }, "60.4.4.4")).status, 200);
});
