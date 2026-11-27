// Replacing the key clouds use to check Lucent Shield's tokens: the new key is
// published an hour before it signs, the old one stays published after, "at
// once" drops the old key, and only the platform admin can do it.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createPublicKey, createVerify, generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

const ROOT = join(import.meta.dirname, "..");
const unitDir = mkdtempSync(join(tmpdir(), "ls-oidc-unit-"));
process.env.LUCENT_DATA_DIR = unitDir;
process.env.LUCENT_PUBLIC_URL = "http://127.0.0.1:1";
process.env.LUCENT_OIDC_INSECURE = "1";
delete process.env.LUCENT_OIDC_KEY;
const oidc = await import("../src/server/oidc.ts");

const kidOf = (token: string) => JSON.parse(Buffer.from(token.split(".")[0], "base64url").toString()).kid as string;
function checks(token: string, keys: any[]): boolean {
  const jwk = keys.find((k) => k.kid === kidOf(token));
  if (!jwk) return false;
  const [h, b, s] = token.split(".");
  return createVerify("RSA-SHA256").update(`${h}.${b}`).verify(createPublicKey({ key: jwk, format: "jwk" }), Buffer.from(s, "base64url"));
}

test("rotation: publish first, sign an hour later, keep the old key published", () => {
  const t1 = oidc.sign("org-1", "api://AzureADTokenExchange");
  const first = oidc.jwks().keys;
  assert.equal(first.length, 1);
  assert.ok(checks(t1, first));

  const st = oidc.rotate(false);
  assert.ok(st.next && st.next.kid !== st.current.kid);
  assert.ok(Date.parse(st.next.activeAt!) - Date.now() > 59 * 60_000, "waits an hour");
  const during = oidc.jwks().keys;
  assert.deepEqual(during.map((k) => k.kid), [st.current.kid, st.next.kid], "both published");
  const t2 = oidc.sign("org-1", "aud");
  assert.equal(kidOf(t2), st.current.kid, "the old key still signs during the hour");
  assert.throws(() => oidc.rotate(false), /already waiting/);

  // The hour passes.
  writeFileSync(join(unitDir, "oidc.next.json"), JSON.stringify({ activeAt: new Date(Date.now() - 1000).toISOString() }));
  const t3 = oidc.sign("org-1", "aud");
  assert.equal(kidOf(t3), st.next.kid, "the new key signs now");
  const after = oidc.jwks().keys;
  assert.deepEqual(after.map((k) => k.kid), [st.next.kid, st.current.kid], "the old key stays published as previous");
  assert.ok(checks(t1, after) && checks(t3, after), "tokens from before and after both check");
  assert.ok(!readFileSync(join(unitDir, "oidc.prev.pub"), "utf8").includes("PRIVATE"), "only the public half of the old key is kept");
  assert.equal(oidc.keyStatus().previous?.kid, st.current.kid);

  // A leak: switch at once, the old keys are no longer published.
  const now = oidc.rotate(true);
  const leaked = oidc.jwks().keys;
  assert.deepEqual(leaked.map((k) => k.kid), [now.current.kid]);
  assert.ok(!checks(t3, leaked), "a token from the leaked key no longer checks");
  assert.ok(checks(oidc.sign("org-1", "aud"), leaked));
});

test("rotation: a key from the environment is the operator's to replace", () => {
  const { privateKey: a } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const { publicKey: b } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const dir = mkdtempSync(join(tmpdir(), "ls-oidc-env-"));
  process.env.LUCENT_OIDC_KEY = (a.export({ type: "pkcs8", format: "pem" }) as string).replace(/\n/g, "\\n");
  process.env.LUCENT_OIDC_PREVIOUS_KEY = b.export({ type: "spki", format: "pem" }) as string;
  // A fresh copy of the module, so the key is read again.
  return import(`../src/server/oidc.ts?env=${Date.now()}`).then((m) => {
    assert.equal(m.keyStatus().source, "environment");
    assert.equal(m.jwks().keys.length, 2, "the previous key from the environment is published");
    assert.throws(() => m.rotate(false), /LUCENT_OIDC_KEY/);
    delete process.env.LUCENT_OIDC_KEY; delete process.env.LUCENT_OIDC_PREVIOUS_KEY;
    rmSync(dir, { recursive: true, force: true });
  });
});

// Over HTTP: only the platform admin, and every rotation is in the Trust Ledger.
let proc: ChildProcess, base = "", dataDir = "";
before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "ls-oidc-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0", LUCENT_PUBLIC_URL: base, LUCENT_OIDC_INSECURE: "1", LUCENT_ADMIN_EMAIL: "boss@example.com", LUCENT_ADMIN_PASSWORD: "Boss-Long-Password-1" };
  delete env.LUCENT_LIMITS; delete env.LUCENT_OIDC_KEY; delete env.LUCENT_OIDC_PREVIOUS_KEY;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); rmSync(dataDir, { recursive: true, force: true }); rmSync(unitDir, { recursive: true, force: true }); });
async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const raw = await r.text(); let data: any = null; try { data = JSON.parse(raw); } catch { /* text */ }
  return { status: r.status, data, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}

test("rotation over HTTP: admin only, published, recorded", async () => {
  const boss = (await call("/api/signup", "POST", { name: "Boss", email: "boss@example.com", password: "Boss-Long-Password-1" })).cookie;
  const ada = (await call("/api/signup", "POST", { name: "Ada", email: "ada@example.com", password: "Ada-Long-Password-1" })).cookie;
  assert.equal((await call("/api/admin/oidc", "GET", undefined, ada)).status, 403);
  assert.equal((await call("/api/admin/oidc/rotate", "POST", {}, ada)).status, 403);
  const before = (await call("/api/admin/oidc", "GET", undefined, boss)).data;
  assert.equal(before.source, "data directory");
  const r = await call("/api/admin/oidc/rotate", "POST", {}, boss);
  assert.equal(r.status, 200);
  const keys = (await call("/.well-known/jwks.json")).data.keys.map((k: any) => k.kid);
  assert.deepEqual(keys, [before.current.kid, r.data.next.kid]);
  assert.equal((await call("/api/admin/oidc/rotate", "POST", {}, boss)).status, 409);
  const now = await call("/api/admin/oidc/rotate", "POST", { atOnce: true }, boss);
  assert.deepEqual((await call("/.well-known/jwks.json")).data.keys.map((k: any) => k.kid), [now.data.current.kid]);
  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  const rows = db.prepare("SELECT actor_email, detail FROM ledger WHERE action = 'oidc.key-rotated'").all() as any[];
  db.close();
  assert.equal(rows.length, 2);
  assert.ok(rows.every((x) => x.actor_email === "boss@example.com"));
});
