// Bash Cloud × Lucent Shield, from Lucent Shield's side: signed single sign-on,
// the 30-day trial (once per person), connecting the app for real, signed
// deployment events (idempotent, replay-proof), and linking an existing account.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { generateKeyPairSync, sign, randomUUID, type KeyObject } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { codeFor, stepAt } from "../src/server/totp.ts";

const ROOT = join(import.meta.dirname, "..");
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const stranger = generateKeyPairSync("ed25519").privateKey;
let proc: ChildProcess, bc: Server, base = "", bcUrl = "", dataDir = "";

/** Signs exactly as Bash Cloud does (src/core/lucent.ts there). */
function token(payload: Record<string, unknown>, key: KeyObject = privateKey): string {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `bc1.${body}.${sign(null, Buffer.from(`bc1.${body}`), key).toString("base64url")}`;
}
function claims(typ: "sso" | "event", who: { sub: string; email: string; verified?: boolean }, extra: Record<string, unknown> = {}) {
  const iat = Math.floor(Date.now() / 1000);
  return { iss: "bashcloud", aud: "lucent-shield", typ, iat, exp: iat + (typ === "sso" ? 120 : 600), jti: randomUUID(), sub: who.sub, email: who.email, email_verified: who.verified ?? true, name: "Ada Obi", ...extra };
}
const app = (id: string, commit = "abc123") => ({ id, slug: `app-${id}`, name: `App ${id}`, url: `http://127.0.0.1:${new URL(bcUrl).port}`, domains: [], repo: "https://github.com/ada/shop", branch: "main", commit });

async function call(path: string, method = "GET", body?: unknown, cookie = "", raw?: string) {
  const r = await fetch(base + path, { method, headers: { ...(body || raw ? { "content-type": raw ? "text/plain" : "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: raw ?? (body ? JSON.stringify(body) : undefined) });
  const set = r.headers.getSetCookie?.() ?? [];
  return { status: r.status, data: await r.json().catch(() => null), cookies: set.map((c) => c.split(";")[0]).filter((c) => !c.endsWith("=")) };
}
const sso = (t: string, cookie = "") => call("/api/v1/sso/bashcloud", "POST", { token: t }, cookie);
const event = (t: string) => call("/api/v1/integrations/bashcloud/events", "POST", undefined, "", t);

before(async () => {
  // A stand-in Bash Cloud: its public key, its "is this hosted here?" answer, and the app itself.
  bc = createServer((req, res) => {
    if (req.url === "/.well-known/bashcloud-signing-key") {
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({ alg: "Ed25519", key: (publicKey.export({ format: "der", type: "spki" }) as Buffer).toString("base64") }));
    }
    if (req.url?.startsWith("/api/public/hosted")) { res.writeHead(200, { "content-type": "application/json" }); return res.end('{"hosted":true}'); }
    res.writeHead(200, { "content-type": "text/html", "x-protected-by": "Lucent Shield", server: "Bash Cloud" });
    res.end("<!doctype html><title>Shop</title><p>Shop</p>");
  });
  await new Promise<void>((r) => bc.listen(0, "127.0.0.1", r));
  bcUrl = `http://127.0.0.1:${(bc.address() as { port: number }).port}`;
  dataDir = mkdtempSync(join(tmpdir(), "ls-bc-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_ALLOW_INTERNAL: "1", LUCENT_BASHCLOUD_URL: bcUrl };
  delete env.LUCENT_REQUIRE_2FA; delete env.LUCENT_LIMITS; delete env.LUCENT_BASHCLOUD_PUBLIC_KEY;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); bc?.close(); rmSync(dataDir, { recursive: true, force: true }); });

async function twoStep(cookie: string) {
  const st = await call("/api/account/2fa/start", "POST", {}, cookie);
  assert.equal((await call("/api/account/2fa/enable", "POST", { code: codeFor(st.data.secret, stepAt()) }, cookie)).status, 200);
}

test("sign-on from Bash Cloud: no new password, 30-day trial, two-step login, then the app is connected for real", async () => {
  const who = { sub: "usr_ada", email: "ada@example.com" };
  const t = token(claims("sso", who, { app: app("svc_1") }));
  const r = await sso(t);
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.created, true);
  assert.equal(r.data.trialStarted, true);
  assert.equal(r.data.user.passwordless, true);
  const cookie = r.cookies.find((c) => c.startsWith("ls="))!;
  // The same message cannot be used twice.
  assert.equal((await sso(t)).status, 400);
  // Two-step login is still required before anything else.
  assert.equal((await call("/api/assets", "GET", undefined, cookie)).data.code, "2fa_required");
  await twoStep(cookie);
  const auth = (await call("/api/auth", "GET", undefined, cookie)).data;
  assert.equal(auth.pendingApp.id, "svc_1");
  let plan = (await call("/api/assets", "GET", undefined, cookie)).data.plan;
  assert.equal(plan.trialKind, "bashcloud");
  assert.ok(Math.abs(Date.parse(plan.endsAt) - Date.now() - 30 * 86_400_000) < 60_000);
  assert.equal(plan.discount, 25);

  const done = await call("/api/v1/integrations/bashcloud/integrate", "POST", {}, cookie);
  assert.equal(done.status, 200);
  assert.deepEqual(done.data.steps.map((s: any) => [s.key, s.ok]), [["connect", true], ["verify", true], ["register", true], ["permission", true], ["assess", true], ["monitor", true]]);
  const a = done.data.asset;
  assert.equal(a.provider, "bashcloud");
  assert.equal(a.verified, true);
  assert.equal(a.verifiedBy, "bashcloud");
  assert.equal(a.monitor, true);
  assert.ok(a.lastScanAt);
  assert.equal(a.deployment.commit, "abc123");
  assert.equal((await call("/api/auth", "GET", undefined, cookie)).data.pendingApp, null, "the app is no longer waiting");
  const actions = (await call("/api/v1/ledger", "GET", undefined, cookie)).data.entries.map((e: any) => e.action);
  for (const x of ["account.created", "auth.login", "mfa.enabled", "app.registered", "authorization.granted", "assessment.completed", "monitoring.enabled"]) assert.ok(actions.includes(x), `ledger has ${x}`);

  // Deployment events: a new version of the connected app updates it; the same event twice changes nothing.
  const ev = token(claims("event", who, { app: app("svc_1", "def456"), event: { type: "deploy.succeeded" } }));
  const first = await event(ev);
  assert.equal(first.status, 200);
  assert.equal(first.data.result, "new version; assessment queued", "monitored, so the new version is assessed");
  assert.equal((await event(ev)).data.duplicate, true);
  const list = (await call("/api/assets", "GET", undefined, cookie)).data.assets.filter((x: any) => x.provider === "bashcloud");
  assert.equal(list.length, 1, "redeploying never makes a second copy");
  assert.equal(list[0].deployment.commit, "def456");
  assert.equal(list[0].deployment.deployments, 2);
  // A second app deployed later is registered automatically, its first assessment queued.
  const second = await event(token(claims("event", who, { app: app("svc_2"), event: { type: "deploy.succeeded" } })));
  assert.equal(second.data.result, "registered; first assessment queued");

  // Signing on again later does not start another trial.
  const again = await sso(token(claims("sso", who)));
  assert.equal(again.data.trialStarted, false);
  plan = (await call("/api/assets", "GET", undefined, again.cookies.find((c) => c.startsWith("ls="))!)).data.plan;
  assert.equal(plan.trialKind, "bashcloud");
});

test("forged, expired, misdirected and unverified sign-ons are refused", async () => {
  const who = { sub: "usr_eve", email: "eve@example.com" };
  assert.match((await sso(token(claims("sso", who), stranger))).data.error, /signature is not valid/);
  const old = claims("sso", who);
  old.iat -= 600; old.exp -= 600;
  assert.match((await sso(token(old))).data.error, /expired/);
  const tooLong = claims("sso", who);
  tooLong.exp = tooLong.iat + 3600;
  assert.match((await sso(token(tooLong))).data.error, /expired/, "a sign-on message may live 5 minutes at most");
  assert.match((await sso(token({ ...claims("sso", who), aud: "someone-else" }))).data.error, /not meant for Lucent Shield/);
  assert.match((await sso(token(claims("event", who)))).data.error, /Wrong kind/);
  assert.equal((await sso(token(claims("sso", { ...who, verified: false })))).status, 403);
  assert.equal((await sso("bc1.garbage.garbage")).status, 400);
  // Forged events are refused too.
  assert.equal((await event(token(claims("event", who, { app: app("svc_x"), event: { type: "deploy.succeeded" } }), stranger))).status, 401);
});

test("someone with a Lucent Shield password account links it by logging in once", async () => {
  const s = await call("/api/signup", "POST", { name: "Bayo", email: "bayo@example.com", password: "Bayo-Long-Password-1" });
  assert.equal(s.status, 200);
  // An event arrives before they link: it waits.
  const who = { sub: "usr_bayo", email: "bayo@example.com" };
  assert.equal((await event(token(claims("event", who, { app: app("svc_b"), event: { type: "deploy.succeeded" } })))).status, 202);
  const r = await sso(token(claims("sso", who, { app: app("svc_b") })));
  assert.equal(r.data.needLink, true, "an existing account is never taken over by email alone");
  const link = r.cookies.find((c) => c.startsWith("lsl="))!;
  const login = await call("/api/login", "POST", { email: "bayo@example.com", password: "Bayo-Long-Password-1" }, link);
  assert.equal(login.status, 200);
  const cookie = login.cookies.find((c) => c.startsWith("ls="))!;
  await twoStep(cookie);
  const auth = (await call("/api/auth", "GET", undefined, cookie)).data;
  assert.equal(auth.user.bashCloudLinked, true);
  const assets = (await call("/api/assets", "GET", undefined, cookie)).data;
  assert.equal(assets.plan.trialKind, "bashcloud", "the 30-day trial replaces the 14-day one");
  assert.equal(assets.assets.filter((x: any) => x.provider === "bashcloud").length, 1, "the waiting event was applied");
});
