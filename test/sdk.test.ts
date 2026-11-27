// The application SDKs: the real Node.js and Python SDKs send summaries;
// Detective opens incidents for password guessing (and a takeover), probing and
// error spikes; nothing identifying beyond addresses leaves the app.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFileSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { LucentShield } from "../sdk/node/lucent-shield.mjs";

const ROOT = join(import.meta.dirname, "..");
let proc: ChildProcess, base = "", dataDir = "";
before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "ls-sdk-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0" };
  delete env.LUCENT_LIMITS;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); rmSync(dataDir, { recursive: true, force: true }); });
async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const raw = await r.text(); let data: any = null; try { data = JSON.parse(raw); } catch { /* text */ }
  return { status: r.status, data, raw, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}

test("SDKs: keys, the Node.js and Python SDKs, and Detective's rules for apps", async () => {
  const me = (await call("/api/signup", "POST", { name: "Ada", email: "ada@example.com", password: "Ada-Long-Password-1" })).cookie;
  const app = (await call("/api/assets", "POST", { name: "shop-api", kind: "repo", target: "https://github.com/kola/shop-api", authorized: true }, me)).data.asset;
  const k = (await call(`/api/v1/assets/${app.id}/app-key`, "POST", {}, me)).data;
  assert.match(k.key, /^lsk_[A-Za-z0-9_-]{43}$/);
  assert.match(k.node, /new LucentShield/);
  assert.equal((await call(`/api/v1/assets/${app.id}/app-key`, "GET", undefined, me)).data.exists, true);
  const other = (await call("/api/signup", "POST", { name: "Eze", email: "eze@example.com", password: "Eze-Long-Password-1" })).cookie;
  assert.equal((await call(`/api/v1/assets/${app.id}/app-key`, "POST", {}, other)).status, 404);
  assert.match(await (await fetch(`${base}/sdk/lucent-shield.mjs`)).text(), /never sends\s+\/\/ request bodies/);
  assert.match(await (await fetch(`${base}/sdk/lucent_shield.py`)).text(), /standard library only/);

  // Node.js: password guessing across many accounts from one address, then a sign-in that works.
  const shield = new LucentShield({ url: base, key: k.key, flushSeconds: 3600 });
  for (let i = 0; i < 24; i++) shield.loginFailed({ user: `customer${i % 8}@example.com`, ip: "102.89.4.7" });
  shield.loginSucceeded({ user: "customer3@example.com", ip: "102.89.4.7" });
  for (let i = 0; i < 18; i++) shield.accessDenied({ ip: "41.58.9.9", path: `/api/orders/${1000 + i}?token=supersecret` });
  for (let i = 0; i < 30; i++) shield.error(new TypeError("Cannot read properties of undefined (reading 'total')\n    at checkout (/srv/app.js:42)"), { path: "/checkout?card=4111" });
  const r = await shield.flush();
  assert.ok(r?.ok);
  assert.equal(await shield.flush(), null, "nothing new, nothing sent");
  shield.close();
  const inc = (await call("/api/v1/incidents?status=all", "GET", undefined, me)).data.incidents;
  const titles = inc.map((i: any) => `${i.severity}: ${i.diagnosis.title}`);
  assert.ok(titles.includes("high: Possible account takeover in shop-api"), titles.join(" | "));
  assert.ok(titles.includes("medium: Someone is trying pages they may not open in shop-api"));
  assert.ok(titles.includes("medium: shop-api is failing"));

  // What reached Lucent Shield: counts, addresses, hashed accounts; no user names, query strings or stack traces.
  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  const docs = JSON.stringify(db.prepare("SELECT doc FROM signals WHERE type = 'sdk.events'").all());
  for (const leak of ["customer3@example.com", "supersecret", "4111", "/srv/app.js"]) assert.ok(!docs.includes(leak), leak);
  assert.ok(docs.includes("102.89.4.7") && docs.includes("Cannot read properties of undefined"));
  assert.ok(!JSON.stringify(db.prepare("SELECT * FROM app_keys").all()).includes(k.key), "only a hash of the key is stored");

  // Below the thresholds: kept, but no incident.
  const quiet = new LucentShield({ url: base, key: k.key, flushSeconds: 3600 });
  quiet.loginFailed({ user: "x", ip: "1.1.1.1" }); quiet.loginFailed({ user: "x", ip: "1.1.1.1" });
  await quiet.flush(); quiet.close();
  assert.equal((await call("/api/v1/incidents?status=all", "GET", undefined, me)).data.incidents.length, 3);

  // Python, if this machine has it.
  let python = "";
  try { execFileSync("python3", ["--version"]); python = "python3"; } catch { /* none */ }
  if (python) {
    const script = join(dataDir, "app.py");
    writeFileSync(script, `import sys\nsys.path.insert(0, ${JSON.stringify(join(ROOT, "sdk/python"))})\nfrom lucent_shield import LucentShield\ns = LucentShield(url=${JSON.stringify(base)}, key=${JSON.stringify(k.key)}, flush_seconds=3600)\nfor i in range(25):\n    s.login_failed(user="buyer%d" % (i % 3), ip="197.210.1.1")\ntry:\n    raise ValueError("bad total")\nexcept ValueError as e:\n    s.error(e, path="/pay?x=1")\nprint(s.flush())\ns.close()\n`);
    const out = execFileSync(python, ["-I", script], { encoding: "utf8" });
    assert.match(out, /'ok': True/);
    const db2 = JSON.stringify(db.prepare("SELECT doc FROM signals WHERE type = 'sdk.events'").all());
    assert.ok(db2.includes("197.210.1.1") && db2.includes("python/1.0.0") && !db2.includes("buyer1"));
  }

  // A wrong key is refused; a new key replaces the old one; deleting the app stops it.
  assert.equal((await fetch(`${base}/api/v1/sdk/events`, { method: "POST", headers: { authorization: "Bearer lsk_" + "x".repeat(43) }, body: "{}" })).status, 401);
  const k2 = (await call(`/api/v1/assets/${app.id}/app-key`, "POST", {}, me)).data.key;
  assert.equal((await fetch(`${base}/api/v1/sdk/events`, { method: "POST", headers: { authorization: `Bearer ${k.key}` }, body: "{}" })).status, 401);
  await call(`/api/assets/${app.id}`, "DELETE", undefined, me);
  assert.equal((await fetch(`${base}/api/v1/sdk/events`, { method: "POST", headers: { authorization: `Bearer ${k2}` }, body: "{}" })).status, 401);
  db.close();
});
