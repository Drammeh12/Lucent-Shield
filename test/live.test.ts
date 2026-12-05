// Live monitoring: between full scans, a monitored site is watched every few
// seconds. A problem shows on the map the moment it is seen, on the right part
// (server, code, database, API), raises an alert, and clears when it is fixed.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "ls-live-"));
process.env.LUCENT_DATA_DIR = dir;
process.env.LUCENT_ALLOW_INTERNAL = "1";
process.env.LUCENT_LIVE_FILES_SEC = "30";

let site: Server, url = "", ORG = "", OWNER = "";
// What the fake site does right now.
const state = { down: false, error: false, leakEnv: false, csp: true };

before(async () => {
  site = createServer((req, res) => {
    if (state.down) { req.socket.destroy(); return; }
    if (req.url === "/.env") { if (state.leakEnv) { res.writeHead(200, { "content-type": "text/plain" }); res.end("DATABASE_URL=postgres://x\nSECRET_KEY=abc\n"); } else { res.writeHead(404); res.end("not found"); } return; }
    if (req.url !== "/") { res.writeHead(404); res.end("not found"); return; }
    if (state.error) { res.writeHead(503); res.end("down"); return; }
    res.writeHead(200, { "content-type": "text/html", "x-content-type-options": "nosniff", ...(state.csp ? { "content-security-policy": "default-src 'self'" } : {}) });
    res.end("<h1>Shop</h1>");
  });
  await new Promise<void>((r) => site.listen(0, "127.0.0.1", () => r()));
  url = `http://127.0.0.1:${(site.address() as any).port}/`;
});
after(() => { site.close(); rmSync(dir, { recursive: true, force: true }); });

test("live monitoring puts each problem on the map at once, and clears it when fixed", async () => {
  const { store } = await import("../src/server/store.ts");
  const live = await import("../src/server/live.ts");
  const { user, org } = store.createUser({ email: "live@example.com", name: "Live", password: "a-long-test-password-1" });
  ORG = org.id; OWNER = user.id;
  const a = store.add({ orgId: ORG, ownerId: OWNER, name: "Shop", kind: "web", target: url, authorized: true } as any);
  store.updateAsset(a.id, (x) => { x.verified = true; x.monitor = true; x.lastScanAt = new Date().toISOString(); x.shield = "secure"; });
  const issues = () => store.get(a.id)!.live?.issues ?? [];
  const nodes = () => issues().map((i) => `${i.node}:${i.level}`).sort();

  // Healthy: nothing on the map, and the security headers become the baseline.
  await live.liveTick();
  assert.deepEqual(issues(), []);
  assert.deepEqual(store.get(a.id)!.live?.headers?.sort(), ["content-security-policy", "x-content-type-options"]);
  assert.equal(live.liveView(store.get(a.id)!)!.ok, true);

  // A secret file becomes public: the code part turns red with where it is. (Files are checked every 30 s here.)
  state.leakEnv = true;
  await live.liveTick();
  assert.ok(!issues().some((i) => i.title.includes(".env")), "files are not re-checked before their interval");
  await live.liveTick(true);
  const leak = issues().find((i) => i.title.includes(".env"))!;
  assert.equal(leak.node, "code");
  assert.equal(leak.level, "red");
  assert.equal(leak.where, new URL("/.env", url).href, "it says exactly where");
  state.leakEnv = false;
  await live.liveTick(true);
  assert.deepEqual(issues(), [], "fixed: the code part is clear again");

  // The site goes down: one failed check is not an alarm, two are.
  state.down = true;
  await live.liveTick();
  assert.ok(!issues().some((i) => i.node === "server"));
  await live.liveTick();
  const down = issues().find((i) => i.node === "server")!;
  assert.equal(down.title, "The site is not answering");
  assert.equal(down.level, "red");
  assert.ok(store.listAlerts(ORG).some((x) => x.message.includes("not answering")), "an alert is raised at once");

  // Back up, but a security header was removed: server clears, API turns red.
  state.down = false; state.csp = false;
  await live.liveTick();
  assert.deepEqual(nodes(), ["api:red"]);
  assert.match(issues()[0].title, /content-security-policy/);
  assert.ok(issues()[0].fix.length > 10, "every problem says how to fix it");

  // Fixed: the map is clear again.
  state.csp = true;
  await live.liveTick();
  assert.deepEqual(issues(), []);

  // Errors (HTTP 503) twice in a row: server red.
  state.error = true;
  await live.liveTick(); await live.liveTick();
  assert.deepEqual(nodes(), ["server:red"]);
  state.error = false;
  await live.liveTick();
  assert.deepEqual(issues(), []);
});

test("Bash Cloud events reach the map: crash on the server, failed deploy on the code, attacks on the API", async () => {
  const { store } = await import("../src/server/store.ts");
  const live = await import("../src/server/live.ts");
  const a = store.add({ orgId: ORG, ownerId: OWNER, name: "Api", kind: "web", target: "https://api.example", authorized: true } as any);
  const issues = () => store.get(a.id)!.live?.issues ?? [];
  await live.fromBashCloud(store.get(a.id)!, "app.crashed", { error: "out of memory" });
  await live.fromBashCloud(store.get(a.id)!, "deploy.failed", { commit: "abc1234def", error: "npm ERR!" });
  await live.fromBashCloud(store.get(a.id)!, "shield.attacks", { total: 5, blocked: 3, passed: 2, byKind: { attack: 5 } });
  assert.deepEqual(issues().map((i) => `${i.node}:${i.level}`).sort(), ["api:amber", "api:red", "code:red", "server:red"]);
  // A good deployment clears the crash and the failed deployment; attack notes fade on their own.
  await live.fromBashCloud(store.get(a.id)!, "deploy.succeeded", {});
  assert.deepEqual(issues().map((i) => i.node).sort(), ["api", "api"]);
});
