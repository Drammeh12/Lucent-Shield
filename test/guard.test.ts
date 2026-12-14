// Lucent Shield Guard: blocking for apps hosted anywhere (Vercel, Railway, their own
// servers). Two warnings, then the browser, session and phone are locked out, across every
// copy of the app; the app's onLock hook switches the account off; neighbours on the same
// shared network address are never caught; the owner can see and lift every lock-out.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LucentGuard, inspect } from "../sdk/node/lucent-guard.mjs";

const ROOT = join(import.meta.dirname, "..");
let proc: ChildProcess, base = "", dataDir = "";
before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "ls-guard-"));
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
  return { status: r.status, data, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}

test("the rules: attacks are caught, ordinary requests are not", () => {
  for (const x of [{ path: "/.env" }, { path: "/search", query: "q=1%20UNION%20SELECT%20password%20FROM%20users" }, { path: "/x", query: "id=1%27%20OR%20%271%27%3D%271" },
    { path: "/api/login", body: JSON.stringify({ email: "' or 1=1 --", password: "x" }), contentType: "application/json" }, { path: "/c", body: "msg=%3Cscript%3Ealert(1)%3C%2Fscript%3E", contentType: "application/x-www-form-urlencoded" },
    { path: "/p", query: "u=%26%23106%3Bavascript%3Aalert(1)" }]) assert.ok(inspect(x), JSON.stringify(x));
  for (const x of [{ path: "/" }, { path: "/shop", query: "q=tomatoes%20and%20peppers" }, { path: "/api/login", body: JSON.stringify({ email: "ada@example.com", password: "Correct-Horse-9" }), contentType: "application/json" },
    { path: "/post", body: JSON.stringify({ text: "Select the best one and drop it at Mama Bisi's shop" }), contentType: "application/json" }]) assert.equal(inspect(x), null, JSON.stringify(x));
});

test("an app on another host: two warnings, then locked out everywhere the app runs; the owner can lift it", async (t) => {
  const me = (await call("/api/signup", "POST", { name: "Ada", email: "ada@shop.ng", password: "Ada-Long-Password-1", terms: true })).cookie;
  const app = (await call("/api/assets", "POST", { name: "shop", kind: "web", target: "https://shop.example.ng", authorized: true }, me)).data.asset;
  const key = (await call(`/api/v1/assets/${app.id}/app-key`, "POST", {}, me)).data.key;
  assert.match(key, /^lsk_/);
  assert.equal((await fetch(`${base}/api/v1/guard/bans`, { headers: { authorization: "Bearer lsk_" + "x".repeat(43) } })).status, 401, "a wrong key gets nothing");

  // The customer's app (on Vercel, say): plain Node http with a JSON body parser, then the guard.
  const locked: string[] = [];
  const guard = new LucentGuard({ url: base, key, onLock: (req: any) => { locked.push(String(req.headers.cookie).match(/sid=(\w+)/)?.[1] ?? "?"); } });
  const mw = guard.express();
  const shop: Server = createServer((req: any, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      if (chunks.length) { try { req.body = JSON.parse(Buffer.concat(chunks).toString()); } catch { req.body = Buffer.concat(chunks).toString(); } }
      req.ip = String(req.headers["x-test-ip"] ?? "41.1.1.1");
      mw(req, res, () => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ ok: true })); });
    });
  });
  await new Promise<void>((r) => shop.listen(0, "127.0.0.1", () => r()));
  t.after(() => shop.close());
  const shopUrl = `http://127.0.0.1:${(shop.address() as any).port}`;

  const phone = { "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1)", "accept-language": "en-NG", "x-test-ip": "105.3.3.3" };
  const first = await fetch(shopUrl + "/", { headers: phone });
  const mark = (first.headers.get("set-cookie") ?? "").split(";")[0];
  assert.match(mark, /^__ls_v=[a-f0-9]{32}$/, "the browser gets its mark");
  const cookie = `${mark}; sid=${"a".repeat(30)}`;
  const visit = (path: string, extra: Record<string, string> = {}, body?: unknown) => fetch(shopUrl + path, { method: body ? "POST" : "GET", headers: { ...phone, cookie, accept: "application/json", ...(body ? { "content-type": "application/json" } : {}), ...extra }, body: body ? JSON.stringify(body) : undefined })
    .then(async (r) => ({ status: r.status, data: await r.json().catch(() => null) }));

  assert.equal((await visit("/products")).status, 200);
  const w1 = await visit("/search?q=1%27%20OR%20%271%27%3D%271");
  assert.equal(w1.status, 403);
  assert.match(w1.data.error, /Warning 1 of 2/);
  const w2 = await visit("/api/login", {}, { email: "' or 1=1 --", password: "x" });
  assert.match(w2.data.error, /Final warning \(2 of 2\)/, "an attack in the form gets the final warning");
  assert.equal((await visit("/products")).status, 200, "after a warning, the site still works");
  assert.deepEqual(locked, []);
  // Third attempt, from mobile data instead of Wi-Fi: still the same browser.
  const third = await visit("/search?q=%3Cscript%3Ealert(1)%3C/script%3E", { "x-test-ip": "102.2.2.2" });
  assert.equal(third.status, 403);
  assert.equal(third.data.locked, true);
  assert.deepEqual(locked, ["a".repeat(30)], "onLock got the attacker's request, so the app can switch the account off");
  assert.equal((await visit("/products")).status, 403, "locked out of the whole site");

  // Another copy of the app (another serverless instance): it learns the lock-out from Lucent Shield.
  const other = new LucentGuard({ url: base, key });
  const viaOther = await other.handle(new Request(shopUrl + "/products", { headers: { ...phone, cookie, accept: "application/json" } }), () => new Response("ok"));
  assert.equal(viaOther.status, 403, "every copy of the app agrees");
  // The same phone with cookies cleared, back on the network of its first attacks: still locked (for a day).
  const cleared = await other.handle(new Request(shopUrl + "/products", { headers: { ...phone, "x-real-ip": "105.3.3.3", accept: "application/json" } }), () => new Response("ok"));
  assert.equal(cleared.status, 403);
  // A neighbour on the same shared mobile-network address, on another phone: not affected.
  const neighbour = await other.handle(new Request(shopUrl + "/products", { headers: { "user-agent": "Mozilla/5.0 (Linux; Android 14; TECNO)", "x-real-ip": "105.3.3.3" } }), () => new Response("ok"));
  assert.equal(neighbour.status, 200, "neighbours on a shared address are never caught");

  // The owner sees it, on the map and the guard panel, and can lift a lock-out.
  const panel = (await call(`/api/v1/assets/${app.id}/guard`, "GET", undefined, me)).data;
  assert.ok(panel.blocked.length >= 2);
  assert.deepEqual([...new Set(panel.blocked.map((b: any) => b.what))].sort(), ["Browser", "Logged-in session", "Phone on its network"]);
  assert.equal(panel.recent[0].locked, true);
  assert.equal(JSON.stringify(panel).includes("1=1"), false, "what the attacker typed is never stored");
  const assets = (await call("/api/assets", "GET", undefined, me)).data.assets;
  assert.ok(assets.find((a: any) => a.id === app.id).live.issues.some((i: any) => i.node === "api" && i.level === "red"), "the map's API part turns red");
  for (const b of panel.blocked) assert.equal((await call(`/api/v1/assets/${app.id}/guard/unblock`, "POST", { id: b.id }, me)).status, 200);
  const fresh = new LucentGuard({ url: base, key });
  const back = await fresh.handle(new Request(shopUrl + "/products", { headers: { ...phone, cookie } }), () => new Response("ok"));
  assert.equal(back.status, 200, "lifted by the owner");
});

test("if Lucent Shield cannot be reached, the guard still blocks and locks on its own", async () => {
  const g = new LucentGuard({ url: "http://127.0.0.1:9", key: "lsk_" + "z".repeat(43) });
  const h = { "user-agent": "curl/8", "x-real-ip": "8.8.8.8" };
  const r = (q: string) => g.handle(new Request(`http://x/s?q=${q}`, { headers: { ...h, accept: "application/json" } }), () => new Response("ok"));
  assert.match(await (await r("1%20UNION%20SELECT%20a%20FROM%20b")).text(), /Warning 1 of 2/);
  await r("1%27%20OR%20%271%27%3D%271");
  assert.equal((await (await r("%3Cscript%3E")).json()).locked, true);
  assert.equal((await r("tomatoes")).status, 403);
});

test("tools, traps, scanning and the shared watchlist, for apps hosted anywhere", async () => {
  const me = (await call("/api/signup", "POST", { name: "Kola", email: "kola@shop.ng", password: "Kola-Long-Password-1", terms: true })).cookie;
  const mk = async (name: string) => { const a = (await call("/api/assets", "POST", { name, kind: "web", target: `https://${name}.example.ng`, authorized: true }, me)).data.asset; return (await call(`/api/v1/assets/${a.id}/app-key`, "POST", {}, me)).data.key; };
  const A = new LucentGuard({ url: base, key: await mk("alpha") }), B = new LucentGuard({ url: base, key: await mk("beta") });
  const hit = (g: any, path: string, headers: Record<string, string>, body?: string, status = 200) => g.handle(new Request(`http://site${path}`, { method: body ? "POST" : "GET", headers: { accept: "application/json", ...(body ? { "content-type": "application/x-www-form-urlencoded" } : {}), ...headers }, body }), () => new Response("ok", { status }));

  // An attack tool: locked out on its first request.
  const sqlmap = { "user-agent": "sqlmap/1.8.2#stable (https://sqlmap.org)", "x-real-ip": "41.20.20.20" };
  assert.equal((await (await hit(A, "/", sqlmap)).json()).locked, true);
  // The trap field: a bot fills it in, people leave it empty.
  const bot = { "user-agent": "Mozilla/5.0 (Windows NT 10.0)", "x-real-ip": "41.21.21.21" };
  assert.equal((await hit(A, "/signup", { ...bot, "user-agent": "Mozilla/5.0 (Macintosh)" }, "email=ada%40x.ng&lucent_hp=")).status, 200);
  assert.equal((await (await hit(A, "/signup", bot, "email=b%40spam.example&lucent_hp=buy-now")).json()).locked, true);
  // Scanning: scanner addresses the app does not have.
  const scanner = { "user-agent": "Mozilla/5.0 (X11; Linux)", "x-real-ip": "41.22.22.22" };
  for (const p of ["/wp-login.php", "/phpmyadmin/", "/shell.php"]) await hit(A, p, scanner, undefined, 404);
  assert.equal((await hit(A, "/", scanner)).status, 403, "three scanner addresses: locked out");

  // The watchlist: a phone locked out of alpha gets no first warning on beta.
  const phone = { "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1)", "accept-language": "en-NG", "x-real-ip": "105.30.30.30" };
  for (let i = 0; i < 3; i++) await hit(A, `/s?q=${i}%27%20OR%20%271%27%3D%271`, phone);
  assert.equal((await hit(A, "/", phone)).status, 403);
  assert.equal((await hit(B, "/", phone)).status, 200, "watched, not blocked");
  assert.match((await (await hit(B, "/s?q=1%20UNION%20SELECT%20a%20FROM%20b", phone)).json()).error, /Final warning/);
  assert.equal((await (await hit(B, "/s?q=%3Cscript%3E", phone)).json()).locked, true, "the second attack on beta locks it out");
  const stranger = { "user-agent": "Mozilla/5.0 (Linux; Android 14; TECNO)", "x-real-ip": "105.30.30.30" };
  assert.match((await (await hit(B, "/s?q=1%20UNION%20SELECT%20a%20FROM%20b", stranger)).json()).error, /Warning 1 of 2/, "a stranger on the same address gets every warning");
});

test("a stolen password list against a site hosted elsewhere is stopped", async () => {
  const g = new LucentGuard({});
  const phone = { "user-agent": "Mozilla/5.0 (iPhone)", "x-real-ip": "41.50.50.50", "content-type": "application/json", accept: "application/json" };
  const login = (email: string) => g.handle(new Request("http://shop/api/login", { method: "POST", headers: phone, body: JSON.stringify({ email, password: "Winter2026!" }) }), () => new Response("{}", { status: 401 }));
  for (let i = 0; i < 5; i++) assert.equal((await login(`v${i}@example.com`)).status, 401, "wrong password: the app answers");
  const r = await login("v5@example.com");
  assert.equal(r.status, 403);
  assert.match((await r.json()).error, /Warning 1 of 2/);
});

test("uploads to a site hosted elsewhere: a web shell hidden in a photo locks the sender out", async () => {
  const g = new LucentGuard({});
  const body = `--zz\r\nContent-Disposition: form-data; name="file"; filename="me.jpg"\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8\xff<?php echo shell_exec($_GET['c']); ?>\r\n--zz--\r\n`;
  const r = await g.handle(new Request("http://shop/upload", { method: "POST", headers: { "content-type": "multipart/form-data; boundary=zz", "user-agent": "Mozilla/5.0", "x-real-ip": "41.70.70.70", accept: "application/json" }, body }), () => new Response("ok"));
  assert.equal((await r.json()).locked, true);
  const ok = await g.handle(new Request("http://shop/upload", { method: "POST", headers: { "content-type": "multipart/form-data; boundary=zz", "user-agent": "Mozilla/5.0 (iPhone)", "x-real-ip": "41.71.71.71" }, body: body.replace(/<\?php[^?]*\?>/, "photo-bytes") }), () => new Response("ok"));
  assert.equal(ok.status, 200, "an ordinary photo goes through");
});

test("guard: codeAllowed lets an AI tutor's chat hold SQL, but the address is still checked", async () => {
  const g = new LucentGuard({ codeAllowed: ["/api/secvora"] });
  const h = (n: string) => (n === "user-agent" ? "Mozilla/5.0 test" : "");
  const ask = (path: string, body: string, query = "") => g.decide({ method: "POST", path, query, ip: "10.0.0.9", h, cookie: "", authorization: "", body, contentType: "application/json" });
  const q = JSON.stringify({ message: "Explain this: SELECT * FROM users WHERE id = 1 OR 1=1 --" });
  assert.equal((await ask("/api/secvora/chat", q)).refuse, null, "a student's question about SQL is fine in the tutor");
  assert.ok((await ask("/api/posts", q)).refuse, "the same text is blocked elsewhere");
  assert.ok((await ask("/api/secvora/chat", "{}", "id=1%20UNION%20SELECT%20password%20FROM%20users")).refuse, "the address is still checked");
});

test("a signed-in session copied to another device is ended everywhere; the person only signs in again", async () => {
  const me = (await call("/api/signup", "POST", { name: "Bisi", email: "bisi@campus.ng", password: "Bisi-Long-Password-1", terms: true })).cookie;
  const app = (await call("/api/assets", "POST", { name: "campus", kind: "web", target: "https://campus.example.ng", authorized: true }, me)).data.asset;
  const key = (await call(`/api/v1/assets/${app.id}/app-key`, "POST", {}, me)).data.key;
  const stolen: string[] = [];
  const g = new LucentGuard({ url: base, key, onSessionStolen: (req: Request) => { stolen.push(new URL(req.url).pathname); } });
  const token = "Bearer eyJhbGciOiJIUzI1NiJ9.u7Kx2Qp9Lm4Wv8Rt3Nb6Yc1Zd5Fg";
  const laptop = { "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36", "x-real-ip": "41.1.1.1", authorization: token, accept: "application/json" };
  const ask = (headers: Record<string, string>, mark: string, path = "/api/feed") => g.handle(new Request("https://campus.example.ng" + path, { headers: { ...headers, cookie: `__ls_v=${mark}` } }), () => new Response("ok"));
  const A = "a".repeat(32), B = "b".repeat(32), C = "c".repeat(32);

  assert.equal((await ask(laptop, A)).status, 200, "the owner of the session");
  assert.equal((await ask(laptop, B)).status, 200, "same laptop and browser after clearing cookies: learnt, not blocked");
  const thief = { ...laptop, "user-agent": "Mozilla/5.0 (Linux; Android 14; TECNO) Chrome/131.0 Mobile Safari/537.36", "x-real-ip": "102.9.9.9" };
  const caught = await ask(thief, C, "/api/messages");
  assert.equal(caught.status, 401);
  assert.match((await caught.json()).error, /sign in again/);
  assert.deepEqual(stolen, ["/api/messages"], "the app is told, so it can revoke the token");
  const back = await ask(laptop, B);
  assert.equal(back.status, 401, "the copied session is dead for the real person too");
  assert.match((await back.json()).error, /signed out/, "who is told to sign in again, not that they attacked");
  const fresh = { ...laptop, authorization: "Bearer eyJhbGciOiJIUzI1NiJ9.n3Pw8Lx2Qa7Bv5Ty1Hm9Kd6Rf4Zc" };
  assert.equal((await ask(fresh, B)).status, 200, "after signing in again (a new token) all is well");

  // Another copy of the app learns it from Lucent Shield, with the same kind message.
  await new Promise((r) => setTimeout(r, 200));
  const other = new LucentGuard({ url: base, key });
  const elsewhere = await other.handle(new Request("https://campus.example.ng/api/feed", { headers: { ...laptop, cookie: `__ls_v=${B}` } }), () => new Response("ok"));
  assert.equal(elsewhere.status, 401);
  const panel = (await call(`/api/v1/assets/${app.id}/guard`, "GET", undefined, me)).data;
  assert.ok(panel.blocked.some((b: any) => /second device/.test(b.what)), "the owner sees why");
  assert.ok(panel.recent.some((e: any) => e.kind === "stolen-session"));
  const alerts = (await call("/api/alerts", "GET", undefined, me)).data;
  assert.ok(JSON.stringify(alerts).includes("second device"), "and gets an alert");
});
