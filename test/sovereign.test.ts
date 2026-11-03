// Internal addresses are refused as targets (the server itself, private
// networks, cloud metadata), and a sovereign installation makes no outside
// calls of its own: no public advisory lookups, and it says so in the report.
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { isInternalIp, isBlockedHost, scanWeb } from "../src/scanners/web.ts";
import { scanDependencies, osvBase } from "../src/scanners/dependencies.ts";
import { outbound } from "../src/server/sovereign.ts";

const saved = { ...process.env };
afterEach(() => { for (const k of ["LUCENT_ALLOW_INTERNAL", "LUCENT_SOVEREIGN", "LUCENT_OSV_URL"]) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } });

test("internal addresses: every private, loopback and metadata range is recognised", () => {
  for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "100.64.0.1", "169.254.169.254", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "224.0.0.1"])
    assert.ok(isInternalIp(ip), ip);
  for (const ip of ["8.8.8.8", "172.32.0.1", "100.128.0.1", "1.1.1.1", "2606:4700::1111", "::ffff:8.8.8.8"])
    assert.ok(!isInternalIp(ip), ip);
});

test("internal addresses are refused unless the installation allows them; metadata never", async () => {
  delete process.env.LUCENT_ALLOW_INTERNAL;
  for (const h of ["127.0.0.1", "10.0.0.5", "localhost", "app.localhost", "db.internal", "[::1]", "169.254.169.254", "metadata.google.internal"])
    assert.equal(await isBlockedHost(h), true, h);
  assert.equal(await isBlockedHost("8.8.8.8"), false);
  const out = await scanWeb("http://127.0.0.1:9");
  assert.equal(out[0].rule, "web.blocked-internal");

  process.env.LUCENT_ALLOW_INTERNAL = "1";
  assert.equal(await isBlockedHost("10.0.0.5"), false, "an installation on your own network may assess it");
  assert.equal(await isBlockedHost("localhost"), false);
  assert.equal(await isBlockedHost("169.254.169.254"), true, "cloud metadata stays blocked");
  assert.equal(await isBlockedHost("metadata.google.internal"), true);
});

test("sovereign: no public advisory lookups, and the report says the check did not run", async () => {
  process.env.LUCENT_SOVEREIGN = "1";
  delete process.env.LUCENT_OSV_URL;
  assert.equal(osvBase(), "");
  let called = 0;
  const fetcher = async () => { called++; return new Response("{}"); };
  const files = [{ rel: "package.json", text: JSON.stringify({ dependencies: { lodash: "4.17.15" } }) }];
  const out = await scanDependencies("/", files as any, fetcher as any);
  assert.equal(called, 0, "nothing leaves the server");
  assert.equal(out[0].rule, "dependency.osv-off");
  const osv = outbound().find((o) => o.name === "Dependency advisories")!;
  assert.equal(osv.state, "off");

  // With an internal mirror, lookups go there and nowhere else.
  process.env.LUCENT_OSV_URL = "https://osv.bank.internal/";
  const urls: string[] = [];
  await scanDependencies("/", files as any, (async (u: string) => { urls.push(u); return new Response(JSON.stringify({ results: [{ vulns: [] }] })); }) as any);
  assert.deepEqual(urls, ["https://osv.bank.internal/v1/querybatch"]);
  assert.equal(outbound().find((o) => o.name === "Dependency advisories")!.outside, false);

  // Without sovereign mode, the public database is used and listed as an outside service.
  delete process.env.LUCENT_SOVEREIGN; delete process.env.LUCENT_OSV_URL;
  assert.equal(osvBase(), "https://api.osv.dev");
  assert.equal(outbound().find((o) => o.name === "Dependency advisories")!.outside, true);
});

test("a sovereign installation with closed sign-ups: invited people get in, icons are off, the admin sees every destination", async () => {
  const { spawn } = await import("node:child_process");
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dataDir = mkdtempSync(join(tmpdir(), "ls-sov-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  const base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0", LUCENT_SOVEREIGN: "1", LUCENT_SIGNUPS: "closed", LUCENT_ADMIN_EMAIL: "admin@bank.example", LUCENT_ADMIN_PASSWORD: "Admin-Long-Password-1" };
  delete env.LUCENT_OSV_URL; delete env.LUCENT_BASHCLOUD_URL; delete env.LUCENT_ALERT_WEBHOOK; delete env.LUCENT_GITHUB_TOKEN;
  const proc = spawn(process.execPath, [...process.execArgv, join(import.meta.dirname, "..", "src/server/server.ts")], { env, stdio: "ignore" });
  try {
    for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
    const call = async (path: string, method = "GET", body?: unknown, cookie = "") => {
      const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
      return { status: r.status, data: await r.json().catch(() => null), cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
    };
    const signup = (email: string, password: string) => call("/api/signup", "POST", { name: email.split("@")[0], email, password });
    assert.equal((await signup("stranger@example.com", "Stranger-Long-Password-1")).status, 403);
    const admin = (await signup("admin@bank.example", "Admin-Long-Password-1")).cookie;
    assert.ok(admin);
    await call("/api/orgs", "POST", { name: "First Bank" }, admin);
    assert.equal((await call("/api/orgs/current/invites", "POST", { email: "analyst@bank.example", role: "security" }, admin)).status, 200);
    assert.equal((await signup("analyst@bank.example", "Analyst-Long-Password-1")).status, 200, "invited people can sign up");
    assert.equal((await call("/api/favicon?u=example.com", "GET", undefined, admin)).status, 404, "no icon fetched from Google");
    const out = (await call("/api/admin/overview", "GET", undefined, admin)).data.system;
    assert.equal(out.settings.sovereign, true);
    assert.ok(out.outbound.filter((o: any) => o.outside).every((o: any) => o.state === "off"), "every outside service is off");
  } finally { proc.kill(); rmSync(dataDir, { recursive: true, force: true }); }
});
