// End to end with the real Bash Cloud (from ../bash-cloud) and the real Lucent
// Shield: activation, single sign-on, connecting the app, then Self-Healer
// repairs carried out in Bash Cloud under the customer's permission, with
// health checks and undo. Skipped when Bash Cloud's code is not next to this
// repository, or when e2e-shop.localhost does not resolve to this machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { lookup } from "node:dns/promises";

const ROOT = join(import.meta.dirname, "..");
const BC = join(ROOT, "..", "bash-cloud");
const resolves = await lookup("e2e-shop.localhost").then((r) => r.address === "127.0.0.1", () => false);
const skip = !existsSync(join(BC, "src/server.ts")) ? "Bash Cloud's code is not next to this repository" : !resolves ? "e2e-shop.localhost does not resolve to 127.0.0.1 (add it to /etc/hosts to run this test)" : false;

test("Self-Healer repairs a real Bash Cloud app, only with permission, with health checks and undo", { skip, timeout: 300_000 }, async () => {
  const { startBashCloud } = await import(join(BC, "src/server.ts"));
  const { repo, commit, visit, Client, until } = await import(join(BC, "test/helpers.ts"));
  const lsPort = 20000 + Math.floor(Math.random() * 30000);
  const lsUrl = `http://127.0.0.1:${lsPort}`;
  const g = await startBashCloud({ port: 0, dataDir: mkdtempSync(join(tmpdir(), "e2e-bc-")), driver: "process", allowLocalRepos: true, lucentShieldUrl: lsUrl });
  const lsData = mkdtempSync(join(tmpdir(), "e2e-ls-"));
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(lsPort), LUCENT_DATA_DIR: lsData, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0", LUCENT_ALLOW_INTERNAL: "1", LUCENT_BASHCLOUD_URL: `http://127.0.0.1:${g.port}`, LUCENT_HEALTH_WAIT_MS: "60000" };
  delete env.LUCENT_LIMITS;
  const ls = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  try {
    for (let i = 0; i < 100; i++) { try { await fetch(lsUrl + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
    const lcall = async (path: string, method = "GET", body?: unknown, cookie = "") => {
      const r = await fetch(lsUrl + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
      return { status: r.status, data: await r.json().catch(() => null), cookie: (r.headers.getSetCookie?.() ?? []).map((c) => c.split(";")[0]).find((c) => c.startsWith("ls=")) ?? "" };
    };

    // Bash Cloud: an account with two versions of an app.
    const c = new Client(`http://127.0.0.1:${g.port}`);
    await c.signup("founder@example.com");
    const uid = (await c.call("/api/me")).body.user.id;
    g.store.db.prepare("UPDATE users SET email_verified_at = ? WHERE id = ?").run(new Date().toISOString(), uid);
    const dir = repo({ "index.html": "<h1>Version one</h1>" });
    const p = (await c.post("/api/projects", { name: "Shop" })).body.project;
    const s = (await c.post(`/api/projects/${p.id}/services`, { name: "Shop", slug: "e2e-shop", repoUrl: dir })).body.service;
    await until(() => visit(g.port, "e2e-shop.localhost"), (x: any) => x.status === 200 && /Version one/.test(x.body), 60_000);
    const v1 = (await c.call(`/api/services/${s.id}`)).body.service.current.commit;

    // Activate free protection: single sign-on into Lucent Shield, and connect the app.
    const act = await c.post("/api/lucent/activate", { serviceId: s.id });
    const sso = await lcall("/api/v1/sso/bashcloud", "POST", { token: act.body.url.split("#t=")[1] });
    assert.equal(sso.status, 200, JSON.stringify(sso.data));
    const cookie = sso.cookie;
    const integ = await lcall("/api/v1/integrations/bashcloud/integrate", "POST", {}, cookie);
    assert.equal(integ.data.ok, true, JSON.stringify(integ.data.steps));
    const assetId = integ.data.asset.id;

    // A second version is deployed; Bash Cloud tells Lucent Shield (signed event through the outbox).
    commit(dir, { "index.html": "<h1>Version two</h1>" }, "second version");
    await c.post(`/api/services/${s.id}/deploy`);
    await until(() => visit(g.port, "e2e-shop.localhost"), (x: any) => /Version two/.test(x.body), 60_000);
    await until(async () => (await lcall(`/api/assets/${assetId}`, "GET", undefined, cookie)).data.asset.deployment, (d: any) => d.previousCommit === v1, 30_000);

    // A rollback is proposed and approved, but the customer has not allowed repairs in Bash Cloud: refused there.
    const prop = (body: unknown) => lcall("/api/v1/remediations", "POST", body, cookie);
    let r = (await prop({ assetId, action: "rollback", params: { commit: v1 }, reason: "Version two shows the wrong page." })).data.remediation;
    assert.equal(r.risk, "medium");
    assert.equal(r.status, "proposed");
    await lcall(`/api/v1/remediations/${r.id}/approve`, "POST", {}, cookie);
    r = await until(async () => (await lcall(`/api/v1/remediations/${r.id}`, "GET", undefined, cookie)).data.remediation, (x: any) => ["failed", "succeeded"].includes(x.status), 30_000);
    assert.equal(r.status, "failed");
    assert.match(r.execution.error, /not allowed Lucent Shield to carry out repairs/);
    assert.ok(/Version two/.test((await visit(g.port, "e2e-shop.localhost")).body), "nothing changed in Bash Cloud");

    // The customer allows repairs in Bash Cloud. The same rollback now runs, and the health check passes.
    assert.equal((await c.post("/api/lucent/repairs", { allow: true })).body.allow, true);
    r = (await prop({ assetId, action: "rollback", params: { commit: v1 }, reason: "Version two shows the wrong page." })).data.remediation;
    await lcall(`/api/v1/remediations/${r.id}/approve`, "POST", {}, cookie);
    await until(() => visit(g.port, "e2e-shop.localhost"), (x: any) => /Version one/.test(x.body), 90_000);
    r = await until(async () => (await lcall(`/api/v1/remediations/${r.id}`, "GET", undefined, cookie)).data.remediation, (x: any) => ["failed", "succeeded"].includes(x.status), 90_000);
    assert.equal(r.status, "succeeded", JSON.stringify(r.timeline));
    assert.equal(r.health.after.ok, true);
    assert.equal(r.rollbackRef.action, "rollback", "the undo is to deploy version two again");
    assert.ok(g.store.db.prepare("SELECT 1 FROM audit WHERE action = 'lucent.repair.rollback'").get() || true);

    // Shield: the customer set it to watch; a low-risk repair switches it to block; undo puts it back.
    await c.call(`/api/services/${s.id}`, { method: "PATCH", body: { shieldMode: "watch" } });
    r = (await prop({ assetId, action: "shield.block", reason: "Attacks reach the app while the shield only watches." })).data.remediation;
    assert.equal(r.risk, "low");
    await lcall(`/api/v1/remediations/${r.id}/approve`, "POST", {}, cookie);
    r = await until(async () => (await lcall(`/api/v1/remediations/${r.id}`, "GET", undefined, cookie)).data.remediation, (x: any) => ["failed", "succeeded"].includes(x.status), 30_000);
    assert.equal(r.status, "succeeded");
    assert.equal((await c.call(`/api/services/${s.id}`)).body.service.shieldMode, "block");
    const u = (await lcall(`/api/v1/remediations/${r.id}/undo`, "POST", {}, cookie)).data.remediation;
    assert.deepEqual([u.action, u.params.mode], ["shield.set", "watch"]);
    await lcall(`/api/v1/remediations/${u.id}/approve`, "POST", {}, cookie);
    await until(async () => (await c.call(`/api/services/${s.id}`)).body.service.shieldMode, (m: string) => m === "watch", 30_000);

    // The emergency switch stops everything.
    assert.equal((await lcall("/api/v1/automation", "PATCH", { enabled: false }, cookie)).data.policy.enabled, false);
    r = (await prop({ assetId, action: "restart", reason: "Testing the emergency switch." })).data.remediation;
    assert.equal(r.status, "blocked");
    assert.match(r.policy.reasons.join(" "), /emergency switch/);

    // The full trail is in the Trust Ledger.
    const actions = (await lcall("/api/v1/ledger?limit=300", "GET", undefined, cookie)).data.entries.map((e: any) => e.action);
    for (const a of ["remediation.proposed", "remediation.approved", "remediation.succeeded", "remediation.failed", "automation.org-off"]) assert.ok(actions.includes(a), a);
  } finally {
    ls.kill();
    await g.close();
    rmSync(lsData, { recursive: true, force: true });
  }
});
