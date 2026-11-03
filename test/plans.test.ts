// Editions and trials: a 14-day trial for new accounts (once per person, ever),
// Community after it, plans set by the admin with the price worked out by the
// server, and the limits enforced by the server.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { entitlement, monitorActive, scanBlocked, monitorBlocked, quote } from "../src/server/plans.ts";
import type { Org } from "../src/server/store.ts";

const ROOT = join(import.meta.dirname, "..");
let proc: ChildProcess, site: Server, base = "", sitePort = 0, dataDir = "";
const tokens = new Set<string>();

async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, data: await r.json().catch(() => null), cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}
function sql(text: string, ...args: any[]) {
  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  try { db.exec("PRAGMA busy_timeout = 5000"); return db.prepare(text).run(...args); } finally { db.close(); }
}

before(async () => {
  site = createServer((req, res) => {
    if (req.url === "/.well-known/lucent-verify.txt") { res.writeHead(200); return res.end([...tokens].join("\n")); }
    res.writeHead(200, { "content-type": "text/html" });
    res.end("<!doctype html><title>Shop</title>");
  });
  await new Promise<void>((r) => site.listen(0, "127.0.0.1", r));
  sitePort = (site.address() as { port: number }).port;
  dataDir = mkdtempSync(join(tmpdir(), "ls-plans-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0", LUCENT_ALLOW_INTERNAL: "1", LUCENT_ADMIN_EMAIL: "boss@example.com", LUCENT_ADMIN_PASSWORD: "Boss-Long-Password-1" };
  delete env.LUCENT_LIMITS;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); site?.close(); rmSync(dataDir, { recursive: true, force: true }); });

async function account(name: string) {
  const s = await call("/api/signup", "POST", { name, email: `${name.toLowerCase()}@example.com`, password: `${name}-Long-Password-1` });
  assert.equal(s.status, 200);
  return { cookie: s.cookie, trialStarted: s.data.trialStarted as boolean };
}
async function verifiedSite(cookie: string) {
  const a = await call("/api/assets", "POST", { name: "shop", kind: "web", target: `http://127.0.0.1:${sitePort}`, authorized: true }, cookie);
  const full = await call(`/api/assets/${a.data.asset.id}`, "GET", undefined, cookie);
  tokens.add(full.data.asset.verifyToken);
  assert.equal((await call(`/api/assets/${a.data.asset.id}/verify`, "POST", {}, cookie)).data.verified, true);
  return a.data.asset.id as string;
}
const scan = (cookie: string, id: string) => call(`/api/assets/${id}/scan`, "POST", { authorized: true }, cookie);
const orgId = async (cookie: string) => (await call("/api/auth", "GET", undefined, cookie)).data.org.id as string;

test("a new account gets a 14-day trial; when it ends, Community keeps the data but limits scans and monitoring", async () => {
  const { cookie, trialStarted } = await account("Ada");
  assert.equal(trialStarted, true);
  let plan = (await call("/api/assets", "GET", undefined, cookie)).data.plan;
  assert.equal(plan.code, "trial");
  assert.equal(plan.trialKind, "external");
  assert.ok(Math.abs(Date.parse(plan.endsAt) - Date.now() - 14 * 86_400_000) < 60_000);
  const id = await verifiedSite(cookie);
  assert.equal((await scan(cookie, id)).status, 200);
  // The trial ends.
  sql("UPDATE orgs SET doc = json_set(doc, '$.trial.endsAt', '2020-01-01T00:00:00Z') WHERE id = ?", await orgId(cookie));
  plan = (await call("/api/assets", "GET", undefined, cookie)).data.plan;
  assert.equal(plan.code, "community");
  assert.equal((await call(`/api/assets/${id}`, "GET", undefined, cookie)).data.asset.lastScanAt !== null, true, "findings are kept");
  for (let i = 0; i < 3; i++) assert.equal((await scan(cookie, id)).status, 200, "3 scans a month on Community");
  const over = await scan(cookie, id);
  assert.equal(over.status, 402);
  assert.equal(over.data.code, "plan_limit");
  const mon = await call(`/api/assets/${id}/monitor`, "POST", { on: true, authorized: true }, cookie);
  assert.equal(mon.status, 402, "no monitoring on Community");
});

test("the trial is once per person: deleting the account and signing up again does not start another", async () => {
  const first = await account("Tayo");
  assert.equal(first.trialStarted, true);
  assert.equal((await call("/api/account/delete", "POST", { password: "Tayo-Long-Password-1", confirm: "DELETE" }, first.cookie)).status, 200);
  const again = await account("Tayo");
  assert.equal(again.trialStarted, false);
  assert.equal((await call("/api/assets", "GET", undefined, again.cookie)).data.plan.code, "community");
});

test("the admin switches an edition on after payment; the server works out the price; nobody else can", async () => {
  const { cookie } = await account("Chidi");
  const org = await orgId(cookie);
  const admin = (await account("Boss")).cookie;
  assert.equal((await call("/api/admin/plan", "POST", { orgId: org, plan: "starter" }, cookie)).status, 403);
  assert.equal((await call("/api/admin/plan", "POST", { orgId: org, plan: "starter", cycle: "annual" }, admin)).status, 200);
  const plan = (await call("/api/assets", "GET", undefined, cookie)).data.plan;
  assert.equal(plan.code, "starter");
  assert.equal(plan.scanLimit, 60);
  assert.ok(Date.parse(plan.endsAt) - Date.now() > 360 * 86_400_000, "a year");
  const ledger = (await call("/api/v1/ledger", "GET", undefined, cookie)).data.entries;
  const change = ledger.find((e: any) => e.action === "plan.changed");
  assert.equal(change.detail.charged.ngn, 50_000, "a year costs 10 months");
  assert.equal(change.actorEmail, "boss@example.com");
});

test("plan rules", () => {
  const now = Date.parse("2026-11-15T00:00:00Z");
  const org: Org = { id: "o", name: "O", kind: "personal", createdBy: "u", createdAt: "2026-10-01T00:00:00Z" };
  assert.equal(entitlement(org, true, now).scanLimit, null, "the platform admin has no limits");
  assert.equal(entitlement(org, false, now).code, "community");
  assert.equal(monitorActive(entitlement(org, false, now)), false);
  assert.match(monitorBlocked(entitlement(org, false, now), 0) ?? "", /trial and paid plans/);
  // A Bash Cloud trial: 30 days, Bash Cloud prices.
  org.trial = { kind: "bashcloud", startedAt: "2026-11-01T00:00:00Z", endsAt: "2026-12-01T00:00:00Z" };
  const t = entitlement(org, false, now);
  assert.equal(t.code, "trial");
  assert.equal(t.discount, 25);
  assert.deepEqual(quote(org, "professional", "monthly"), { ngn: 11_250, usd: 9, listNgn: 15_000, listUsd: 12, discount: 25 });
  assert.equal(quote(org, "sovereign", "monthly"), null, "Sovereign is sold by contract");
  // A paid edition counts scans per calendar month.
  org.plan = { edition: "professional", cycle: "monthly", paidUntil: "2026-12-10T00:00:00Z" };
  org.usage = { period: "2026-11", scans: 300 };
  assert.match(scanBlocked(entitlement(org, false, now)) ?? "", /renew on the 1st/);
  org.usage = { period: "2026-10", scans: 300 };
  assert.equal(scanBlocked(entitlement(org, false, now)), null, "last month's scans do not count");
});
