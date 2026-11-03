// Upgrading from the JSON-file store keeps every account, asset and record,
// and keeps the old files as a backup.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, existsSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scryptSync, randomBytes } from "node:crypto";

const ROOT = join(import.meta.dirname, "..");

test("old data files are imported once, each person gets a workspace, nothing is lost", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ls-mig-"));
  const salt = randomBytes(16).toString("hex");
  const hash = scryptSync("Old-Long-Password-1", Buffer.from(salt, "hex"), 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }).toString("hex");
  const user = { id: "11111111-1111-4111-8111-111111111111", email: "old@example.com", name: "Old Timer", salt, hash, createdAt: "2026-09-01T00:00:00Z", lastLoginAt: null, scans: 4, plan: { code: "team", paidUntil: "2099-01-01T00:00:00Z" } };
  const asset = { id: "22222222-2222-4222-8222-222222222222", ownerId: user.id, name: "old repo", kind: "repo", target: "https://github.com/old/repo", authorized: true, verified: true, verifyToken: "", monitor: false, createdAt: "2026-09-02T00:00:00Z", lastScanAt: "2026-09-03T00:00:00Z", shield: "at_risk", counts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 }, findings: [{ rule: "x", title: "Old finding", severity: "medium", detail: "d", remediation: "r" }] };
  writeFileSync(join(dir, "users.json"), JSON.stringify([user]));
  writeFileSync(join(dir, "assets.json"), JSON.stringify([asset]));
  writeFileSync(join(dir, "authorizations.json"), JSON.stringify([{ assetId: asset.id, name: "old repo", kind: "repo", target: asset.target, ip: "1.2.3.4", userId: user.id, email: user.email, at: "2026-09-03T00:00:00Z" }]));
  writeFileSync(join(dir, "meta.json"), JSON.stringify({ scans: 9 }));
  const port = 20000 + Math.floor(Math.random() * 30000);
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0" };
  const proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  const base = `http://127.0.0.1:${port}`;
  try {
    for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
    const login = await fetch(base + "/api/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: user.email, password: "Old-Long-Password-1" }) });
    assert.equal(login.status, 200, "the old password still works");
    const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0];
    const d = await (await fetch(base + "/api/assets", { headers: { cookie } })).json();
    assert.equal(d.assets.length, 1);
    assert.equal(d.assets[0].name, "old repo");
    assert.equal(d.plan.code, "professional", "the paid plan carries over under its new name");
    const full = await (await fetch(`${base}/api/assets/${asset.id}`, { headers: { cookie } })).json();
    assert.equal(full.asset.findings[0].title, "Old finding");
    const ledger = await (await fetch(base + "/api/v1/ledger?limit=500", { headers: { cookie } })).json();
    assert.ok(ledger.entries.some((e: any) => e.action === "auth.login"));
    assert.ok(existsSync(join(dir, "lucent.db")));
    const backup = readdirSync(dir).find((f) => f.startsWith("json-backup-"))!;
    assert.ok(existsSync(join(dir, backup, "users.json")), "the old files are kept");
    assert.ok(!existsSync(join(dir, "users.json")));
  } finally {
    proc.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});
