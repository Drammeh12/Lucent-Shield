// Compliance evidence: statuses come from real records, statements need an
// owner or admin and expire, exports are recorded in the ledger, nothing ever
// says "compliant", and each organisation sees only its own.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const ROOT = join(import.meta.dirname, "..");
let proc: ChildProcess, base = "", dataDir = "";

async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let data: any = null; try { data = JSON.parse(text); } catch { /* markdown */ }
  return { status: r.status, data, text, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}
before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "ls-comp-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0" };
  delete env.LUCENT_LIMITS;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); rmSync(dataDir, { recursive: true, force: true }); });

const person = async (name: string) => (await call("/api/signup", "POST", { name, email: `${name.toLowerCase()}@example.com`, password: `${name}-Long-Password-1` })).cookie;
const control = (d: any, ref: string) => d.controls.find((c: any) => c.ref === ref);

test("compliance evidence: honest statuses, statements, expiry, exports and isolation", async () => {
  const owner = await person("Ngozi");
  const viewer = await person("Tunde");
  const outsider = await person("Femi");
  const org = (await call("/api/orgs", "POST", { name: "Lagos Pay" }, owner)).data.org;
  await call("/api/orgs/current/invites", "POST", { email: "tunde@example.com", role: "viewer" }, owner);
  const inv = (await call("/api/auth", "GET", undefined, viewer)).data.invites[0];
  await call(`/api/invites/${inv.id}/accept`, "POST", {}, viewer);

  // Every framework answers, and the word "compliant" never appears.
  for (const fw of ["iso27001", "soc2", "nistcsf", "ndpa"]) {
    const r = await call(`/api/v1/compliance?framework=${fw}`, "GET", undefined, owner);
    assert.equal(r.status, 200);
    assert.ok(r.data.controls.length >= 2, fw);
    assert.doesNotMatch(r.text, /\bcompliant\b/i, `${fw} must never claim compliance`);
    assert.match(r.data.disclaimer, /not an audit/);
  }

  // Evidence decides: nobody here uses two-step login, so A.8.5 is a gap.
  let d = (await call("/api/v1/compliance?framework=iso27001", "GET", undefined, owner)).data;
  assert.equal(control(d, "A.8.5").status, "gap");
  assert.match(control(d, "A.8.5").evidence[0].detail, /0 of 2 members/);
  // Nothing assessed yet: no data, never a pass.
  assert.equal(control(d, "A.8.8").evidence.find((e: any) => e.key === "scanned").status, "no_data");
  // The incident plan is something the platform cannot see: a statement is needed.
  assert.equal(control(d, "A.5.24").status, "attestation_needed");

  // Statements: too short is refused, controls without one refuse it, viewers cannot make one.
  assert.equal((await call("/api/v1/compliance/statements", "POST", { controlId: "iso27001:A.5.24", kind: "attestation", text: "yes" }, owner)).status, 400);
  assert.equal((await call("/api/v1/compliance/statements", "POST", { controlId: "iso27001:A.8.5", kind: "attestation", text: "We all use authenticator apps, trust us." }, owner)).status, 400, "evidence-only controls cannot be attested away");
  assert.equal((await call("/api/v1/compliance/statements", "POST", { controlId: "iso27001:A.5.24", kind: "attestation", text: "Written plan in the shared drive, owner is the CTO." }, viewer)).status, 403);
  assert.equal((await call("/api/v1/compliance/statements", "POST", { controlId: "iso27001:A.5.24", kind: "attestation", text: "Written plan in the shared drive, owner is the CTO." }, owner)).status, 200);
  d = (await call("/api/v1/compliance?framework=iso27001", "GET", undefined, owner)).data;
  assert.equal(control(d, "A.5.24").status, "met");
  assert.equal(control(d, "A.5.24").attestationState.by, "ngozi@example.com");

  // A statement expires: then the control needs one again.
  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  db.prepare("UPDATE compliance_statements SET expires_at = ? WHERE control_id = 'iso27001:A.5.24'").run(new Date(Date.now() - 1000).toISOString());
  db.close();
  d = (await call("/api/v1/compliance?framework=iso27001", "GET", undefined, owner)).data;
  assert.equal(control(d, "A.5.24").status, "attestation_needed");
  assert.equal(control(d, "A.5.24").attestationState.expired, true);

  // Not applicable needs a reason, and can be withdrawn.
  assert.equal((await call("/api/v1/compliance/statements", "POST", { controlId: "ndpa:s.40", kind: "not_applicable", text: "" }, owner)).status, 400);
  assert.equal((await call("/api/v1/compliance/statements", "POST", { controlId: "ndpa:s.40", kind: "not_applicable", text: "We hold no personal data in these systems." }, owner)).status, 200);
  assert.equal(control((await call("/api/v1/compliance?framework=ndpa", "GET", undefined, owner)).data, "s.40").status, "not_applicable");
  assert.equal((await call("/api/v1/compliance/statements", "DELETE", { controlId: "ndpa:s.40", kind: "not_applicable" }, owner)).status, 200);
  assert.notEqual(control((await call("/api/v1/compliance?framework=ndpa", "GET", undefined, owner)).data, "s.40").status, "not_applicable");

  // Exports: viewers cannot; owners get Markdown with the ledger head, and the export is in the ledger.
  assert.equal((await call("/api/v1/compliance", "GET", undefined, viewer)).status, 200, "viewers can look");
  assert.equal((await call("/api/v1/compliance/export?framework=soc2&format=md", "GET", undefined, viewer)).status, 403);
  assert.equal((await call("/api/v1/compliance/export?framework=pci", "GET", undefined, owner)).status, 400);
  const md = await call("/api/v1/compliance/export?framework=soc2&format=md", "GET", undefined, owner);
  assert.equal(md.status, 200);
  assert.match(md.text, /# SOC 2/);
  assert.match(md.text, /Trust Ledger head at export: entry \d+, hash `[0-9a-f]{64}`/);
  assert.doesNotMatch(md.text, /\bcompliant\b/i);
  const js = await call("/api/v1/compliance/export?framework=nistcsf&format=json", "GET", undefined, owner);
  assert.equal(js.data.ledgerHead.hash.length, 64);
  const led = (await call("/api/v1/ledger?action=compliance.exported", "GET", undefined, owner)).data.entries;
  assert.equal(led.length, 2);
  assert.ok((await call("/api/v1/ledger?action=compliance.attested", "GET", undefined, owner)).data.entries.length === 1);
  assert.ok(d.history.length >= 1, "a daily summary is kept");

  // Isolation: another organisation's statements never show up.
  const theirs = (await call("/api/v1/compliance?framework=iso27001", "GET", undefined, outsider)).data;
  assert.equal(control(theirs, "A.5.24").status, "attestation_needed");
  assert.equal(control(theirs, "A.5.24").attestationState, null);
  assert.ok(org.id);
});
