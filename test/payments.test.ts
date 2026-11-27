// Online payment through a stand-in Paystack that follows Paystack's published
// formats: the server sets the price, the plan switches on only when Paystack
// confirms that exact amount, once, and only owners pay.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { createHmac } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const ROOT = join(import.meta.dirname, "..");
const SECRET = "sk_test_" + "a1b2c3".repeat(6);

// The stand-in Paystack: remembers what it was asked to charge, and reports
// what the test says the customer paid.
const tx = new Map<string, { email: string; amount: number; currency: string; callback: string; paid?: { amount: number; currency: string; status: string } }>();
let fake: Server, fakeUrl = "";
let proc: ChildProcess, base = "", dataDir = "";
before(async () => {
  fake = createServer(async (req, res) => {
    const send = (code: number, body: unknown) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(body)); };
    if (req.headers.authorization !== `Bearer ${SECRET}`) return send(401, { status: false, message: "Invalid key" });
    if (req.method === "POST" && req.url === "/transaction/initialize") {
      let raw = ""; for await (const c of req) raw += c;
      const b = JSON.parse(raw);
      assert.equal(typeof b.amount, "string", "amount is sent as a string in the subunit");
      assert.match(b.reference, /^[A-Za-z0-9.=-]+$/, "only characters Paystack allows");
      assert.equal(typeof b.metadata, "string", "metadata is stringified JSON");
      tx.set(b.reference, { email: b.email, amount: Number(b.amount), currency: b.currency, callback: b.callback_url });
      return send(200, { status: true, message: "Authorization URL created", data: { authorization_url: `https://checkout.paystack.com/${b.reference}`, access_code: "ac_" + b.reference, reference: b.reference } });
    }
    const m = req.url?.match(/^\/transaction\/verify\/(.+)$/);
    if (req.method === "GET" && m) {
      const t = tx.get(decodeURIComponent(m[1]));
      if (!t) return send(400, { status: false, message: "Transaction reference not found" });
      const p = t.paid ?? { amount: t.amount, currency: t.currency, status: "abandoned" };
      return send(200, { status: true, message: "Verification successful", data: { reference: m[1], status: p.status, amount: p.amount, currency: p.currency, paid_at: p.status === "success" ? new Date().toISOString() : null, channel: "card", customer: { email: t.email } } });
    }
    send(404, { status: false });
  });
  await new Promise<void>((r) => fake.listen(0, "127.0.0.1", () => r()));
  fakeUrl = `http://127.0.0.1:${(fake.address() as any).port}`;

  dataDir = mkdtempSync(join(tmpdir(), "ls-pay-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0", LUCENT_PAYSTACK_SECRET_KEY: SECRET, LUCENT_PAYSTACK_URL: fakeUrl, LUCENT_PAYSTACK_USD: "1" };
  delete env.LUCENT_LIMITS;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); fake?.close(); rmSync(dataDir, { recursive: true, force: true }); });

async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const raw = await r.text(); let data: any = null; try { data = JSON.parse(raw); } catch { /* text */ }
  return { status: r.status, data, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}
/** Paystack's webhook: the body, signed with HMAC-SHA512 and the secret key. */
function webhook(event: unknown, key = SECRET) {
  const raw = JSON.stringify(event);
  return fetch(`${base}/api/v1/billing/paystack`, { method: "POST", headers: { "content-type": "application/json", "x-paystack-signature": createHmac("sha512", key).update(raw).digest("hex") }, body: raw });
}
const plan = async (c: string) => (await call("/api/assets", "GET", undefined, c)).data.plan;

test("payments: checkout, webhook, return, once only, exact amounts, owners only", async () => {
  const owner = (await call("/api/signup", "POST", { name: "Amaka", email: "amaka@example.com", password: "Amaka-Long-Password-1" })).cookie;
  const bill = (await call("/api/v1/billing", "GET", undefined, owner)).data;
  assert.deepEqual([bill.online, bill.canPay, bill.currencies], [true, true, ["NGN", "USD"]]);

  // 1. Checkout: the server sets the price (₦15,000 a month, 3 months), whatever the page sends.
  const c1 = await call("/api/v1/billing/checkout", "POST", { plan: "professional", cycle: "monthly", periods: 3, amount: 1 }, owner);
  assert.equal(c1.status, 200, JSON.stringify(c1.data));
  assert.match(c1.data.url, /^https:\/\/checkout\.paystack\.com\//);
  const t1 = tx.get(c1.data.reference)!;
  assert.deepEqual([t1.amount, t1.currency, t1.email], [15_000 * 100 * 3, "NGN", "amaka@example.com"]);
  assert.equal(t1.callback, `${base}/?paystack=1`);
  assert.equal((await call("/api/v1/billing/checkout", "POST", { plan: "enterprise", cycle: "monthly", periods: 1 }, owner)).status, 400, "agreement editions are not paid online");
  assert.equal((await call("/api/v1/billing/checkout", "POST", { plan: "starter", cycle: "monthly", periods: 5 }, owner)).status, 400);

  // Coming back before paying changes nothing.
  assert.equal((await call("/api/v1/billing/verify", "POST", { reference: c1.data.reference }, owner)).data.payment.status, "failed");
  assert.equal((await plan(owner)).code, "trial");

  // 2. A webhook not signed with the secret key is refused.
  const good = { event: "charge.success", data: { reference: c1.data.reference, status: "success", amount: t1.amount, currency: "NGN", paid_at: new Date().toISOString(), channel: "card" } };
  assert.equal((await webhook(good, "sk_test_wrong")).status, 401);
  assert.equal((await fetch(`${base}/api/v1/billing/paystack`, { method: "POST", body: JSON.stringify(good) })).status, 401);
  assert.equal((await plan(owner)).code, "trial");

  // 3. Signed, but for less than was asked: recorded, not applied.
  const c2 = (await call("/api/v1/billing/checkout", "POST", { plan: "professional", cycle: "monthly", periods: 1 }, owner)).data;
  assert.equal((await webhook({ event: "charge.success", data: { reference: c2.reference, status: "success", amount: 100, currency: "NGN" } })).status, 200);
  assert.equal((await plan(owner)).code, "trial", "a wrong amount switches nothing on");
  // Right number, wrong currency: also refused.
  const c2b = (await call("/api/v1/billing/checkout", "POST", { plan: "starter", cycle: "monthly", periods: 1 }, owner)).data;
  await webhook({ event: "charge.success", data: { reference: c2b.reference, status: "success", amount: c2b.amount, currency: "USD" } });
  assert.equal((await plan(owner)).code, "trial");

  // 4. The real webhook: the plan switches on; Paystack sending it again changes nothing.
  assert.equal((await webhook(good)).status, 200);
  const p1 = await plan(owner);
  assert.equal(p1.code, "professional");
  const days = Math.round((Date.parse(p1.endsAt) - Date.now()) / 86_400_000);
  assert.equal(days, 90);
  await webhook(good); await webhook(good);
  assert.equal((await plan(owner)).endsAt, p1.endsAt, "applied once");
  tx.get(c1.data.reference)!.paid = { amount: t1.amount, currency: "NGN", status: "success" };
  assert.equal((await call("/api/v1/billing/verify", "POST", { reference: c1.data.reference }, owner)).data.payment.status, "success");
  assert.equal((await plan(owner)).endsAt, p1.endsAt, "the return after the webhook does not add time again");

  // 5. The return path alone (no webhook yet): the server asks Paystack, in dollars this time, a year.
  const c3 = (await call("/api/v1/billing/checkout", "POST", { plan: "professional", cycle: "annual", periods: 1, currency: "USD" }, owner)).data;
  assert.deepEqual([c3.amount, c3.currency], [12 * 10 * 100, "USD"], "a year is 10 months, in cents");
  tx.get(c3.reference)!.paid = { amount: c3.amount, currency: "USD", status: "success" };
  const v3 = (await call("/api/v1/billing/verify", "POST", { reference: c3.reference }, owner)).data.payment;
  assert.equal(v3.status, "success");
  const p2 = await plan(owner);
  assert.equal(Math.round((Date.parse(p2.endsAt) - Date.parse(p1.endsAt)) / 86_400_000), 365, "more time on the same edition adds on");
  await webhook({ event: "charge.success", data: { reference: c3.reference, status: "success", amount: c3.amount, currency: "USD" } });
  assert.equal((await plan(owner)).endsAt, p2.endsAt);

  // History for the owner; the ledger has the payments and the mismatches.
  const hist = (await call("/api/v1/billing", "GET", undefined, owner)).data.payments;
  assert.deepEqual(hist.map((h: any) => h.status).sort(), ["mismatch", "mismatch", "success", "success"]);
  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  const actions = (db.prepare("SELECT action FROM ledger WHERE action IN ('plan.paid','payment.mismatch','payment.started')").all() as any[]).map((r) => r.action);
  db.close();
  assert.equal(actions.filter((a) => a === "plan.paid").length, 2);
  assert.equal(actions.filter((a) => a === "payment.mismatch").length, 2);
  assert.equal(actions.filter((a) => a === "payment.started").length, 4);

  // Only owners pay, and nobody checks another organisation's payment.
  const team = (await call("/api/orgs", "POST", { name: "Kola Bank" }, owner)).data.org;
  assert.ok(team.id);
  const bisi = (await call("/api/signup", "POST", { name: "Bisi", email: "bisi@example.com", password: "Bisi-Long-Password-1" })).cookie;
  assert.equal((await call("/api/orgs/current/invites", "POST", { email: "bisi@example.com", role: "admin" }, owner)).status, 200);
  const inv = (await call("/api/auth", "GET", undefined, bisi)).data.invites[0];
  assert.equal((await call(`/api/invites/${inv.id}/accept`, "POST", {}, bisi)).status, 200);
  const b2 = (await call("/api/v1/billing", "GET", undefined, bisi)).data;
  assert.deepEqual([b2.canPay, b2.payments.length], [false, 0]);
  assert.equal((await call("/api/v1/billing/checkout", "POST", { plan: "starter", cycle: "monthly", periods: 1 }, bisi)).status, 403);
  assert.equal((await call("/api/v1/billing/verify", "POST", { reference: c3.reference }, owner)).status, 404, "the owner is now in Kola Bank, which did not make that payment");
});
