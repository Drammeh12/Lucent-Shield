/**
 * Online payment through Paystack (https://paystack.com/docs/api/transaction/).
 *
 *   1. An owner chooses an edition. The server works out the price with
 *      quote() (Bash Cloud discount included), records a pending payment and
 *      asks Paystack for a checkout page ("initialize").
 *   2. The person pays on Paystack's page: card, bank transfer or USSD.
 *   3. Paystack tells Lucent Shield in two ways, whichever arrives first:
 *      a signed webhook (charge.success, HMAC-SHA512 of the body with the
 *      secret key), and the person's return to Lucent Shield, after which the
 *      server asks Paystack itself ("verify"). Nothing the browser says is
 *      trusted on its own.
 *   4. The plan is switched on only when Paystack reports success for that
 *      reference with exactly the amount and currency recorded in step 1, and
 *      only once, however many times Paystack or the browser reports it.
 *
 * Off unless LUCENT_PAYSTACK_SECRET_KEY is set. LUCENT_PAYSTACK_USD=1 also
 * offers dollars (the Paystack account must have USD enabled).
 * LUCENT_PAYSTACK_URL replaces https://api.paystack.co, for tests only.
 */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { db, tx } from "./db.ts";
import { store } from "./store.ts";
import { quote, editionInfo, extendPlan } from "./plans.ts";
import { record } from "./ledger.ts";

const secret = () => (process.env.LUCENT_PAYSTACK_SECRET_KEY ?? "").trim();
const api = () => ((process.env.LUCENT_PAYSTACK_URL ?? "").trim() || "https://api.paystack.co").replace(/\/+$/, "");
export const paymentsOn = () => !!secret();
export const currencies = (): ("NGN" | "USD")[] => (paymentsOn() ? (process.env.LUCENT_PAYSTACK_USD === "1" ? ["NGN", "USD"] : ["NGN"]) : []);

export interface Payment {
  reference: string; orgId: string; userId: string | null; email: string;
  edition: string; cycle: "monthly" | "annual"; periods: number;
  currency: "NGN" | "USD"; amount: number; status: "pending" | "success" | "failed" | "mismatch";
  createdAt: string; paidAt: string | null; channel: string | null; applied: boolean; planUntil: string | null;
}
const row = (r: any): Payment => ({ reference: r.reference, orgId: r.org_id, userId: r.user_id, email: r.email, edition: r.edition, cycle: r.cycle, periods: r.periods, currency: r.currency, amount: r.amount, status: r.status, createdAt: r.created_at, paidAt: r.paid_at, channel: r.channel, applied: !!r.applied, planUntil: r.plan_until });
export const payment = (reference: string): Payment | null => { const r = db.prepare("SELECT * FROM payments WHERE reference = ?").get(reference); return r ? row(r) : null; };
export const payments = (orgId: string, limit = 50): Payment[] => (db.prepare("SELECT * FROM payments WHERE org_id = ? ORDER BY created_at DESC LIMIT ?").all(orgId, limit) as any[]).map(row);

export class PayError extends Error { constructor(message: string, public status = 400) { super(message); } }

async function paystack(path: string, init: RequestInit = {}): Promise<any> {
  let r: Response;
  try {
    r = await fetch(api() + path, { ...init, headers: { authorization: `Bearer ${secret()}`, "content-type": "application/json", ...(init.headers ?? {}) }, signal: AbortSignal.timeout(20_000) });
  } catch { throw new PayError("Paystack could not be reached. Try again in a minute.", 502); }
  const body = await r.json().catch(() => null);
  if (!r.ok || !body?.status) throw new PayError(`Paystack said: ${String(body?.message ?? r.status).slice(0, 200)}`, 502);
  return body.data;
}

/** Step 1: a pending payment and Paystack's checkout address. */
export async function checkout(input: { orgId: string; userId: string; email: string; edition: string; cycle: "monthly" | "annual"; periods: number; currency: "NGN" | "USD"; callbackUrl: string }): Promise<{ url: string; reference: string; amount: number; currency: string }> {
  if (!paymentsOn()) throw new PayError("Online payment is not set up on this installation.", 503);
  const org = store.org(input.orgId);
  const ed = editionInfo(input.edition);
  if (!org || !ed) throw new PayError("Choose an edition.");
  if (![1, 2, 3, 6, 12].includes(input.periods)) throw new PayError("Pay for 1, 2, 3, 6 or 12 periods.");
  if (!currencies().includes(input.currency)) throw new PayError("That currency is not offered here.");
  const price = quote(org, ed.code, input.cycle);
  if (!price) throw new PayError(`${ed.name} is set up by agreement, not paid online.`);
  // Paystack counts in kobo and cents.
  const amount = input.currency === "NGN" ? price.ngn * 100 * input.periods : Math.round(price.usd * 100) * input.periods;
  const reference = `ls-${randomBytes(12).toString("hex")}`;
  db.prepare("INSERT INTO payments (reference, org_id, user_id, email, edition, cycle, periods, currency, amount, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)")
    .run(reference, org.id, input.userId, input.email, ed.code, input.cycle, input.periods, input.currency, amount, new Date().toISOString());
  const data = await paystack("/transaction/initialize", { method: "POST", body: JSON.stringify({
    email: input.email, amount: String(amount), currency: input.currency, reference, callback_url: input.callbackUrl,
    metadata: JSON.stringify({ organisation: org.id, edition: ed.code, cycle: input.cycle, periods: input.periods }),
  }) }).catch((e) => { db.prepare("UPDATE payments SET status = 'failed' WHERE reference = ? AND applied = 0").run(reference); throw e; });
  const url = String(data?.authorization_url ?? "");
  if (!/^https:\/\//.test(url) && !(process.env.LUCENT_PAYSTACK_URL && /^http:\/\/127\.0\.0\.1[:/]/.test(url))) throw new PayError("Paystack did not give a checkout address.", 502);
  return { url, reference, amount, currency: input.currency };
}

/**
 * Step 4: what Paystack reported for a reference. Switches the plan on once,
 * and only for the exact amount and currency asked for.
 */
export function settle(data: any, via: "webhook" | "verify"): Payment | null {
  const p = payment(String(data?.reference ?? ""));
  if (!p) return null;
  if (p.applied || p.status === "mismatch") return p;
  const status = String(data?.status ?? "");
  if (status !== "success") {
    if (["failed", "abandoned", "reversed"].includes(status) && p.status === "pending") db.prepare("UPDATE payments SET status = 'failed' WHERE reference = ? AND applied = 0").run(p.reference);
    return payment(p.reference);
  }
  const amountOk = Number(data.amount) === p.amount && String(data.currency ?? "").toUpperCase() === p.currency;
  if (!amountOk) {
    const changed = db.prepare("UPDATE payments SET status = 'mismatch', paid_at = ? WHERE reference = ? AND applied = 0 AND status <> 'mismatch'").run(new Date().toISOString(), p.reference).changes;
    if (changed) record({ action: "payment.mismatch", orgId: p.orgId, target: p.reference, detail: { expected: { amount: p.amount, currency: p.currency }, reported: { amount: Number(data.amount), currency: String(data.currency ?? "") }, via } });
    return payment(p.reference);
  }
  // Claim and apply in one transaction, so two reports at once apply it once.
  const applied = tx(() => {
    const claimed = db.prepare("UPDATE payments SET applied = 1, status = 'success', paid_at = ?, channel = ? WHERE reference = ? AND applied = 0").run(String(data.paid_at ?? data.paidAt ?? new Date().toISOString()).slice(0, 40), String(data.channel ?? "").slice(0, 30) || null, p.reference).changes;
    if (!claimed) return false;
    const org = store.org(p.orgId);
    if (!org) return true;
    const ngn = p.currency === "NGN" ? p.amount / 100 : 0, usd = p.currency === "USD" ? p.amount / 100 : 0;
    const until = extendPlan(org.id, p.edition, p.cycle, p.periods, { ngn, usd });
    db.prepare("UPDATE payments SET plan_until = ? WHERE reference = ?").run(until, p.reference);
    return true;
  });
  if (applied) {
    const after = payment(p.reference)!;
    const org = store.org(p.orgId);
    const detail = { edition: p.edition, cycle: p.cycle, periods: p.periods, paid: { amount: p.amount / 100, currency: p.currency }, reference: p.reference, until: after.planUntil, via };
    if (org) store.logAuthorization({ orgId: org.id, assetId: "-", name: "Plan payment", kind: "plan", target: org.name, ip: "paystack", userId: p.userId ?? undefined, email: p.email, reference: JSON.stringify(detail) });
    record({ action: "plan.paid", orgId: p.orgId, actorId: p.userId, actorEmail: p.email, target: org?.name ?? p.orgId, detail });
  }
  return payment(p.reference);
}

/** Step 3, the person came back: ask Paystack itself. */
export async function verify(reference: string): Promise<Payment | null> {
  if (!/^ls-[0-9a-f]{24}$/.test(reference)) return null;
  const p = payment(reference);
  if (!p || p.applied || !paymentsOn()) return p;
  const data = await paystack(`/transaction/verify/${encodeURIComponent(reference)}`);
  return settle(data, "verify");
}

/** Step 3, the webhook: true when the signature is Paystack's. */
export function signedByPaystack(raw: string, signature: string): boolean {
  if (!paymentsOn() || !/^[0-9a-f]{128}$/i.test(signature)) return false;
  const want = createHmac("sha512", secret()).update(raw).digest();
  return timingSafeEqual(want, Buffer.from(signature, "hex"));
}
