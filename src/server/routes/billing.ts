// Paying for a plan online (Paystack). Owners pay; the plan is switched on
// only once Paystack confirms the payment (see ../payments.ts).
import type { IncomingMessage, ServerResponse } from "node:http";
import { json, readBody, readText, limiter } from "../http.ts";
import { can } from "../access.ts";
import { checkout, verify, settle, payment, payments, paymentsOn, currencies, signedByPaystack, PayError, type Payment } from "../payments.ts";
import { audit, need, type Ctx } from "./ctx.ts";

const perOrg = limiter(10, 10 * 60_000);
const publicUrl = (req: IncomingMessage) => (process.env.LUCENT_PUBLIC_URL ?? "").trim().replace(/\/+$/, "") || `${process.env.TRUST_PROXY === "1" ? "https" : "http"}://${req.headers.host ?? "localhost"}`;
const shown = (p: Payment) => ({ reference: p.reference, edition: p.edition, cycle: p.cycle, periods: p.periods, currency: p.currency, amount: p.amount / 100, status: p.status, createdAt: p.createdAt, paidAt: p.paidAt, channel: p.channel, planUntil: p.planUntil, email: p.email });

/** Paystack's webhook. Answers 200 quickly for any event it signed. */
export async function billingPublicRoutes(req: IncomingMessage, res: ServerResponse, path: string, method: string): Promise<boolean> {
  if (path !== "/api/v1/billing/paystack" || method !== "POST") return false;
  let raw = "";
  try { raw = await readText(req, 64 * 1024); } catch { json(res, 413, { error: "Too large." }); return true; }
  if (!signedByPaystack(raw, String(req.headers["x-paystack-signature"] ?? ""))) { json(res, 401, { error: "Not signed by Paystack." }); return true; }
  let event: any = null;
  try { event = JSON.parse(raw); } catch { /* answered below */ }
  json(res, 200, { ok: true });
  if (event?.event === "charge.success") { try { settle(event.data, "webhook"); } catch (e) { console.error("paystack webhook:", (e as Error).message); } }
  return true;
}

export async function billingRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org, user } = ctx;
  if (!path.startsWith("/api/v1/billing")) return false;

  if (path === "/api/v1/billing" && method === "GET") {
    const canPay = can(ctx.role, "billing");
    json(res, 200, { online: paymentsOn(), currencies: currencies(), canPay, payments: canPay ? payments(org.id).map(shown) : [] });
    return true;
  }
  if (path === "/api/v1/billing/checkout" && method === "POST") {
    if (!need(ctx, "billing")) return true;
    if (!perOrg(org.id)) { json(res, 429, { error: "Too many payment attempts. Wait a few minutes." }); return true; }
    const b = await readBody(req);
    try {
      const out = await checkout({
        orgId: org.id, userId: user.id, email: user.email,
        edition: String(b.plan ?? ""), cycle: b.cycle === "annual" ? "annual" : "monthly",
        periods: Math.floor(Number(b.periods ?? 1)), currency: b.currency === "USD" ? "USD" : "NGN",
        callbackUrl: `${publicUrl(req)}/?paystack=1`,
      });
      audit(ctx, "payment.started", org.name, { reference: out.reference, edition: String(b.plan), amount: out.amount / 100, currency: out.currency });
      json(res, 200, out);
    } catch (e) {
      json(res, e instanceof PayError ? e.status : 500, { error: e instanceof PayError ? e.message : "The payment could not be started." });
    }
    return true;
  }
  if (path === "/api/v1/billing/verify" && method === "POST") {
    if (!need(ctx, "billing")) return true;
    const reference = String((await readBody(req)).reference ?? "");
    const mine = payment(reference);
    if (!mine || mine.orgId !== org.id) { json(res, 404, { error: "No such payment." }); return true; }
    try {
      const p = await verify(reference);
      json(res, 200, { payment: p ? shown(p) : null });
    } catch (e) {
      json(res, e instanceof PayError ? e.status : 500, { error: e instanceof PayError ? e.message : "The payment could not be checked." });
    }
    return true;
  }
  return false;
}
