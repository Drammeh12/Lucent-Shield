/**
 * Sovereign installations: Lucent Shield on the customer's own servers.
 *
 * LUCENT_SOVEREIGN=1 turns off every call this installation would make on its
 * own initiative to a service outside the customer's control:
 *   - site icons are no longer fetched from Google;
 *   - dependency advisories are checked only against LUCENT_OSV_URL (an
 *     internal OSV mirror), or not at all, and the report says so.
 * What remains is what the customer configures: the targets they assess, a
 * Bash Cloud link (only with LUCENT_BASHCLOUD_URL), an alert webhook (only with
 * LUCENT_ALERT_WEBHOOK), Paystack (only with LUCENT_PAYSTACK_SECRET_KEY). outbound() lists all of it for the administrator.
 */
import { osvBase } from "../scanners/dependencies.ts";
import { store } from "./store.ts";

export const SOVEREIGN = (process.env.LUCENT_SOVEREIGN ?? "").trim() === "1";

const host = (u: string) => { try { return new URL(u).host; } catch { return u ? "(invalid address)" : ""; } };

export interface Outbound { name: string; destination: string; purpose: string; state: "on" | "off"; outside: boolean }

/** Every destination this installation may contact, and whether it is switched on. */
export function outbound(): Outbound[] {
  const osv = osvBase();
  const bc = (process.env.LUCENT_BASHCLOUD_URL ?? "").trim();
  const hook = (process.env.LUCENT_ALERT_WEBHOOK ?? "").trim();
  const github = !!(process.env.LUCENT_GITHUB_TOKEN ?? "").trim();
  return [
    { name: "Site icons", destination: "www.google.com", purpose: "Small icons for website assets on the dashboard", state: SOVEREIGN ? "off" : "on", outside: true },
    { name: "Dependency advisories", destination: osv ? host(osv) : "none", purpose: "Package names and versions (never code) checked against published vulnerabilities", state: osv ? "on" : "off", outside: osv === "https://api.osv.dev" },
    { name: "Bash Cloud", destination: bc ? host(bc) : "none", purpose: "Single sign-on, deployment events, approved repairs", state: bc ? "on" : "off", outside: !!bc },
    { name: "Alert webhook", destination: hook ? host(hook) : "none", purpose: "Alerts sent to Slack, Discord or your own endpoint", state: hook ? "on" : "off", outside: !!hook },
    { name: "Private GitHub repositories", destination: github ? "github.com" : "none", purpose: "The platform admin's token for cloning private repositories", state: github ? "on" : "off", outside: github },
    { name: "Online payment", destination: (process.env.LUCENT_PAYSTACK_SECRET_KEY ?? "").trim() ? "api.paystack.co" : "none", purpose: "Checkout pages and payment checks for plans (the payer's email and the amount, never card details)", state: (process.env.LUCENT_PAYSTACK_SECRET_KEY ?? "").trim() ? "on" : "off", outside: !!(process.env.LUCENT_PAYSTACK_SECRET_KEY ?? "").trim() },
    { name: "Cloud accounts", destination: "AWS, Azure and Google Cloud APIs", purpose: "Read-only review of the cloud accounts your members connect, with the read-only access they give", state: store.list().some((a) => a.kind === "cloud") ? "on" : "off", outside: true },
    { name: "Assessment targets", destination: "the sites and repositories your members add", purpose: "Read-only assessments of assets you own", state: "on", outside: false },
  ];
}
