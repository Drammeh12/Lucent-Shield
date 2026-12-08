// How many times a password appears in known data breaches (Have I Been Pwned's free Pwned
// Passwords service). Private by design: only the first 5 characters of the password's SHA-1
// leave the server, never the password. If the service cannot be reached the answer is 0, so an
// outage never stops anyone. On by default in production; LUCENT_PWNED_URL changes the address,
// or "off" turns it off.
import { createHash } from "node:crypto";

export async function leakedPassword(password: string): Promise<number> {
  const conf = (process.env.LUCENT_PWNED_URL ?? "").trim();
  const base = conf === "off" ? "" : conf || (process.env.NODE_ENV === "production" || !!process.env.LUCENT_PUBLIC_URL ? "https://api.pwnedpasswords.com/range/" : "");
  if (!base || !password) return 0;
  const h = createHash("sha1").update(password).digest("hex").toUpperCase();
  try {
    const r = await fetch(base + h.slice(0, 5), { headers: { "Add-Padding": "true", "user-agent": "Lucent Shield" }, signal: AbortSignal.timeout(2500) });
    if (!r.ok) return 0;
    for (const line of (await r.text()).split("\n")) {
      const [suffix, count] = line.trim().split(":");
      if (suffix === h.slice(5)) return Number(count) || 0;
    }
  } catch { /* unreachable: never block anyone for it */ }
  return 0;
}
export const LEAKED = (n: number) => `This password has appeared in ${n.toLocaleString("en-GB")} data breach${n === 1 ? "" : "es"} online, so attackers try it first. Choose a different one.`;
