// Small HTTP helpers shared by every route module.
import type { IncomingMessage, ServerResponse } from "node:http";

export const TRUST_PROXY = process.env.TRUST_PROXY === "1";
export const HTTPS = process.env.LUCENT_PUBLIC_URL?.startsWith("https://") || TRUST_PROXY;

export const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'";

export function json(res: ServerResponse, status: number, body: unknown, headers: Record<string, string | string[]> = {}): void {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": CSP,
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    ...headers,
  });
  res.end(data);
}

/** Reads a JSON body (or, with raw, the text). Bad JSON reads as {}. */
export async function readBody(req: IncomingMessage, limit = 256 * 1024): Promise<any> {
  const text = await readText(req, limit);
  if (!text) return {};
  try { return JSON.parse(text); } catch { return {}; }
}
export async function readText(req: IncomingMessage, limit = 256 * 1024): Promise<string> {
  // Cached, so the self-shield can read the body first and the route can read it again.
  const cached = (req as unknown as { __body?: string }).__body;
  if (cached !== undefined) return cached;
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw new Error("too large");
    chunks.push(c);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  (req as unknown as { __body?: string }).__body = text;
  return text;
}

export function cookies(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of String(req.headers.cookie ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

/** The visitor's address. Behind Bash Cloud's proxy (TRUST_PROXY=1) it is the
 *  last address the proxy added to X-Forwarded-For, which a visitor cannot forge. */
export function clientIp(req: IncomingMessage): string {
  if (TRUST_PROXY) {
    const fwd = String(req.headers["x-forwarded-for"] ?? "").split(",").map((x) => x.trim()).filter(Boolean);
    if (fwd.length) return fwd[fwd.length - 1].slice(0, 64);
  }
  return req.socket.remoteAddress ?? "unknown";
}

/** If an Origin or Referer is present, it must be this site (CSRF defence). */
export function sameSite(req: IncomingMessage): boolean {
  const host = req.headers.host;
  const check = (u?: string) => { if (!u) return undefined; try { return new URL(u).host === host; } catch { return false; } };
  const okOrigin = check(req.headers.origin);
  const okReferer = check(req.headers.referer);
  return !(okOrigin === false || (okOrigin === undefined && okReferer === false));
}

export const cookie = (name: string, value: string, maxAge: number) => `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${HTTPS ? "; Secure" : ""}`;

/** A simple sliding-window limiter, keyed by anything (an address, an account). */
export function limiter(max: number, windowMs: number) {
  const hits = new Map<string, number[]>();
  return (key: string): boolean => {
    const since = Date.now() - windowMs;
    const recent = (hits.get(key) ?? []).filter((t) => t > since);
    if (recent.length >= max) { hits.set(key, recent); return false; }
    recent.push(Date.now());
    hits.set(key, recent);
    if (hits.size > 20_000) for (const [k, v] of hits) if (!v.some((t) => t > since)) hits.delete(k);
    return true;
  };
}

/** Reads ?page and ?limit for lists. */
export function paging(url: URL, max = 200): { limit: number; before?: number } {
  const limit = Math.min(Math.max(1, Number(url.searchParams.get("limit")) || 50), max);
  const before = Number(url.searchParams.get("before")) || undefined;
  return { limit, before };
}
