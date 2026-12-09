/**
 * Argon2id password hashing (RFC 9106), the winner of the Password Hashing
 * Competition and OWASP's first choice. Settings follow OWASP: 46 MiB of
 * memory, 1 pass, 1 lane, so every guess costs an attacker real memory, which
 * is what makes graphics-card cracking slow.
 *
 * Needs Node.js 24.7 or newer. On older runtimes callers keep using scrypt,
 * and old scrypt hashes are upgraded to Argon2id the next time the person
 * signs in (the only moment the password is known).
 *
 * Stored as "argon2id$v=19$m=47104,t=1,p=1$<salt>$<hash>" (base64url).
 */
import * as nodeCrypto from "node:crypto";
import { randomBytes, timingSafeEqual } from "node:crypto";

const argon2Sync: ((alg: string, p: Record<string, unknown>) => Buffer) | undefined = (nodeCrypto as any).argon2Sync;
export const ARGON2_AVAILABLE = typeof argon2Sync === "function";

const M = 47104, T = 1, P = 1, LEN = 32;
const MAX_M = 262144, MAX_T = 10; // refuse stored settings that would let a bad row exhaust the server

function derive(password: string, salt: Buffer, m: number, t: number, p: number, len: number): Buffer {
  return argon2Sync!("argon2id", { message: Buffer.from(password.normalize("NFKC"), "utf8"), nonce: salt, parallelism: p, tagLength: len, memory: m, passes: t });
}

export const isArgon = (stored: string | null | undefined) => typeof stored === "string" && stored.startsWith("argon2id$");

export function argonHash(password: string): string {
  if (!ARGON2_AVAILABLE) throw new Error("Argon2id needs Node.js 24.7 or newer.");
  const salt = randomBytes(16);
  return `argon2id$v=19$m=${M},t=${T},p=${P}$${salt.toString("base64url")}$${derive(password, salt, M, T, P, LEN).toString("base64url")}`;
}

export function argonCheck(password: string, stored: string): boolean {
  if (!ARGON2_AVAILABLE || !isArgon(stored)) return false;
  const [, v, params, salt, hash] = stored.split("$");
  if (v !== "v=19" || !salt || !hash) return false;
  const kv = Object.fromEntries(params.split(",").map((x) => x.split("=")));
  const m = Number(kv.m), t = Number(kv.t), p = Number(kv.p);
  if (!(m >= 8 && m <= MAX_M && t >= 1 && t <= MAX_T && p >= 1 && p <= 4)) return false;
  const want = Buffer.from(hash, "base64url");
  if (want.length < 16 || want.length > 64) return false;
  return timingSafeEqual(derive(password, Buffer.from(salt, "base64url"), m, t, p, want.length), want);
}

/** True when a stored hash should be replaced with a fresh Argon2id one at the next sign-in. */
export function argonUpgradeDue(stored: string | null | undefined): boolean {
  if (!ARGON2_AVAILABLE || !stored) return false;
  if (!isArgon(stored)) return true;
  return !stored.includes(`$m=${M},t=${T},p=${P}$`);
}
