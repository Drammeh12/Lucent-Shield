/**
 * Lucent Shield's own signing key (Ed25519), for messages it sends to Bash
 * Cloud: repair actions. Bash Cloud checks them with the public key published
 * at /.well-known/lucent-signing-key, so a stolen Bash Cloud database could not
 * be used to forge them, and Lucent Shield never holds a Bash Cloud secret.
 *
 * The 32-byte seed comes from LUCENT_SIGNING_KEY (base64 or hex), else a file
 * created once in the data directory (readable by the server only).
 */
import { randomBytes, hkdfSync } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { DATA_DIR } from "./db.ts";
import { HybridSigner, publishedDoc } from "./hybrid.ts";

function seed(): Buffer {
  const env = (process.env.LUCENT_SIGNING_KEY ?? "").trim();
  if (env) {
    const b = /^[0-9a-f]{64}$/i.test(env) ? Buffer.from(env, "hex") : Buffer.from(env, "base64");
    if (b.length !== 32) throw new Error("LUCENT_SIGNING_KEY must be 32 bytes, in hex or base64.");
    return b;
  }
  const file = join(DATA_DIR, "signing.key");
  if (!existsSync(file)) {
    writeFileSync(file, randomBytes(32).toString("hex"), { mode: 0o600 });
    try { chmodSync(file, 0o600); } catch { /* best effort */ }
  }
  return Buffer.from(readFileSync(file, "utf8").trim(), "hex");
}

// Ed25519 plus ML-DSA-65 (post-quantum, FIPS 204). The ML-DSA seed is derived from the same
// secret, so there is still only one thing to keep safe.
const s = seed();
const signer = new HybridSigner(s, Buffer.from(hkdfSync("sha512", s, Buffer.alloc(0), "lucent-shield ml-dsa-65 signing key", 32)));
export const PUBLIC_KEY = signer.publicKeys().ed25519;
export const POST_QUANTUM = signer.pqActive;

/**
 * "ls2.<base64url JSON>.<Ed25519>.<ML-DSA-65>" (both over "ls2.<base64url JSON>"), or
 * "ls1.<base64url JSON>.<Ed25519>" on a runtime without ML-DSA (before Node.js 24).
 */
export function signMessage(payload: Record<string, unknown>): string {
  return signer.sign("ls1", "ls2", payload);
}

/** The document published at /.well-known/lucent-signing-key. */
export const keyDocument = (use: string) => publishedDoc(signer, use);
