/**
 * Lucent Shield's own signing key (Ed25519), for messages it sends to Bash
 * Cloud: repair actions. Bash Cloud checks them with the public key published
 * at /.well-known/lucent-signing-key, so a stolen Bash Cloud database could not
 * be used to forge them, and Lucent Shield never holds a Bash Cloud secret.
 *
 * The 32-byte seed comes from LUCENT_SIGNING_KEY (base64 or hex), else a file
 * created once in the data directory (readable by the server only).
 */
import { createPrivateKey, createPublicKey, sign, randomBytes, type KeyObject } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { DATA_DIR } from "./db.ts";

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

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

const key: KeyObject = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed()]), format: "der", type: "pkcs8" });
export const PUBLIC_KEY = (createPublicKey(key).export({ format: "der", type: "spki" }) as Buffer).toString("base64");

/** "ls1.<base64url JSON>.<base64url Ed25519 signature over "ls1.<base64url JSON>">". */
export function signMessage(payload: Record<string, unknown>): string {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `ls1.${body}.${sign(null, Buffer.from(`ls1.${body}`), key).toString("base64url")}`;
}
