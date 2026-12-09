/**
 * Hybrid signatures: Ed25519 + ML-DSA-65 (FIPS 204, post-quantum).
 *
 * A signed message is "<v>.<body>.<ed25519 sig>" (classic) or
 * "<v>.<body>.<ed25519 sig>.<ml-dsa-65 sig>" (hybrid). Both signatures cover
 * "<v>.<body>". A hybrid message is only as weak as the stronger of the two:
 * forging it needs both Ed25519 and ML-DSA broken.
 *
 * Downgrade protection: once the signer publishes an ML-DSA key and this
 * runtime can check ML-DSA, a classic message (Ed25519 only) is refused, and a
 * hybrid message must carry a valid ML-DSA signature.
 *
 * ML-DSA needs Node.js 24 or newer (OpenSSL 3.5). On older runtimes we sign and
 * check Ed25519 only, and say so (pqActive = false), never pretending.
 *
 * Both keys come from 32-byte seeds, so a signer can derive them from a secret
 * it already keeps; nothing new to store or lose.
 */
import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";

const ED_PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
const MLDSA65_PKCS8 = Buffer.from("3034020100300b060960864801650304031204228020", "hex");

/** True when this runtime can sign and check ML-DSA-65. */
export const PQ_AVAILABLE: boolean = (() => {
  try {
    const k = createPrivateKey({ key: Buffer.concat([MLDSA65_PKCS8, Buffer.alloc(32, 1)]), format: "der", type: "pkcs8" });
    const sig = sign(null, Buffer.from("check"), k);
    return (k.asymmetricKeyType as string) === "ml-dsa-65" && verify(null, Buffer.from("check"), createPublicKey(k), sig);
  } catch { return false; }
})();

export interface PublicKeys { ed25519: KeyObject; mldsa65: KeyObject | null }

export class HybridSigner {
  readonly ed: KeyObject;
  readonly pq: KeyObject | null;
  constructor(edSeed: Buffer, pqSeed: Buffer | null) {
    if (edSeed.length !== 32) throw new Error("The Ed25519 seed must be 32 bytes.");
    this.ed = createPrivateKey({ key: Buffer.concat([ED_PKCS8, edSeed]), format: "der", type: "pkcs8" });
    this.pq = PQ_AVAILABLE && pqSeed && pqSeed.length === 32 ? createPrivateKey({ key: Buffer.concat([MLDSA65_PKCS8, pqSeed]), format: "der", type: "pkcs8" }) : null;
  }
  get pqActive(): boolean { return !!this.pq; }
  /** base64 SPKI of each public key (pq only when active). */
  publicKeys(): { ed25519: string; mldsa65: string | null } {
    const spki = (k: KeyObject) => (createPublicKey(k).export({ format: "der", type: "spki" }) as Buffer).toString("base64");
    return { ed25519: spki(this.ed), mldsa65: this.pq ? spki(this.pq) : null };
  }
  /** Signs with Ed25519, and ML-DSA-65 when available. "v" is the version tag, e.g. "ls1"/"ls2". */
  sign(classicTag: string, hybridTag: string, payload: Record<string, unknown>): string {
    const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const tag = this.pq ? hybridTag : classicTag;
    const msg = Buffer.from(`${tag}.${body}`);
    const ed = sign(null, msg, this.ed).toString("base64url");
    return this.pq ? `${tag}.${body}.${ed}.${sign(null, msg, this.pq).toString("base64url")}` : `${tag}.${body}.${ed}`;
  }
}

/** Reads a published key document: { alg, key, pq?: { alg: "ML-DSA-65", key } }. */
export function parsePublished(doc: { alg?: string; key?: string; pq?: { alg?: string; key?: string } | null }): PublicKeys {
  if (doc.alg !== "Ed25519" || !doc.key) throw new Error("No Ed25519 key was published.");
  const ed25519 = createPublicKey({ key: Buffer.from(doc.key, "base64"), format: "der", type: "spki" });
  let mldsa65: KeyObject | null = null;
  if (doc.pq && doc.pq.alg === "ML-DSA-65" && doc.pq.key && PQ_AVAILABLE) mldsa65 = createPublicKey({ key: Buffer.from(doc.pq.key, "base64"), format: "der", type: "spki" });
  return { ed25519, mldsa65 };
}

/** The key document a signer publishes. */
export function publishedDoc(signer: HybridSigner, use: string) {
  const k = signer.publicKeys();
  return { alg: "Ed25519", key: k.ed25519, pq: k.mldsa65 ? { alg: "ML-DSA-65", key: k.mldsa65, standard: "FIPS 204" } : null, use };
}

export type Checked = { ok: true; body: string; hybrid: boolean } | { ok: false; reason: string };

/**
 * Checks a classic or hybrid message. Returns the base64url body on success.
 * maxBody limits the body length; tags are e.g. ("ls1", "ls2").
 */
export function checkSigned(token: string, classicTag: string, hybridTag: string, keys: PublicKeys | null, maxBody: number): Checked {
  if (!keys) return { ok: false, reason: "no key" };
  const parts = String(token ?? "").trim().split(".");
  const tag = parts[0];
  if (tag === classicTag ? parts.length !== 3 : tag === hybridTag ? parts.length !== 4 : true) return { ok: false, reason: "format" };
  if (!parts[1] || parts[1].length > maxBody) return { ok: false, reason: "format" };
  const msg = Buffer.from(`${tag}.${parts[1]}`);
  const pqRequired = !!keys.mldsa65; // the signer published an ML-DSA key and we can check it
  try {
    if (!verify(null, msg, keys.ed25519, Buffer.from(parts[2], "base64url"))) return { ok: false, reason: "signature" };
    if (tag === classicTag) {
      if (pqRequired) return { ok: false, reason: "downgrade" };
      return { ok: true, body: parts[1], hybrid: false };
    }
    if (pqRequired) {
      if (!verify(null, msg, keys.mldsa65!, Buffer.from(parts[3], "base64url"))) return { ok: false, reason: "signature" };
      return { ok: true, body: parts[1], hybrid: true };
    }
    // Hybrid message, but this runtime (or the published key) cannot check ML-DSA: Ed25519 alone decides.
    return { ok: true, body: parts[1], hybrid: false };
  } catch { return { ok: false, reason: "signature" }; }
}
