/**
 * Lucent Shield as a small OpenID Connect issuer, so Azure and Google Cloud can
 * trust it directly and no secret has to be stored for them ("workload
 * identity federation"). It publishes its public key at
 * /.well-known/openid-configuration and /.well-known/jwks.json, and signs
 * ten-minute tokens whose subject names one organisation:
 * lucent:org:<organisation id>. The customer's cloud trusts only that subject.
 *
 * It needs a public HTTPS address (LUCENT_PUBLIC_URL), because Microsoft and
 * Google fetch the public key from it. The private key comes from
 * LUCENT_OIDC_KEY (a PEM), else a file created once in the data directory.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, createSign, createHash, randomUUID, type KeyObject } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { DATA_DIR } from "./db.ts";

let key: KeyObject | null = null;
function privateKey(): KeyObject {
  if (key) return key;
  const env = (process.env.LUCENT_OIDC_KEY ?? "").trim();
  if (env) return (key = createPrivateKey(env.replace(/\\n/g, "\n")));
  const file = join(DATA_DIR, "oidc.key");
  if (!existsSync(file)) {
    const { privateKey: pk } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    writeFileSync(file, pk.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    try { chmodSync(file, 0o600); } catch { /* best effort */ }
  }
  return (key = createPrivateKey(readFileSync(file, "utf8")));
}
function jwk() {
  const pub = createPublicKey(privateKey()).export({ format: "jwk" }) as { n: string; e: string; kty: string };
  const kid = createHash("sha256").update(pub.n).digest("base64url").slice(0, 16);
  return { kty: "RSA", use: "sig", alg: "RS256", kid, n: pub.n, e: pub.e };
}

/** The issuer address, or null when this installation cannot be an issuer. */
export function issuer(): string | null {
  const u = (process.env.LUCENT_PUBLIC_URL ?? "").trim().replace(/\/+$/, "");
  if (/^https:\/\/[^/]+$/.test(u)) return u;
  // Only for automated tests on this machine: a plain-HTTP local issuer.
  if (process.env.LUCENT_OIDC_INSECURE === "1" && /^http:\/\/127\.0\.0\.1:\d+$/.test(u)) return u;
  return null;
}
export const subjectFor = (orgId: string) => `lucent:org:${orgId}`;

export function discovery() {
  const iss = issuer();
  if (!iss) return null;
  return { issuer: iss, jwks_uri: `${iss}/.well-known/jwks.json`, response_types_supported: ["id_token"], subject_types_supported: ["public"], id_token_signing_alg_values_supported: ["RS256"], claims_supported: ["sub", "aud", "exp", "iat", "iss", "jti", "nbf"] };
}
export const jwks = () => ({ keys: [jwk()] });

/** A ten-minute signed token for one organisation, for one audience. */
export function sign(orgId: string, audience: string): string {
  const iss = issuer();
  if (!iss) throw new Error("This installation has no public HTTPS address (LUCENT_PUBLIC_URL), so clouds cannot check its tokens.");
  const now = Math.floor(Date.now() / 1000);
  const b = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const head = b({ alg: "RS256", typ: "JWT", kid: jwk().kid });
  const body = b({ iss, sub: subjectFor(orgId), aud: audience, iat: now, nbf: now - 30, exp: now + 600, jti: randomUUID() });
  return `${head}.${body}.${createSign("RSA-SHA256").update(`${head}.${body}`).sign(privateKey()).toString("base64url")}`;
}
