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
 * LUCENT_OIDC_KEY (a PEM), else a file created once in the data directory,
 * and the platform admin can replace it (see rotate below).
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, createSign, createHash, randomUUID, type KeyObject } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, chmodSync, renameSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { DATA_DIR } from "./db.ts";

/*
 * Replacing the key ("rotation") is done in two steps, so no cloud ever sees a
 * token signed by a key it has not fetched yet:
 *   1. a new key is made and published next to the current one;
 *   2. an hour later (how long clouds may keep the key list) it starts signing,
 *      and the old key stays published as "previous" until the next rotation.
 * When a key may have leaked, "at once" skips the wait and stops publishing the
 * old key. Cloud checks can then fail for up to an hour, until each cloud
 * fetches the key list again; the next scan simply tries again.
 *
 * Files in the data directory: oidc.key (signing), oidc.next.key and
 * oidc.next.json (waiting), oidc.prev.pub (public half of the old key).
 * With LUCENT_OIDC_KEY set, the key is the operator's: rotate by setting the
 * new key there and the old one in LUCENT_OIDC_PREVIOUS_KEY for a while.
 */
export const PUBLISH_AHEAD_MS = 3_600_000;
const file = (name: string) => join(DATA_DIR, name);
const writeSecret = (path: string, pem: string) => {
  writeFileSync(path + ".tmp", pem, { mode: 0o600 });
  try { chmodSync(path + ".tmp", 0o600); } catch { /* best effort */ }
  renameSync(path + ".tmp", path);
};
const newKey = () => generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" }) as string;
const fromEnv = () => (process.env.LUCENT_OIDC_KEY ?? "").trim().replace(/\\n/g, "\n");

let key: KeyObject | null = null;
/** Moves a waiting key into place once its hour has passed. */
function promote(): void {
  if (fromEnv() || !existsSync(file("oidc.next.json"))) return;
  let at = 0;
  try { at = Date.parse(JSON.parse(readFileSync(file("oidc.next.json"), "utf8")).activeAt); } catch { /* treat as due */ }
  if (Date.now() < at) return;
  if (existsSync(file("oidc.key"))) writeFileSync(file("oidc.prev.pub"), createPublicKey(createPrivateKey(readFileSync(file("oidc.key"), "utf8"))).export({ type: "spki", format: "pem" }) as string);
  renameSync(file("oidc.next.key"), file("oidc.key"));
  rmSync(file("oidc.next.json"), { force: true });
  key = null;
}
function privateKey(): KeyObject {
  promote();
  if (key) return key;
  const env = fromEnv();
  if (env) return (key = createPrivateKey(env));
  if (!existsSync(file("oidc.key"))) writeSecret(file("oidc.key"), newKey());
  return (key = createPrivateKey(readFileSync(file("oidc.key"), "utf8")));
}
function jwkOf(k: KeyObject) {
  const pub = (k.type === "public" ? k : createPublicKey(k)).export({ format: "jwk" }) as { n: string; e: string };
  const kid = createHash("sha256").update(pub.n).digest("base64url").slice(0, 16);
  return { kty: "RSA", use: "sig", alg: "RS256", kid, n: pub.n, e: pub.e };
}
const jwk = () => jwkOf(privateKey());
function others(): { next: KeyObject | null; previous: KeyObject | null } {
  privateKey();
  const read = (name: string) => { try { return existsSync(file(name)) ? createPublicKey(readFileSync(file(name), "utf8")) : null; } catch { return null; } };
  if (fromEnv()) {
    const prev = (process.env.LUCENT_OIDC_PREVIOUS_KEY ?? "").trim().replace(/\\n/g, "\n");
    let previous: KeyObject | null = null;
    try { previous = prev ? createPublicKey(prev) : null; } catch { /* ignored: not a key */ }
    return { next: null, previous };
  }
  return { next: read("oidc.next.key"), previous: read("oidc.prev.pub") };
}

/** What the platform admin sees: which keys are published and what happens next. */
export function keyStatus() {
  const k = privateKey(), o = others();
  let activeAt: string | null = null;
  try { activeAt = o.next ? JSON.parse(readFileSync(file("oidc.next.json"), "utf8")).activeAt : null; } catch { /* none */ }
  let since: string | null = null;
  try { since = fromEnv() ? null : statSync(file("oidc.key")).mtime.toISOString(); } catch { /* none */ }
  return {
    source: fromEnv() ? "environment" : "data directory",
    issuer: issuer(),
    current: { kid: jwkOf(k).kid, since },
    next: o.next ? { kid: jwkOf(o.next).kid, activeAt } : null,
    previous: o.previous ? { kid: jwkOf(o.previous).kid } : null,
  };
}

/**
 * Starts a rotation. Normally the new key waits an hour before signing; with
 * atOnce it signs now and the old key is no longer published.
 */
export function rotate(atOnce: boolean): ReturnType<typeof keyStatus> {
  if (fromEnv()) throw Object.assign(new Error("The key comes from LUCENT_OIDC_KEY. Put the new key there, and the old one in LUCENT_OIDC_PREVIOUS_KEY until an hour has passed."), { status: 409 });
  privateKey(); // makes sure a signing key exists first
  if (atOnce) {
    writeSecret(file("oidc.key"), newKey());
    rmSync(file("oidc.next.key"), { force: true });
    rmSync(file("oidc.next.json"), { force: true });
    rmSync(file("oidc.prev.pub"), { force: true });
    key = null;
  } else {
    if (existsSync(file("oidc.next.key"))) throw Object.assign(new Error("A new key is already waiting to start signing."), { status: 409 });
    writeSecret(file("oidc.next.key"), newKey());
    writeFileSync(file("oidc.next.json"), JSON.stringify({ activeAt: new Date(Date.now() + PUBLISH_AHEAD_MS).toISOString() }));
  }
  return keyStatus();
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
/** The published keys: the signing key, a waiting key and the previous one. */
export function jwks() {
  const o = others();
  const keys = [jwk(), ...(o.next ? [jwkOf(o.next)] : []), ...(o.previous ? [jwkOf(o.previous)] : [])];
  return { keys: keys.filter((k, i) => keys.findIndex((x) => x.kid === k.kid) === i) };
}

/** A ten-minute signed token for one organisation, for one audience. */
export function sign(orgId: string, audience: string): string {
  const iss = issuer();
  if (!iss) throw new Error("This installation has no public HTTPS address (LUCENT_PUBLIC_URL), so clouds cannot check its tokens.");
  const now = Math.floor(Date.now() / 1000);
  const b = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const k = privateKey();
  const head = b({ alg: "RS256", typ: "JWT", kid: jwkOf(k).kid });
  const body = b({ iss, sub: subjectFor(orgId), aud: audience, iat: now, nbf: now - 30, exp: now + 600, jti: randomUUID() });
  return `${head}.${body}.${createSign("RSA-SHA256").update(`${head}.${body}`).sign(k).toString("base64url")}`;
}
