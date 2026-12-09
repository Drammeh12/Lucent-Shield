/**
 * Passkeys (WebAuthn Level 2/3): sign in with a fingerprint, face or device PIN.
 *
 * The private key never leaves the person's phone or laptop; we keep only its
 * public key. Each sign-in is a signature over a fresh one-time challenge, made
 * only on this site's address (rpId), so a phishing site cannot use it, and
 * only after the device checked the person (user verification: fingerprint,
 * face or PIN). That makes a passkey two factors in one: something you have and
 * something you are.
 *
 * Self-contained: no outside packages. We request no attestation ("none"), so
 * any standard passkey works (phones, laptops, security keys, password managers).
 * Algorithms: ES256 (-7), EdDSA (-8), RS256 (-257).
 */
import { createHash, createPublicKey, randomBytes, verify, type KeyObject } from "node:crypto";

/* ---------------- CBOR (RFC 8949), just what WebAuthn needs ---------------- */

function cbor(buf: Buffer, pos = 0, depth = 0): { v: any; p: number } {
  if (depth > 16) throw new Error("CBOR too deep");
  if (pos >= buf.length) throw new Error("CBOR truncated");
  const ib = buf[pos++], major = ib >> 5, info = ib & 31;
  let n: number;
  if (info < 24) n = info;
  else if (info === 24) n = buf.readUInt8(pos), pos += 1;
  else if (info === 25) n = buf.readUInt16BE(pos), pos += 2;
  else if (info === 26) n = buf.readUInt32BE(pos), pos += 4;
  else if (info === 27) { const big = buf.readBigUInt64BE(pos); pos += 8; if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("CBOR number too big"); n = Number(big); }
  else throw new Error("CBOR indefinite lengths are not supported");
  switch (major) {
    case 0: return { v: n, p: pos };
    case 1: return { v: -1 - n, p: pos };
    case 2: { if (pos + n > buf.length) throw new Error("CBOR truncated"); return { v: buf.subarray(pos, pos + n), p: pos + n }; }
    case 3: { if (pos + n > buf.length) throw new Error("CBOR truncated"); return { v: buf.subarray(pos, pos + n).toString("utf8"), p: pos + n }; }
    case 4: { if (n > 1000) throw new Error("CBOR too long"); const a: any[] = []; for (let i = 0; i < n; i++) { const r = cbor(buf, pos, depth + 1); a.push(r.v); pos = r.p; } return { v: a, p: pos }; }
    case 5: { if (n > 1000) throw new Error("CBOR too long"); const m = new Map<any, any>(); for (let i = 0; i < n; i++) { const k = cbor(buf, pos, depth + 1); const v = cbor(buf, k.p, depth + 1); m.set(k.v, v.v); pos = v.p; } return { v: m, p: pos }; }
    case 6: return cbor(buf, pos, depth + 1); // tags: take the value
    case 7: if (info === 20) return { v: false, p: pos }; if (info === 21) return { v: true, p: pos }; if (info === 22 || info === 23) return { v: null, p: pos }; throw new Error("CBOR floats are not supported");
  }
  throw new Error("CBOR major type");
}
const decodeOne = (b: Buffer) => cbor(b, 0);

/* ---------------- helpers ---------------- */

const b64u = (b: Buffer | Uint8Array) => Buffer.from(b).toString("base64url");
const fromB64u = (s: unknown, max = 64 * 1024): Buffer => {
  if (typeof s !== "string" || s.length > max || !/^[A-Za-z0-9_-]*={0,2}$/.test(s)) throw new PasskeyError("The passkey answer is damaged.");
  return Buffer.from(s, "base64url");
};
const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest();

export class PasskeyError extends Error {}

export const ALGS = [-7, -8, -257] as const; // ES256, EdDSA, RS256

/** A COSE public key as a Node KeyObject, with its algorithm. */
function coseKey(m: Map<any, any>): { key: KeyObject; alg: number } {
  const kty = m.get(1), alg = m.get(3);
  if (kty === 2 && alg === -7 && m.get(-1) === 1) return { alg, key: createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64u(m.get(-2)), y: b64u(m.get(-3)) }, format: "jwk" }) };
  if (kty === 1 && alg === -8 && m.get(-1) === 6) return { alg, key: createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: b64u(m.get(-2)) }, format: "jwk" }) };
  if (kty === 3 && alg === -257) {
    const key = createPublicKey({ key: { kty: "RSA", n: b64u(m.get(-1)), e: b64u(m.get(-2)) }, format: "jwk" });
    if ((key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw new PasskeyError("This security key uses a weak RSA key.");
    return { alg, key };
  }
  throw new PasskeyError("This passkey uses an algorithm we do not accept.");
}

function checkSig(alg: number, key: KeyObject, data: Buffer, sig: Buffer): boolean {
  try {
    if (alg === -8) return verify(null, data, key, sig);
    return verify("sha256", data, key, sig); // ES256 (DER signature) and RS256 (PKCS#1 v1.5)
  } catch { return false; }
}

interface AuthData { rpIdHash: Buffer; flags: number; signCount: number; aaguid?: Buffer; credId?: Buffer; cose?: Map<any, any> }
function parseAuthData(a: Buffer): AuthData {
  if (a.length < 37) throw new PasskeyError("The passkey answer is damaged.");
  const out: AuthData = { rpIdHash: a.subarray(0, 32), flags: a[32], signCount: a.readUInt32BE(33) };
  if (out.flags & 0x40) {
    if (a.length < 55) throw new PasskeyError("The passkey answer is damaged.");
    out.aaguid = a.subarray(37, 53);
    const len = a.readUInt16BE(53);
    if (len > 1023 || 55 + len > a.length) throw new PasskeyError("The passkey answer is damaged.");
    out.credId = a.subarray(55, 55 + len);
    const r = cbor(a, 55 + len);
    if (!(r.v instanceof Map)) throw new PasskeyError("The passkey answer is damaged.");
    out.cose = r.v;
  }
  return out;
}

function checkClient(clientDataJSON: Buffer, type: string, challenge: string, origins: string[]): void {
  let c: any;
  try { c = JSON.parse(clientDataJSON.toString("utf8")); } catch { throw new PasskeyError("The passkey answer is damaged."); }
  if (c.type !== type) throw new PasskeyError("The passkey answer is of the wrong kind.");
  if (typeof c.challenge !== "string" || c.challenge.replace(/=+$/, "") !== challenge) throw new PasskeyError("That passkey request has expired. Try again.");
  if (!origins.includes(c.origin)) throw new PasskeyError("This passkey was used on a different website.");
  if (c.crossOrigin === true) throw new PasskeyError("Passkeys cannot be used from inside another website.");
}

function checkFlags(d: AuthData, rpId: string): void {
  if (!d.rpIdHash.equals(sha256(rpId))) throw new PasskeyError("This passkey belongs to a different website.");
  if (!(d.flags & 0x01)) throw new PasskeyError("The device did not confirm you were present.");
  if (!(d.flags & 0x04)) throw new PasskeyError("The device did not check your fingerprint, face or PIN. Use a device with one of those.");
}

/* ---------------- challenges: one-time, 5 minutes ---------------- */

const challenges = new Map<string, { purpose: string; subject: string; exp: number }>();
export function newChallenge(purpose: "register" | "login", subject = ""): string {
  const now = Date.now();
  if (challenges.size > 10_000) for (const [k, v] of challenges) if (v.exp < now) challenges.delete(k);
  if (challenges.size > 50_000) throw new PasskeyError("Too many passkey requests right now. Try again in a minute.");
  const c = b64u(randomBytes(32));
  challenges.set(c, { purpose, subject, exp: now + 5 * 60_000 });
  return c;
}
/** Takes a challenge out of the store (single use). Returns its subject, or throws. */
function takeChallenge(clientDataJSON: Buffer, purpose: string): { challenge: string; subject: string } {
  let c: any;
  try { c = JSON.parse(clientDataJSON.toString("utf8")); } catch { throw new PasskeyError("The passkey answer is damaged."); }
  const challenge = String(c?.challenge ?? "").replace(/=+$/, "");
  const got = challenges.get(challenge);
  challenges.delete(challenge);
  if (!got || got.purpose !== purpose || got.exp < Date.now()) throw new PasskeyError("That passkey request has expired. Try again.");
  return { challenge, subject: got.subject };
}

/* ---------------- options for the browser ---------------- */

export function registrationOptions(o: { rpId: string; rpName: string; userHandle: string; userName: string; displayName: string; exclude: string[]; subject: string }) {
  return {
    challenge: newChallenge("register", o.subject),
    rp: { id: o.rpId, name: o.rpName },
    user: { id: o.userHandle, name: o.userName, displayName: o.displayName },
    pubKeyCredParams: ALGS.map((alg) => ({ type: "public-key", alg })),
    timeout: 300_000,
    attestation: "none",
    authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
    excludeCredentials: o.exclude.map((id) => ({ type: "public-key", id })),
  };
}

/** Sign-in options. With `allow` (a second step after the password), only that person's passkeys; else any (discoverable). */
export function loginOptions(o: { rpId: string; subject?: string; allow?: { id: string; transports?: string[] }[] }) {
  return { challenge: newChallenge("login", o.subject ?? ""), rpId: o.rpId, timeout: 300_000, userVerification: "required", allowCredentials: (o.allow ?? []).map((c) => ({ type: "public-key", id: c.id, ...(c.transports?.length ? { transports: c.transports } : {}) })) };
}

/* ---------------- verification ---------------- */

export interface NewPasskey { id: string; publicKey: string; alg: number; signCount: number; aaguid: string; backedUp: boolean; transports: string[] }

/** Checks a new passkey from navigator.credentials.create(). Returns what to store. `subject` is who asked for it. */
export function verifyRegistration(resp: any, o: { rpId: string; origins: string[] }): NewPasskey & { subject: string } {
  const r = resp?.response ?? {};
  const clientDataJSON = fromB64u(r.clientDataJSON, 4096), attObj = fromB64u(r.attestationObject, 64 * 1024);
  const { challenge, subject } = takeChallenge(clientDataJSON, "register");
  checkClient(clientDataJSON, "webauthn.create", challenge, o.origins);
  let att: any;
  try { att = decodeOne(attObj).v; } catch { throw new PasskeyError("The passkey answer is damaged."); }
  if (!(att instanceof Map) || !Buffer.isBuffer(att.get("authData"))) throw new PasskeyError("The passkey answer is damaged.");
  const d = parseAuthData(att.get("authData"));
  checkFlags(d, o.rpId);
  if (!d.credId || !d.cose) throw new PasskeyError("The device did not create a passkey.");
  if (resp?.id && fromB64u(resp.id, 2048).compare(d.credId) !== 0) throw new PasskeyError("The passkey answer is damaged.");
  const { key, alg } = coseKey(d.cose);
  const transports = Array.isArray(r.transports) ? r.transports.filter((t: unknown) => typeof t === "string" && /^[a-z-]{2,20}$/.test(t)).slice(0, 6) : [];
  return { subject, id: b64u(d.credId), publicKey: (key.export({ format: "der", type: "spki" }) as Buffer).toString("base64"), alg, signCount: d.signCount, aaguid: d.aaguid!.toString("hex"), backedUp: !!(d.flags & 0x10), transports };
}

export interface StoredPasskey { id: string; publicKey: string; alg: number; signCount: number; userHandle: string }

/**
 * Checks a sign-in from navigator.credentials.get(). `find` looks up the stored passkey by id.
 * Returns the passkey and its new counter (save it). Throws PasskeyError with a plain reason.
 */
export function verifyLogin(resp: any, o: { rpId: string; origins: string[]; find: (id: string) => StoredPasskey | null }): { passkey: StoredPasskey; signCount: number; subject: string } {
  const r = resp?.response ?? {};
  const clientDataJSON = fromB64u(r.clientDataJSON, 4096), authData = fromB64u(r.authenticatorData, 4096), sig = fromB64u(r.signature, 4096);
  const { challenge, subject } = takeChallenge(clientDataJSON, "login");
  checkClient(clientDataJSON, "webauthn.get", challenge, o.origins);
  const id = b64u(fromB64u(resp?.id ?? resp?.rawId, 2048));
  const pk = o.find(id);
  if (!pk) throw new PasskeyError("This passkey is not linked to an account here. Sign in with your password, then add it again.");
  if (r.userHandle && b64u(fromB64u(r.userHandle, 256)) !== pk.userHandle) throw new PasskeyError("This passkey does not match its account.");
  const d = parseAuthData(authData);
  checkFlags(d, o.rpId);
  const key = createPublicKey({ key: Buffer.from(pk.publicKey, "base64"), format: "der", type: "spki" });
  if (!checkSig(pk.alg, key, Buffer.concat([authData, sha256(clientDataJSON)]), sig)) throw new PasskeyError("The passkey signature is not valid.");
  // A counter that goes backwards means the key may have been copied.
  if ((d.signCount > 0 || pk.signCount > 0) && d.signCount <= pk.signCount) throw new PasskeyError("This passkey looks copied, so it was refused. Sign in another way and remove it.");
  return { passkey: pk, signCount: d.signCount, subject };
}

/** Where this request came from, for the origin check: https://host (http only on localhost). */
export function requestOrigin(req: { headers: Record<string, any>; socket?: any }): { origin: string; rpId: string } {
  const host = String(req.headers["x-forwarded-host"] ?? req.headers.host ?? "").split(",")[0].trim().toLowerCase();
  const rpId = host.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
  const local = rpId === "localhost" || rpId.endsWith(".localhost") || rpId === "127.0.0.1";
  const proto = String(req.headers["x-forwarded-proto"] ?? (req.socket?.encrypted ? "https" : "http")).split(",")[0].trim();
  return { origin: `${local ? proto : "https"}://${host}`, rpId };
}

/** A random, stable id for a person's passkeys (not their email or user id). */
export const newUserHandle = () => b64u(randomBytes(16));
