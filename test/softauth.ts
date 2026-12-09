/** A software passkey (like a phone's), for tests: makes real WebAuthn answers. */
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";

function enc(v: any): Buffer {
  const head = (major: number, n: number) => n < 24 ? Buffer.from([(major << 5) | n]) : n < 256 ? Buffer.from([(major << 5) | 24, n]) : n < 65536 ? Buffer.from([(major << 5) | 25, n >> 8, n & 255]) : Buffer.concat([Buffer.from([(major << 5) | 26]), Buffer.from([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255])]);
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === "string") { const b = Buffer.from(v); return Buffer.concat([head(3, b.length), b]); }
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(enc)]);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [enc(k), enc(x)])]);
  throw new Error("enc");
}
const sha = (b: Buffer | string) => createHash("sha256").update(b).digest();
const b64u = (b: Buffer) => b.toString("base64url");

export class SoftPasskey {
  readonly credId = randomBytes(32);
  readonly key: { privateKey: KeyObject; publicKey: KeyObject };
  counter = 0;
  userHandle = "";
  readonly kind: "es256" | "ed25519";
  uv: boolean;
  constructor(kind: "es256" | "ed25519" = "es256", uv = true) {
    this.kind = kind;
    this.uv = uv;
    this.key = kind === "es256" ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : generateKeyPairSync("ed25519");
  }
  private cose(): Map<number, any> {
    const j = this.key.publicKey.export({ format: "jwk" }) as any;
    return this.kind === "es256"
      ? new Map<number, any>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(j.x, "base64url")], [-3, Buffer.from(j.y, "base64url")]])
      : new Map<number, any>([[1, 1], [3, -8], [-1, 6], [-2, Buffer.from(j.x, "base64url")]]);
  }
  private authData(rpId: string, attested: boolean): Buffer {
    const flags = 0x01 | (this.uv ? 0x04 : 0) | (attested ? 0x40 : 0);
    const count = Buffer.alloc(4); count.writeUInt32BE(this.counter);
    const parts: Buffer[] = [sha(rpId), Buffer.from([flags]), count];
    if (attested) { const len = Buffer.alloc(2); len.writeUInt16BE(this.credId.length); parts.push(Buffer.alloc(16), len, this.credId, enc(this.cose())); }
    return Buffer.concat(parts);
  }
  /** Answer to navigator.credentials.create(options). */
  create(options: any, origin: string, rpId = options.rp.id) {
    this.userHandle = options.user.id;
    const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: options.challenge, origin, crossOrigin: false }));
    const attestationObject = enc(new Map<string, any>([["fmt", "none"], ["attStmt", new Map()], ["authData", this.authData(rpId, true)]]));
    return { id: b64u(this.credId), rawId: b64u(this.credId), type: "public-key", response: { clientDataJSON: b64u(clientDataJSON), attestationObject: b64u(attestationObject), transports: ["internal", "hybrid"] } };
  }
  /** Answer to navigator.credentials.get(options). */
  get(options: any, origin: string, rpId = options.rpId) {
    this.counter++;
    const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: options.challenge, origin, crossOrigin: false }));
    const authenticatorData = this.authData(rpId, false);
    const data = Buffer.concat([authenticatorData, sha(clientDataJSON)]);
    const signature = this.kind === "es256" ? sign("sha256", data, this.key.privateKey) : sign(null, data, this.key.privateKey);
    return { id: b64u(this.credId), rawId: b64u(this.credId), type: "public-key", response: { clientDataJSON: b64u(clientDataJSON), authenticatorData: b64u(authenticatorData), signature: b64u(signature), userHandle: this.userHandle } };
  }
}
