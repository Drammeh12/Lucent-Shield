/**
 * Bash Cloud integration.
 *
 * Bash Cloud signs two kinds of short-lived messages with its Ed25519 key:
 *  - "sso": a person clicked "Activate my free protection" in Bash Cloud. It
 *    proves who they are (Bash Cloud account, verified email) and which app
 *    they deployed. Valid for at most 5 minutes and usable once.
 *  - "event": an app of a person who activated Lucent Shield was deployed.
 *    Valid for at most 10 minutes; each event id is processed once, so retries
 *    and replays change nothing.
 *
 * Lucent Shield holds only Bash Cloud's PUBLIC key (LUCENT_BASHCLOUD_PUBLIC_KEY,
 * or fetched from LUCENT_BASHCLOUD_URL/.well-known/bashcloud-signing-key). No
 * password, password hash or shared secret ever passes between the products.
 *
 * Message format: "bc1.<base64url JSON payload>.<base64url signature>", the
 * signature covering "bc1.<base64url JSON payload>".
 */
import { createPublicKey } from "node:crypto";
import { checkSigned, parsePublished, type PublicKeys } from "./hybrid.ts";
import { store, type Asset, type Org, type User } from "./store.ts";
import { record } from "./ledger.ts";
import { signal } from "./detective.ts";
import type { PendingApp } from "./sessions.ts";

export interface BcPayload {
  iss: "bashcloud";
  aud: "lucent-shield";
  typ: "sso" | "event";
  iat: number;
  exp: number;
  jti: string;
  sub: string;
  email: string;
  email_verified: boolean;
  name?: string;
  app?: PendingApp;
  event?: { type: string };
  /** Telemetry carried by the event (crash error, attack summary). Checked and clipped by Detective. */
  data?: Record<string, unknown>;
}

const BASE = () => (process.env.LUCENT_BASHCLOUD_URL ?? "").trim().replace(/\/+$/, "");
const status = { keySource: "none" as "env" | "fetched" | "none", keyFetchedAt: null as string | null, lastError: null as string | null, lastEventAt: null as string | null, lastSsoAt: null as string | null };
let cached: { keys: PublicKeys; at: number } | null = null;

/** Keys pinned in the environment: LUCENT_BASHCLOUD_PUBLIC_KEY (Ed25519, base64 SPKI or PEM) and optionally LUCENT_BASHCLOUD_PQ_PUBLIC_KEY (ML-DSA-65). */
function envKeys(): PublicKeys | null {
  const t = (process.env.LUCENT_BASHCLOUD_PUBLIC_KEY ?? "").trim();
  if (!t) return null;
  const ed = t.includes("BEGIN") ? (createPublicKey(t).export({ format: "der", type: "spki" }) as Buffer).toString("base64") : t;
  const pq = (process.env.LUCENT_BASHCLOUD_PQ_PUBLIC_KEY ?? "").trim();
  return parsePublished({ alg: "Ed25519", key: ed, pq: pq ? { alg: "ML-DSA-65", key: pq } : null });
}

/** Bash Cloud's public keys (Ed25519, and ML-DSA-65 when it publishes one): from the environment, else fetched over HTTPS and cached for an hour. */
async function publicKey(force = false): Promise<PublicKeys | null> {
  if ((process.env.LUCENT_BASHCLOUD_PUBLIC_KEY ?? "").trim()) {
    try { status.keySource = "env"; return envKeys(); } catch { status.lastError = "LUCENT_BASHCLOUD_PUBLIC_KEY is not a valid Ed25519 public key."; return null; }
  }
  if (!force && cached && Date.now() - cached.at < 3_600_000) return cached.keys;
  const base = BASE();
  if (!base) { status.keySource = "none"; status.lastError = "LUCENT_BASHCLOUD_URL is not set."; return null; }
  const u = new URL(base);
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
  if (u.protocol !== "https:" && !local) { status.lastError = "LUCENT_BASHCLOUD_URL must use https."; return null; }
  try {
    const r = await fetch(`${base}/.well-known/bashcloud-signing-key`, { signal: AbortSignal.timeout(5000) });
    if (!r.ok) throw new Error(`Bash Cloud answered ${r.status}`);
    const keys = parsePublished((await r.json()) as any);
    cached = { keys, at: Date.now() };
    status.keySource = "fetched"; status.keyFetchedAt = new Date().toISOString(); status.lastError = null;
    return keys;
  } catch (err) {
    status.lastError = `Could not get Bash Cloud's signing key: ${err instanceof Error ? err.message : err}`;
    return cached?.keys ?? null;
  }
}

export class TokenError extends Error {}

/** Checks a signed Bash Cloud message and returns its contents. Throws TokenError with a plain reason. */
export async function verifyToken(token: string, typ: "sso" | "event", now = Date.now()): Promise<BcPayload> {
  const tag = String(token).trim().split(".")[0];
  if (tag !== "bc1" && tag !== "bc2") throw new TokenError("This is not a Bash Cloud message.");
  let keys = await publicKey();
  if (!keys) throw new TokenError("Lucent Shield is not connected to Bash Cloud yet.");
  let c = checkSigned(token, "bc1", "bc2", keys, 8000);
  // Bash Cloud may have a new key: fetch once more before refusing.
  if (!c.ok && c.reason !== "format" && status.keySource === "fetched") { keys = await publicKey(true); c = checkSigned(token, "bc1", "bc2", keys, 8000); }
  if (!c.ok) throw new TokenError(c.reason === "format" ? "This is not a Bash Cloud message." : c.reason === "downgrade" ? "Refused: Bash Cloud signs with post-quantum keys, and this message was not." : "The Bash Cloud signature is not valid.");
  let payload: BcPayload;
  try { payload = JSON.parse(Buffer.from(c.body, "base64url").toString("utf8")); } catch { throw new TokenError("The Bash Cloud message is damaged."); }
  const secs = Math.floor(now / 1000);
  const maxLife = typ === "sso" ? 300 : 600;
  if (payload.iss !== "bashcloud" || payload.aud !== "lucent-shield") throw new TokenError("This message was not meant for Lucent Shield.");
  if (payload.typ !== typ) throw new TokenError("Wrong kind of Bash Cloud message.");
  if (!payload.jti || !payload.sub || !payload.email) throw new TokenError("The Bash Cloud message is incomplete.");
  if (!(payload.exp > secs) || !(payload.iat <= secs + 60) || payload.exp - payload.iat > maxLife) throw new TokenError("The Bash Cloud link has expired. Go back to Bash Cloud and try again.");
  payload.email = String(payload.email).trim().toLowerCase();
  if (payload.app) payload.app = cleanApp(payload.app);
  return payload;
}

/** Keeps only the app fields we use, with sane sizes. Bash Cloud is trusted, but nothing is taken unchecked. */
function cleanApp(a: any): PendingApp {
  const str = (v: unknown, n: number) => (typeof v === "string" ? v.slice(0, n) : undefined);
  const url = str(a.url, 300) ?? "";
  if (!/^https?:\/\/[^\s/]+/i.test(url)) throw new TokenError("The app's address is not valid.");
  return { id: str(a.id, 64) ?? "", slug: str(a.slug, 64) ?? "", name: str(a.name, 100) || str(a.slug, 64) || "App", url, domains: Array.isArray(a.domains) ? a.domains.slice(0, 20).map((d: unknown) => String(d).slice(0, 253)) : [], repo: str(a.repo, 300), branch: str(a.branch, 100), commit: str(a.commit, 64), deployedAt: str(a.deployedAt, 40) };
}

/** The connection state, shown honestly in the app: never "connected" unless it is. */
export async function connectionStatus() {
  const configured = !!BASE() || !!(process.env.LUCENT_BASHCLOUD_PUBLIC_KEY ?? "").trim();
  const keys = configured ? await publicKey() : null;
  return { configured, connected: !!keys, postQuantum: !!keys?.mldsa65, url: BASE() || null, ...status, recentEvents: store.recentEvents("bashcloud", 20) };
}
export const noteSso = () => { status.lastSsoAt = new Date().toISOString(); };
export const noteEvent = () => { status.lastEventAt = new Date().toISOString(); };

/**
 * Registers (or updates) a Bash Cloud app as an asset of an organisation.
 * Idempotent: the same app in the same organisation is always the same asset.
 * Ownership is vouched for by Bash Cloud's signed message, so no DNS proof is needed.
 */
export function registerApp(org: Org, app: PendingApp, actor: User | null, ip: string | null): { asset: Asset; created: boolean; newDeploy: boolean } {
  const existing = store.hostedAsset("bashcloud", app.id, org.id);
  if (existing) {
    let newDeploy = false;
    const asset = store.updateAsset(existing, (a) => {
      const prev = a.deployment;
      newDeploy = !!app.commit && app.commit !== prev?.commit;
      a.name = app.name || a.name;
      a.target = app.url;
      a.deployment = { serviceId: app.id, slug: app.slug, url: app.url, domains: app.domains, repo: app.repo, branch: app.branch, commit: app.commit, previousCommit: newDeploy ? prev?.commit : prev?.previousCommit, deployedAt: app.deployedAt, deployments: (prev?.deployments ?? 1) + (newDeploy ? 1 : 0) };
    })!;
    return { asset, created: false, newDeploy };
  }
  const asset = store.add({ orgId: org.id, ownerId: actor?.id ?? org.createdBy ?? "", name: app.name, kind: "web", target: app.url, authorized: true });
  const saved = store.updateAsset(asset.id, (a) => {
    a.verified = true;
    a.verifiedBy = "bashcloud";
    a.provider = "bashcloud";
    a.deployment = { serviceId: app.id, slug: app.slug, url: app.url, domains: app.domains, repo: app.repo, branch: app.branch, commit: app.commit, deployedAt: app.deployedAt, deployments: 1 };
  })!;
  store.linkHosted("bashcloud", app.id, org.id, asset.id);
  store.addEvent({ orgId: org.id, assetId: asset.id, assetName: asset.name, type: "integration", text: `${asset.name} connected from Bash Cloud` });
  record({ action: "app.registered", orgId: org.id, actorId: actor?.id, actorEmail: actor?.email, target: app.url, detail: { provider: "bashcloud", serviceId: app.id, ownership: "vouched by signed Bash Cloud message" }, ip });
  return { asset: saved, created: true, newDeploy: false };
}

/** The standing permission given when activating Lucent Shield from Bash Cloud, recorded for each app. */
export function recordStandingPermission(org: Org, asset: Asset, user: User, ip: string | null, reference: string): void {
  store.logAuthorization({ orgId: org.id, assetId: asset.id, name: asset.name, kind: asset.kind, target: asset.target, ip: ip ?? "bashcloud", userId: user.id, email: user.email, reference });
  record({ action: "authorization.granted", orgId: org.id, actorId: user.id, actorEmail: user.email, target: asset.target, detail: { reference }, ip });
}

export const STANDING = "Standing permission given by deploying on Bash Cloud (its terms: every app comes with Lucent Shield) and opening Lucent Shield from it: assess and monitor the apps I deploy on Bash Cloud";

/**
 * Handles a deployment event for a linked person: registers the app in their
 * organisation and queues an assessment when it is new, or when a new version
 * of a monitored app went live. Returns what happened, in plain words.
 */
export function applyDeployEvent(p: BcPayload, user: User, org: Org): string {
  if (!p.app) return "No app in the event.";
  const { asset, created, newDeploy } = registerApp(org, p.app, null, null);
  signal({ orgId: org.id, asset, source: "bashcloud", type: "deploy.succeeded", data: { commit: p.app.commit, deployedAt: p.app.deployedAt } });
  if (created) {
    recordStandingPermission(org, asset, user, null, STANDING);
    store.updateAsset(asset.id, (a) => { a.scanQueued = true; });
    return "registered; first assessment queued";
  }
  if (newDeploy && asset.monitor) {
    store.updateAsset(asset.id, (a) => { a.scanQueued = true; });
    store.logAuthorization({ orgId: org.id, assetId: asset.id, name: asset.name, kind: asset.kind, target: asset.target, ip: "bashcloud", userId: user.id, email: user.email, reference: "New deployment of a monitored app (continuous monitoring)" });
    return "new version; assessment queued";
  }
  return newDeploy ? "new version recorded" : "already up to date";
}
