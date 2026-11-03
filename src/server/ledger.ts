/**
 * Trust Ledger: the record of every important action, made tamper-evident.
 *
 * - Append-only: database triggers refuse any UPDATE or DELETE on entries.
 * - Hash chain: each entry's hash covers its content and the previous entry's
 *   hash, so changing or removing an old entry breaks every hash after it.
 * - Signed checkpoints: every CHECKPOINT_EVERY entries (and on demand) the
 *   current head is signed with HMAC-SHA256 under a key kept outside the
 *   database, so rewriting the whole chain also needs that key.
 *
 * What this does NOT give: protection from someone who controls the server
 * itself (database file AND key). Against that, export the ledger and its
 * checkpoints regularly to storage they cannot reach; verify() then shows any
 * difference. We describe it as tamper-evident, never as immutable.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { db, DATA_DIR } from "./db.ts";

const GENESIS = "0".repeat(64);
const CHECKPOINT_EVERY = 50;

/** The checkpoint key: LUCENT_LEDGER_KEY, else a random key created once in the data directory. */
function ledgerKey(): Buffer {
  const env = (process.env.LUCENT_LEDGER_KEY ?? "").trim();
  if (env) return createHash("sha256").update(env).digest();
  const file = join(DATA_DIR, "ledger.key");
  if (!existsSync(file)) {
    writeFileSync(file, randomBytes(32).toString("hex"), { mode: 0o600 });
    try { chmodSync(file, 0o600); } catch { /* best effort */ }
  }
  return Buffer.from(readFileSync(file, "utf8").trim(), "hex");
}
const KEY = ledgerKey();

export interface LedgerEntry {
  seq: number;
  at: string;
  orgId: string | null;
  actorId: string | null;
  actorEmail: string | null;
  action: string;
  target: string | null;
  detail: Record<string, unknown>;
  ip: string | null;
  prevHash: string;
  hash: string;
}

/** The exact bytes an entry's hash covers. Key order is fixed. */
function canonical(e: Omit<LedgerEntry, "hash">): string {
  return JSON.stringify([e.seq, e.at, e.orgId, e.actorId, e.actorEmail, e.action, e.target, e.detail, e.ip, e.prevHash]);
}
const hashOf = (e: Omit<LedgerEntry, "hash">) => createHash("sha256").update(canonical(e)).digest("hex");
const sign = (seq: number, hash: string) => createHmac("sha256", KEY).update(`lucent-ledger:${seq}:${hash}`).digest("hex");

const row2entry = (r: any): LedgerEntry => ({ seq: r.seq, at: r.at, orgId: r.org_id, actorId: r.actor_id, actorEmail: r.actor_email, action: r.action, target: r.target, detail: JSON.parse(r.detail), ip: r.ip, prevHash: r.prev_hash, hash: r.hash });

export interface RecordInput {
  action: string;
  orgId?: string | null;
  actorId?: string | null;
  actorEmail?: string | null;
  target?: string | null;
  detail?: Record<string, unknown>;
  ip?: string | null;
}

/** Appends one entry. Synchronous, so entries are strictly ordered. */
export function record(input: RecordInput): LedgerEntry {
  const last = db.prepare("SELECT seq, hash FROM ledger ORDER BY seq DESC LIMIT 1").get() as { seq: number; hash: string } | undefined;
  const base: Omit<LedgerEntry, "hash"> = {
    seq: (last?.seq ?? 0) + 1,
    at: new Date().toISOString(),
    orgId: input.orgId ?? null,
    actorId: input.actorId ?? null,
    actorEmail: input.actorEmail ?? null,
    action: input.action.slice(0, 80),
    target: input.target ? String(input.target).slice(0, 300) : null,
    detail: input.detail ?? {},
    ip: input.ip ? String(input.ip).slice(0, 64) : null,
    prevHash: last?.hash ?? GENESIS,
  };
  const entry = { ...base, hash: hashOf(base) };
  db.prepare("INSERT INTO ledger (seq, at, org_id, actor_id, actor_email, action, target, detail, ip, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .run(entry.seq, entry.at, entry.orgId, entry.actorId, entry.actorEmail, entry.action, entry.target, JSON.stringify(entry.detail), entry.ip, entry.prevHash, entry.hash);
  if (entry.seq % CHECKPOINT_EVERY === 0) checkpoint();
  return entry;
}

/** Signs the current head of the chain. */
export function checkpoint(): { seq: number; hash: string; signature: string } | null {
  const head = db.prepare("SELECT seq, hash FROM ledger ORDER BY seq DESC LIMIT 1").get() as { seq: number; hash: string } | undefined;
  if (!head) return null;
  const done = db.prepare("SELECT seq FROM ledger_checkpoints WHERE seq = ?").get(head.seq);
  const signature = sign(head.seq, head.hash);
  if (!done) db.prepare("INSERT INTO ledger_checkpoints (seq, at, hash, signature) VALUES (?, ?, ?, ?)").run(head.seq, new Date().toISOString(), head.hash, signature);
  return { seq: head.seq, hash: head.hash, signature };
}

/** Entries, newest first. orgId limits them to one organisation. */
export function list(opts: { orgId?: string; limit?: number; before?: number; action?: string } = {}): LedgerEntry[] {
  const where: string[] = [];
  const args: (string | number)[] = [];
  if (opts.orgId) { where.push("org_id = ?"); args.push(opts.orgId); }
  if (opts.before) { where.push("seq < ?"); args.push(opts.before); }
  if (opts.action) { where.push("action LIKE ?"); args.push(`${opts.action.replace(/[%_]/g, "")}%`); }
  const limit = Math.min(Math.max(1, opts.limit ?? 100), 1000);
  return (db.prepare(`SELECT * FROM ledger ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY seq DESC LIMIT ${limit}`).all(...args) as any[]).map(row2entry);
}

export interface VerifyResult {
  ok: boolean;
  entries: number;
  checkpoints: number;
  /** The first problem found, in plain words. */
  problem: string | null;
  brokenAt: number | null;
  head: { seq: number; hash: string } | null;
  verifiedAt: string;
}

/** Recomputes the whole chain and every checkpoint signature. */
export function verify(): VerifyResult {
  const cps = new Map((db.prepare("SELECT * FROM ledger_checkpoints").all() as any[]).map((c) => [c.seq as number, c]));
  let prev = GENESIS, expectSeq = 1, n = 0, last: LedgerEntry | null = null;
  const fail = (seq: number, problem: string): VerifyResult => ({ ok: false, entries: n, checkpoints: cps.size, problem, brokenAt: seq, head: last ? { seq: last.seq, hash: last.hash } : null, verifiedAt: new Date().toISOString() });
  for (const r of db.prepare("SELECT * FROM ledger ORDER BY seq ASC").iterate() as Iterable<any>) {
    const e = row2entry(r);
    if (e.seq !== expectSeq) return fail(expectSeq, `Entry ${expectSeq} is missing.`);
    if (e.prevHash !== prev) return fail(e.seq, `Entry ${e.seq} does not follow entry ${e.seq - 1}.`);
    const { hash, ...rest } = e;
    if (hashOf(rest) !== hash) return fail(e.seq, `Entry ${e.seq} was changed after it was written.`);
    const cp = cps.get(e.seq);
    if (cp) {
      const want = Buffer.from(sign(e.seq, e.hash), "hex");
      const got = Buffer.from(String(cp.signature), "hex");
      if (cp.hash !== e.hash || got.length !== want.length || !timingSafeEqual(got, want)) return fail(e.seq, `The signed checkpoint at entry ${e.seq} does not match.`);
    }
    prev = e.hash; expectSeq++; n++; last = e;
  }
  for (const seq of cps.keys()) if (seq >= expectSeq) return fail(seq, `A signed checkpoint exists for entry ${seq}, which is missing: entries were removed from the end.`);
  return { ok: true, entries: n, checkpoints: cps.size, problem: null, brokenAt: null, head: last ? { seq: last.seq, hash: last.hash } : null, verifiedAt: new Date().toISOString() };
}

/** Everything needed to check entries elsewhere: the entries with their hashes, and the signed checkpoints. */
export function exportLedger(orgId?: string) {
  const entries = (db.prepare(`SELECT * FROM ledger ${orgId ? "WHERE org_id = ?" : ""} ORDER BY seq ASC`).all(...(orgId ? [orgId] : [])) as any[]).map(row2entry);
  return {
    format: "lucent-ledger/1",
    exportedAt: new Date().toISOString(),
    scope: orgId ? { orgId } : "all",
    howToCheck: "Each entry's hash is SHA-256 of the JSON array [seq, at, orgId, actorId, actorEmail, action, target, detail, ip, prevHash]. In a full export each prevHash equals the previous entry's hash. Checkpoints are HMAC-SHA256 signatures by the server's ledger key over \"lucent-ledger:<seq>:<hash>\". Keep exports somewhere the server cannot change them.",
    entries,
    checkpoints: orgId ? [] : (db.prepare("SELECT seq, at, hash, signature FROM ledger_checkpoints ORDER BY seq").all() as any[]),
  };
}

export const ledgerCount = (orgId?: string): number => (db.prepare(`SELECT COUNT(*) AS n FROM ledger ${orgId ? "WHERE org_id = ?" : ""}`).get(...(orgId ? [orgId] : [])) as { n: number }).n;
export { canonical as _canonical };
