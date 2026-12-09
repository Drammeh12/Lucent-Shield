/** Where Bash Cloud keeps passkeys: only public keys, never anything secret. */
import type { DatabaseSync } from "node:sqlite";
import { newUserHandle, type NewPasskey, type StoredPasskey } from "./webauthn.ts";

export interface PasskeyRow { id: string; name: string; createdAt: string; lastUsedAt: string | null; backedUp: boolean }

export class Passkeys {
  constructor(private db: DatabaseSync) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS passkey_handles (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, handle TEXT NOT NULL UNIQUE);
      CREATE TABLE IF NOT EXISTS passkeys (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, public_key TEXT NOT NULL, alg INTEGER NOT NULL,
        sign_count INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL, aaguid TEXT, backed_up INTEGER NOT NULL DEFAULT 0, transports TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL, last_used_at TEXT
      );
      CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);
    `);
  }
  /** The random id the browser stores for this person (not their email or account id). */
  handle(userId: string): string {
    const r = this.db.prepare("SELECT handle FROM passkey_handles WHERE user_id = ?").get(userId) as { handle: string } | undefined;
    if (r) return r.handle;
    const h = newUserHandle();
    this.db.prepare("INSERT INTO passkey_handles (user_id, handle) VALUES (?, ?)").run(userId, h);
    return h;
  }
  count(userId: string): number {
    return (this.db.prepare("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?").get(userId) as { n: number }).n;
  }
  list(userId: string): PasskeyRow[] {
    return (this.db.prepare("SELECT id, name, created_at, last_used_at, backed_up FROM passkeys WHERE user_id = ? ORDER BY created_at").all(userId) as any[])
      .map((r) => ({ id: r.id, name: r.name, createdAt: r.created_at, lastUsedAt: r.last_used_at ?? null, backedUp: !!r.backed_up }));
  }
  ids(userId: string): { id: string; transports: string[] }[] {
    return (this.db.prepare("SELECT id, transports FROM passkeys WHERE user_id = ?").all(userId) as any[]).map((r) => ({ id: r.id, transports: JSON.parse(r.transports || "[]") }));
  }
  add(userId: string, p: NewPasskey, name: string): void {
    if (this.count(userId) >= 20) throw new Error("You can keep up to 20 passkeys. Remove one first.");
    this.db.prepare("INSERT INTO passkeys (id, user_id, public_key, alg, sign_count, name, aaguid, backed_up, transports, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(p.id, userId, p.publicKey, p.alg, p.signCount, name, p.aaguid, p.backedUp ? 1 : 0, JSON.stringify(p.transports), new Date().toISOString());
  }
  remove(userId: string, id: string): boolean {
    return Number(this.db.prepare("DELETE FROM passkeys WHERE user_id = ? AND id = ?").run(userId, id).changes) > 0;
  }
  /** For sign-in: the stored passkey and whose it is. */
  find(id: string): (StoredPasskey & { userId: string }) | null {
    const r = this.db.prepare("SELECT p.*, h.handle FROM passkeys p JOIN passkey_handles h ON h.user_id = p.user_id WHERE p.id = ?").get(id) as any;
    return r ? { id: r.id, publicKey: r.public_key, alg: r.alg, signCount: r.sign_count, userHandle: r.handle, userId: r.user_id } : null;
  }
  used(id: string, signCount: number): void {
    this.db.prepare("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?").run(signCount, new Date().toISOString(), id);
  }
}
