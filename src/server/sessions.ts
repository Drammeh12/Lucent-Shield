// Sign-in sessions, two-step login tickets and Bash Cloud link tickets. Kept
// in memory: a restart signs everyone out, which is the safe direction.
import type { IncomingMessage, ServerResponse } from "node:http";
import { randomBytes } from "node:crypto";
import { store, type User, type Org, type Role } from "./store.ts";
import { isAdminUser } from "./access.ts";
import { cookie, cookies, json } from "./http.ts";

const SESSION_MS = 24 * 60 * 60 * 1000;
const TICKET_MS = 5 * 60 * 1000;
const LINK_MS = 10 * 60 * 1000;

/** An app a person brought with them from Bash Cloud, waiting to be connected. */
export interface PendingApp { id: string; slug: string; name: string; url: string; domains: string[]; repo?: string; branch?: string; commit?: string; deployedAt?: string }

export interface Session { userId: string; expiry: number; orgId?: string; pendingApp?: PendingApp; via?: "password" | "bashcloud" }

const sessions = new Map<string, Session>();
const tickets = new Map<string, { userId: string; expiry: number; tries: number }>();
/** Someone came from Bash Cloud with an email that already has a password account: they log in once to link it. */
const links = new Map<string, { subject: string; email: string; name: string; app?: PendingApp; expiry: number }>();

export function sessionOf(req: IncomingMessage): { token: string; session: Session; user: User } | null {
  const token = cookies(req)["ls"];
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  if (session.expiry < Date.now()) { sessions.delete(token); return null; }
  const user = store.user(session.userId);
  if (!user || user.disabled) { sessions.delete(token); return null; }
  return { token, session, user };
}

/** The organisation this session works in, and the person's role in it. Falls back to their personal one. */
export function activeOrg(s: { session: Session; user: User }): { org: Org; role: Role } | null {
  if (s.session.orgId) {
    const role = store.role(s.session.orgId, s.user.id);
    const org = role ? store.org(s.session.orgId) : undefined;
    if (org && role) return { org, role };
  }
  const mine = store.orgsFor(s.user.id);
  const pick = mine.find((m) => m.org.kind === "personal" && m.org.createdBy === s.user.id) ?? mine[0];
  if (!pick) return null;
  s.session.orgId = pick.org.id;
  return pick;
}

export function startSession(res: ServerResponse, user: User, body: unknown, extra: Partial<Session> = {}, headers: string[] = []): void {
  const token = randomBytes(24).toString("hex");
  sessions.set(token, { userId: user.id, expiry: Date.now() + SESSION_MS, ...extra });
  store.touchLogin(user.id);
  if (isAdminUser(user)) { const org = store.personalOrg(user.id); if (org) store.claimUnowned(org.id, user.id); }
  json(res, 200, body, { "Set-Cookie": [cookie("ls", token, 86400), ...headers] });
}

export function endSession(token: string): void { sessions.delete(token); }
export function endSessionsOf(userId: string): void {
  for (const [k, s] of sessions) if (s.userId === userId) sessions.delete(k);
  for (const [k, t] of tickets) if (t.userId === userId) tickets.delete(k);
}
export const activeSessions = (): number => [...sessions.values()].filter((s) => s.expiry > Date.now()).length;

export function newTicket(userId: string): string {
  for (const [k, t] of tickets) if (t.expiry < Date.now()) tickets.delete(k);
  const t = randomBytes(24).toString("hex");
  tickets.set(t, { userId, expiry: Date.now() + TICKET_MS, tries: 0 });
  return t;
}
export function ticket(key: string) {
  const t = tickets.get(key);
  if (!t || t.expiry < Date.now()) { tickets.delete(key); return null; }
  return t;
}
export const dropTicket = (key: string) => tickets.delete(key);

export function newLink(v: { subject: string; email: string; name: string; app?: PendingApp }): string {
  for (const [k, l] of links) if (l.expiry < Date.now()) links.delete(k);
  const key = randomBytes(24).toString("hex");
  links.set(key, { ...v, expiry: Date.now() + LINK_MS });
  return key;
}
/** The link waiting in this browser, if any and still fresh. */
export function linkOf(req: IncomingMessage) {
  const key = cookies(req)["lsl"];
  const l = key ? links.get(key) : undefined;
  if (!l || l.expiry < Date.now()) return null;
  return { key, ...l };
}
export const dropLink = (key: string) => links.delete(key);
