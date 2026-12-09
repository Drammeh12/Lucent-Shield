// Signing up, logging in (password + authenticator code, or Bash Cloud single
// sign-on), two-step login settings and deleting an account.
import { LOCK_REASON } from "../lockout.ts";
import { leakedPassword, LEAKED } from "../pwned.ts";
import { departmentAccess } from "../departments.ts";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createHash, timingSafeEqual } from "node:crypto";
import { store, publicUser, type User } from "../store.ts";
import { ADMIN_EMAIL, ADMIN_PASSWORD, isAdminUser, permissionsOf } from "../access.ts";
import { newTotpSecret, otpauthUri, verifyCode, newRecoveryCodes, hashRecovery } from "../totp.ts";
import { json, readBody, clientIp, sameSite, cookie, limiter, TRUST_PROXY } from "../http.ts";
import { sessionOf, activeOrg, startSession, endSession, endSessionsOf, newTicket, ticket, dropTicket, newLink, linkOf, dropLink, type Session } from "../sessions.ts";
import { record } from "../ledger.ts";
import { startExternalTrial, startBashCloudTrial } from "../plans.ts";
import { verifyToken, TokenError, noteSso } from "../bashcloud.ts";
import { applyPending } from "./integrations.ts";
import { VERSION } from "../../engine.ts";
import { audit, type Ctx } from "./ctx.ts";
import { db } from "../db.ts";
import { Passkeys } from "../passkeys.ts";
import { registrationOptions, loginOptions, verifyRegistration, verifyLogin, requestOrigin, PasskeyError } from "../webauthn.ts";

/** Passkeys: log in with a fingerprint, face or device PIN. Only public keys are kept. */
export const passkeys = new Passkeys(db);
const passkeyLimit = limiter(60, 900_000);

/** LUCENT_SIGNUPS=closed stops new accounts (the admin can still create theirs). */
export const SIGNUPS_OPEN = (process.env.LUCENT_SIGNUPS ?? "open").trim().toLowerCase() !== "closed";
/** Every account must set up an authenticator app before using Lucent Shield.
 *  LUCENT_REQUIRE_2FA=0 makes it optional (local development only). */
export const REQUIRE_2FA = (process.env.LUCENT_REQUIRE_2FA ?? "1").trim() !== "0";
const MIN_PASSWORD = 10;
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[a-z]{2,24}$/i;

const signupLimit = limiter(5, 3_600_000);
const twoStepLimit = limiter(10, 3_600_000);
const ssoLimit = limiter(30, 600_000);

// Login throttle: per-address failed attempts, to blunt password guessing.
const LOGIN_MAX_FAILS = 8;
const LOGIN_LOCK_MS = 15 * 60 * 1000;
const loginFails = new Map<string, { fails: number; until: number }>();
function lockedFor(ip: string): number {
  const rec = loginFails.get(ip);
  return rec && rec.until > Date.now() ? Math.ceil((rec.until - Date.now()) / 1000) : 0;
}
function noteFail(ip: string): void {
  const rec = loginFails.get(ip) ?? { fails: 0, until: 0 };
  rec.fails++;
  if (rec.fails >= LOGIN_MAX_FAILS) {
    rec.until = Date.now() + LOGIN_LOCK_MS; rec.fails = 0;
    record({ action: "auth.lockout", ip, detail: { minutes: LOGIN_LOCK_MS / 60_000 } });
  }
  loginFails.set(ip, rec);
}

/** Constant-time comparison; an unset secret never matches. */
function sameSecret(input: string, secret: string): boolean {
  if (!secret) return false;
  const h = (x: string) => createHash("sha256").update(x).digest();
  return timingSafeEqual(h(input), h(secret));
}

export function me(u: User) {
  return { ...publicUser(u), admin: isAdminUser(u), bashCloudLinked: store.identitiesOf(u.id).some((i) => i.provider === "bashcloud"), passkeys: passkeys.list(u.id) };
}
/** Two-step login is on: an authenticator app, or a passkey (two factors in one). */
export const secured = (u: User) => !!u.totp || passkeys.count(u.id) > 0;

/** Finishes a pending Bash Cloud link once the person has logged in with their password. */
function completeLink(req: IncomingMessage, user: User, extra: Partial<Session>, headers: string[]): void {
  const link = linkOf(req);
  if (!link) return;
  dropLink(link.key);
  headers.push(cookie("lsl", "", 0));
  if (link.email !== user.email) return;
  store.linkIdentity("bashcloud", link.subject, user.id);
  const org = store.personalOrg(user.id);
  if (org) {
    const trial = startBashCloudTrial(org, user.email, link.subject);
    if (!org.bashCloud) store.updateOrg(org.id, (o) => { o.bashCloud = { since: new Date().toISOString(), host: link.app ? new URL(link.app.url).hostname : "" }; });
    record({ action: "identity.linked", orgId: org.id, actorId: user.id, actorEmail: user.email, target: "bashcloud", detail: { trialStarted: trial }, ip: clientIp(req) });
    applyPending(user.id);
  }
  if (link.app) extra.pendingApp = link.app;
  extra.via = "bashcloud";
}

/** Routes that work without a session. Returns true when it answered. */
export async function publicRoutes(req: IncomingMessage, res: ServerResponse, path: string, method: string): Promise<boolean> {
  if (path === "/api/auth" && method === "GET") {
    const s = sessionOf(req);
    // Bash Cloud tells the app it sits behind its shield (and removes any copy a visitor sends).
    const shielded = TRUST_PROXY && req.headers["x-bashcloud-shield"] === "block";
    const link = linkOf(req);
    let orgInfo = null;
    if (s) {
      const a = activeOrg(s);
      if (a) orgInfo = { org: { id: a.org.id, name: a.org.name, kind: a.org.kind }, role: a.role, permissions: permissionsOf(a.role), departments: departmentAccess(a.org.id, s.user.id, a.role), orgs: store.orgsFor(s.user.id).map((m) => ({ id: m.org.id, name: m.org.name, kind: m.org.kind, role: m.role })) };
    }
    json(res, 200, { authed: !!s, user: s ? me(s.user) : null, signups: SIGNUPS_OPEN, twoStepRequired: REQUIRE_2FA, shielded, version: VERSION, ...(orgInfo ?? {}), pendingApp: s?.session.pendingApp ?? null, invites: s ? store.invitesForEmail(s.user.email) : [], link: link && !s ? { email: link.email } : null, adminPending: s && isAdminUser(s.user) ? store.list().filter((x) => x.kind === "web" && !x.verified && x.verifyRequest?.status === "pending").length : 0, bashcloud: !s ? (process.env.LUCENT_BASHCLOUD_URL ?? "").trim().replace(/\/+$/, "") || null : null });
    return true;
  }

  // Login, sign-up and single sign-on come from our own page only.
  if (["/api/login", "/api/signup", "/api/login/code", "/api/v1/sso/bashcloud"].includes(path) && method === "POST" && !sameSite(req)) { json(res, 403, { error: "Blocked." }); return true; }

  if (path === "/api/signup" && method === "POST") {
    const ip = clientIp(req);
    const body = await readBody(req);
    const name = String(body.name ?? "").trim();
    const email = String(body.email ?? "").trim().toLowerCase();
    const password = String(body.password ?? "");
    if (!name) { json(res, 400, { error: "Enter your name." }); return true; }
    if (!EMAIL_RE.test(email) || email.length > 254) { json(res, 400, { error: "Enter a valid email address." }); return true; }
    if (password.length < MIN_PASSWORD) { json(res, 400, { error: `Use a password of at least ${MIN_PASSWORD} characters.` }); return true; }
    if (password.length > 200) { json(res, 400, { error: "That password is too long." }); return true; }
    const leaks = await leakedPassword(password);
    if (leaks) { json(res, 400, { error: LEAKED(leaks) }); return true; }
    // The admin email is reserved: only someone who knows LUCENT_ADMIN_PASSWORD can claim it.
    const adminSignup = !!ADMIN_EMAIL && email === ADMIN_EMAIL;
    if (adminSignup && !sameSecret(password, ADMIN_PASSWORD)) {
      store.logLogin({ ip, email, event: "signup", ok: false });
      json(res, 403, { error: "This email cannot be used to create an account." }); return true;
    }
    // Closed sign-ups still let in people an organisation has invited.
    if (!adminSignup && !SIGNUPS_OPEN && !store.invitesForEmail(email).length) { json(res, 403, { error: "New accounts are closed. Ask your administrator for an invitation." }); return true; }
    if (!signupLimit(ip)) { json(res, 429, { error: "Too many new accounts from your network. Try again later." }); return true; }
    let created;
    try { created = store.createUser({ email, name, password }); }
    catch { json(res, 409, { error: "An account with this email already exists. Log in instead." }); return true; }
    const trial = startExternalTrial(created.org, email);
    store.logLogin({ ip, email, event: "signup", ok: true });
    record({ action: "account.created", orgId: created.org.id, actorId: created.user.id, actorEmail: email, detail: { method: "password", trialStarted: trial }, ip });
    const extra: Partial<Session> = { orgId: created.org.id, via: "password" };
    const headers: string[] = [];
    completeLink(req, created.user, extra, headers);
    startSession(res, created.user, { ok: true, user: me(created.user), trialStarted: trial }, extra, headers);
    return true;
  }

  if (path === "/api/login" && method === "POST") {
    const ip = clientIp(req);
    const wait = lockedFor(ip);
    if (wait > 0) { json(res, 429, { error: `Too many attempts. Try again in ${Math.ceil(wait / 60)} min.` }); return true; }
    const body = await readBody(req);
    const email = String(body.email ?? "").trim().toLowerCase().slice(0, 254);
    const user = store.checkPassword(email, String(body.password ?? "").slice(0, 200));
    store.logLogin({ ip, email, event: "login", ok: !!user });
    if (!user) { noteFail(ip); json(res, 401, { error: "Wrong email or password." }); return true; }
    loginFails.delete(ip);
    if (user.disabled) { json(res, 403, { error: switchedOff(user) }); return true; }
    const keys = passkeys.count(user.id);
    if (user.totp || keys) { json(res, 200, { ok: true, needCode: true, ticket: newTicket(user.id), methods: { code: !!user.totp, passkey: keys > 0 } }); return true; }
    record({ action: "auth.login", orgId: store.personalOrg(user.id)?.id, actorId: user.id, actorEmail: user.email, detail: { method: "password" }, ip });
    const extra: Partial<Session> = { via: "password" };
    const headers: string[] = [];
    completeLink(req, user, extra, headers);
    startSession(res, user, { ok: true, user: me(user) }, extra, headers);
    return true;
  }

  // Passkeys: alone (fingerprint, face or PIN), or as the second step after the password.
  if (path === "/api/login/passkey/options" && method === "POST") {
    const ip = clientIp(req);
    if (!passkeyLimit(ip)) { json(res, 429, { error: "Too many attempts. Try again in a few minutes." }); return true; }
    const body = await readBody(req);
    const t = body.ticket ? ticket(String(body.ticket)) : null;
    if (body.ticket && !t) { json(res, 401, { error: "That took too long. Log in again." }); return true; }
    const { rpId } = requestOrigin(req);
    json(res, 200, { ok: true, options: loginOptions({ rpId, subject: t?.userId ?? "", allow: t ? passkeys.ids(t.userId) : [] }) });
    return true;
  }
  if (path === "/api/login/passkey" && method === "POST") {
    const ip = clientIp(req);
    const wait = lockedFor(ip);
    if (wait > 0) { json(res, 429, { error: `Too many attempts. Try again in ${Math.ceil(wait / 60)} min.` }); return true; }
    if (!passkeyLimit(ip)) { json(res, 429, { error: "Too many attempts. Try again in a few minutes." }); return true; }
    const body = await readBody(req);
    const { origin, rpId } = requestOrigin(req);
    let r;
    try { r = verifyLogin(body.credential, { rpId, origins: [origin], find: (id) => passkeys.find(id) }); }
    catch (err) { noteFail(ip); json(res, 401, { error: err instanceof PasskeyError ? err.message : "The passkey did not work." }); return true; }
    const owner = (r.passkey as any).userId as string;
    if (r.subject && r.subject !== owner) { noteFail(ip); json(res, 401, { error: "This passkey belongs to a different account." }); return true; }
    if (body.ticket) { const t = ticket(String(body.ticket)); if (!t || t.userId !== owner) { json(res, 401, { error: "That took too long. Log in again." }); return true; } dropTicket(String(body.ticket)); }
    const u = store.user(owner);
    if (!u) { json(res, 401, { error: "This passkey is not linked to an account here." }); return true; }
    if (u.disabled) { json(res, 403, { error: switchedOff(u) }); return true; }
    passkeys.used(r.passkey.id, r.signCount);
    loginFails.delete(ip);
    store.logLogin({ ip, email: u.email, event: "passkey", ok: true });
    record({ action: "auth.login", orgId: store.personalOrg(u.id)?.id, actorId: u.id, actorEmail: u.email, detail: { method: body.ticket ? "password + passkey" : "passkey" }, ip });
    const extra: Partial<Session> = { via: "password" };
    const headers: string[] = [];
    completeLink(req, u, extra, headers);
    startSession(res, u, { ok: true, user: me(u) }, extra, headers);
    return true;
  }

  if (path === "/api/login/code" && method === "POST") {
    const ip = clientIp(req);
    const wait = lockedFor(ip);
    if (wait > 0) { json(res, 429, { error: `Too many attempts. Try again in ${Math.ceil(wait / 60)} min.` }); return true; }
    const body = await readBody(req);
    const key = String(body.ticket ?? "");
    const t = ticket(key);
    if (!t) { json(res, 401, { error: "That took too long. Log in again." }); return true; }
    const u = store.user(t.userId);
    if (u?.disabled) { json(res, 403, { error: switchedOff(u) }); return true; }
    const code = String(body.code ?? "").trim().slice(0, 20);
    let ok = false, recovery = false;
    if (u?.totp && /^\d{6}$/.test(code.replace(/\s/g, ""))) {
      const step = verifyCode(u.totp.secret, code, u.totp.lastStep);
      ok = step !== null && store.useTotpStep(u.id, step);
    } else if (u?.totp && /^[A-Za-z2-7]{4}-?[A-Za-z2-7]{4}$/.test(code)) {
      ok = recovery = store.useRecoveryCode(u.id, hashRecovery(code));
    }
    store.logLogin({ ip, email: u?.email ?? "", event: recovery ? "recovery" : "code", ok });
    if (!ok || !u) {
      noteFail(ip);
      if (++t.tries >= 5) { dropTicket(key); json(res, 401, { error: "Too many wrong codes. Log in again." }); return true; }
      json(res, 401, { error: "That code is not right. Use the newest code in your authenticator app, or a recovery code." }); return true;
    }
    dropTicket(key);
    loginFails.delete(ip);
    record({ action: "auth.login", orgId: store.personalOrg(u.id)?.id, actorId: u.id, actorEmail: u.email, detail: { method: recovery ? "password + recovery code" : "password + authenticator" }, ip });
    const extra: Partial<Session> = { via: "password" };
    const headers: string[] = [];
    completeLink(req, u, extra, headers);
    startSession(res, u, { ok: true, user: me(store.user(u.id)!) }, extra, headers);
    return true;
  }

  // Single sign-on from Bash Cloud. The browser brings a signed, single-use message.
  if (path === "/api/v1/sso/bashcloud" && method === "POST") {
    const ip = clientIp(req);
    if (!ssoLimit(ip)) { json(res, 429, { error: "Too many attempts. Try again in a few minutes." }); return true; }
    const body = await readBody(req);
    let p;
    try { p = await verifyToken(String(body.token ?? ""), "sso"); }
    catch (err) {
      if (err instanceof TokenError) { record({ action: "sso.rejected", ip, detail: { reason: err.message } }); json(res, 400, { error: err.message }); return true; }
      throw err;
    }
    // Each sign-on message works once.
    if (!store.saveEvent({ id: `sso:${p.jti}`, provider: "bashcloud", type: "sso", subject: p.sub, status: "done", doc: { email: p.email, app: p.app?.id ?? null } })) {
      record({ action: "sso.replayed", ip, detail: { subject: p.sub } });
      json(res, 400, { error: "This Bash Cloud link was already used. Go back to Bash Cloud and press the button again." }); return true;
    }
    if (!p.email_verified) { json(res, 403, { error: "Verify your email address in Bash Cloud first, then try again." }); return true; }
    noteSso();
    let userId = store.identity("bashcloud", p.sub);
    let created = false;
    if (!userId) {
      const existing = store.userByEmail(p.email);
      if (existing) {
        // A Lucent Shield account with this email exists: its owner logs in once to link it.
        const key = newLink({ subject: p.sub, email: p.email, name: p.name ?? "", app: p.app });
        json(res, 200, { ok: true, needLink: true, email: p.email }, { "Set-Cookie": cookie("lsl", key, 600) });
        return true;
      }
      if (!SIGNUPS_OPEN) { json(res, 403, { error: "New accounts are closed for now." }); return true; }
      const made = store.createUser({ email: p.email, name: p.name || p.email.split("@")[0] });
      userId = made.user.id;
      store.linkIdentity("bashcloud", p.sub, userId);
      created = true;
      record({ action: "account.created", orgId: made.org.id, actorId: userId, actorEmail: p.email, detail: { method: "Bash Cloud single sign-on" }, ip });
    }
    const user = store.user(userId)!;
    if (user.disabled) { json(res, 403, { error: switchedOff(user) }); return true; }
    const org = store.personalOrg(user.id)!;
    const trial = startBashCloudTrial(org, user.email, p.sub);
    if (!store.org(org.id)!.bashCloud) store.updateOrg(org.id, (o) => { o.bashCloud = { since: new Date().toISOString(), host: p.app ? new URL(p.app.url).hostname : "" }; });
    store.logLogin({ ip, email: user.email, event: "sso", ok: true });
    applyPending(user.id);
    record({ action: "auth.login", orgId: org.id, actorId: user.id, actorEmail: user.email, detail: { method: "Bash Cloud single sign-on", trialStarted: trial, newAccount: created }, ip });
    startSession(res, user, { ok: true, user: me(user), created, trialStarted: trial }, { orgId: org.id, pendingApp: p.app, via: "bashcloud" });
    return true;
  }
  return false;
}

/** Routes for one's own account, allowed before two-step login is set up. Returns true when it answered. */
export async function accountRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, user, ip } = ctx;
  if (path === "/api/logout" && method === "POST") {
    endSession(ctx.token);
    json(res, 200, { ok: true }, { "Set-Cookie": cookie("ls", "", 0) });
    return true;
  }

  // Passkeys. Adding one needs the password (or the authenticator code), except for a brand-new
  // account securing itself for the first time.
  if (path === "/api/account/passkeys/options" && method === "POST") {
    if (!twoStepLimit(user.id)) { json(res, 429, { error: "Too many attempts. Try again later." }); return true; }
    const body = await readBody(req);
    if (secured(user)) {
      if (!user.passwordless && !store.checkPassword(user.email, String(body.password ?? "").slice(0, 200))) { json(res, 400, { error: "Your password is not right." }); return true; }
      if (user.passwordless && user.totp) {
        const step = verifyCode(user.totp.secret, String(body.code ?? ""), user.totp.lastStep);
        if (step === null || !store.useTotpStep(user.id, step)) { json(res, 400, { error: "That code is not right." }); return true; }
      }
    }
    const { rpId } = requestOrigin(req);
    json(res, 200, { ok: true, options: registrationOptions({ rpId, rpName: "Lucent Shield", userHandle: passkeys.handle(user.id), userName: user.email, displayName: user.name || user.email, exclude: passkeys.ids(user.id).map((x) => x.id), subject: user.id }) });
    return true;
  }
  if (path === "/api/account/passkeys" && method === "POST") {
    const body = await readBody(req);
    const { origin, rpId } = requestOrigin(req);
    let p;
    try { p = verifyRegistration(body.credential, { rpId, origins: [origin] }); }
    catch (err) { json(res, 400, { error: err instanceof PasskeyError ? err.message : "The passkey did not work." }); return true; }
    if (p.subject !== user.id) { json(res, 400, { error: "That passkey request was for a different account." }); return true; }
    const name = String(body.name ?? "").trim().slice(0, 60) || "Passkey";
    try { passkeys.add(user.id, p, name); } catch (err) { json(res, 400, { error: err instanceof Error && /20 passkeys/.test(err.message) ? err.message : "This passkey is already added." }); return true; }
    audit(ctx, "account.passkey_added", name);
    json(res, 200, { ok: true, user: me(store.user(user.id)!) });
    return true;
  }
  const pkDel = path.match(/^\/api\/account\/passkeys\/([A-Za-z0-9_-]{8,1400})$/);
  if (pkDel && method === "DELETE") {
    if (!passkeys.remove(user.id, pkDel[1])) { json(res, 404, { error: "Not found." }); return true; }
    audit(ctx, "account.passkey_removed", "");
    json(res, 200, { ok: true, user: me(store.user(user.id)!) });
    return true;
  }

  // Two-step login. Setting it up is the first thing a new account does; moving
  // it to a new phone needs a current code (and the password, if the account has one).
  if (path.startsWith("/api/account/2fa/") && method === "POST") {
    if (!twoStepLimit(user.id)) { json(res, 429, { error: "Too many attempts. Try again later." }); return true; }
    const body = await readBody(req);
    if (path === "/api/account/2fa/start") {
      if (user.totp) { json(res, 400, { error: "Two-step login is already on." }); return true; }
      const secret = newTotpSecret();
      store.setTotpPending(user.id, secret);
      json(res, 200, { ok: true, secret, uri: otpauthUri(secret, user.email) }); return true;
    }
    if (path === "/api/account/2fa/enable") {
      const secret = store.totpPending(user.id);
      if (!secret) { json(res, 400, { error: "The setup expired. Start again." }); return true; }
      const step = verifyCode(secret, String(body.code ?? ""), 0);
      if (step === null) { json(res, 400, { error: "That code is not right. Check the time on your phone and use the newest code." }); return true; }
      const { codes, hashes } = newRecoveryCodes();
      store.enableTotp(user.id, secret, hashes, step);
      store.logLogin({ ip, email: user.email, event: "2fa-on", ok: true });
      audit(ctx, "mfa.enabled", user.email);
      json(res, 200, { ok: true, recoveryCodes: codes, user: me(store.user(user.id)!) }); return true;
    }
    if (path === "/api/account/2fa/disable") {
      if (!user.totp) { json(res, 200, { ok: true, user: me(user) }); return true; }
      if (!user.passwordless && !store.checkPassword(user.email, String(body.password ?? "").slice(0, 200))) { json(res, 400, { error: "Your password is not right." }); return true; }
      const step = verifyCode(user.totp.secret, String(body.code ?? ""), user.totp.lastStep);
      if (step === null || !store.useTotpStep(user.id, step)) { json(res, 400, { error: "That code is not right." }); return true; }
      store.disableTotp(user.id);
      store.logLogin({ ip, email: user.email, event: "2fa-off", ok: true });
      audit(ctx, "mfa.reset", user.email);
      json(res, 200, { ok: true, user: me(store.user(user.id)!) }); return true;
    }
    json(res, 404, { error: "Unknown endpoint." }); return true;
  }

  // Delete your own account. Allowed even before the authenticator is set up, so
  // nobody is ever stuck with an account they do not want. Needs the password
  // (accounts that sign in through Bash Cloud have none), the authenticator code
  // when one is set up, and the word DELETE typed out.
  if (path === "/api/account/delete" && method === "POST") {
    const wait = lockedFor(ip);
    if (wait > 0) { json(res, 429, { error: `Too many attempts. Try again in ${Math.ceil(wait / 60)} min.` }); return true; }
    const body = await readBody(req);
    if (String(body.confirm ?? "").trim() !== "DELETE") { json(res, 400, { error: "Type DELETE to confirm." }); return true; }
    if (!user.passwordless && !store.checkPassword(user.email, String(body.password ?? "").slice(0, 200))) { noteFail(ip); json(res, 400, { error: "Your password is not right." }); return true; }
    if (user.passwordless && !user.totp) { json(res, 400, { error: "Set up your authenticator app first, so we can confirm it is you." }); return true; }
    if (user.totp) {
      const step = verifyCode(user.totp.secret, String(body.code ?? ""), user.totp.lastStep);
      if (step === null || !store.useTotpStep(user.id, step)) { noteFail(ip); json(res, 400, { error: "The code from your authenticator app is not right." }); return true; }
    }
    const result = store.deleteUser(user.id);
    if (result.blockedBy) { json(res, 409, { error: `You are the only owner of "${result.blockedBy}", which has other members. Make one of them an owner first, or remove them.` }); return true; }
    endSessionsOf(user.id);
    store.logLogin({ ip, email: user.email, event: "deleted", ok: true });
    record({ action: "account.deleted", actorId: user.id, actorEmail: user.email, detail: { assetsDeleted: result.assets }, ip });
    json(res, 200, { ok: true, deletedAssets: result.assets }, { "Set-Cookie": cookie("ls", "", 0) }); return true;
  }
  return false;
}

/** Why an account cannot sign in: switched off by the team, or locked by the shield after attacks. */
function switchedOff(u: { disabled?: { reason?: string } | null } | null | undefined): string {
  return u?.disabled?.reason === LOCK_REASON
    ? "Access blocked. This account has been locked out because it attacked this site again after two warnings. If you think this is a mistake, contact support."
    : "This account has been switched off by the Lucent Shield team. Contact support if you think this is a mistake.";
}
