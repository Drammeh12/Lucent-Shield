// Who may do what.
//
// Platform admin: the person whose email is LUCENT_ADMIN_EMAIL. Runs this
// installation: sees every organisation, reviews ownership requests, sets plans
// after payment, and alone may scan folders on this server, examine forensic
// artifacts here, or use the server's own GitHub token.
//
// Inside an organisation, each member has one role:
//   owner     everything, including billing and deleting the organisation
//   admin     manage members (not owners), assets and settings
//   security  add, verify, scan and monitor assets; read the ledger
//   auditor   read everything, including the ledger and its exports; change nothing
//   viewer    read assets and reports
// The server checks the role on every request; the page only hides buttons.

import { store, type User, type Role } from "./store.ts";

export const ADMIN_EMAIL = (process.env.LUCENT_ADMIN_EMAIL ?? "").trim().toLowerCase();
/** Needed to create the admin account, so nobody else can claim the admin email first. */
export const ADMIN_PASSWORD = (process.env.LUCENT_ADMIN_PASSWORD ?? "").trim();

export function isAdminUser(user: User | undefined | null): boolean {
  return !!user && !!ADMIN_EMAIL && user.email === ADMIN_EMAIL;
}

export type Permission = "view" | "assets.write" | "members.manage" | "billing" | "ledger.read" | "org.manage" | "org.delete";

const GRANTS: Record<Role, Permission[]> = {
  owner: ["view", "assets.write", "members.manage", "billing", "ledger.read", "org.manage", "org.delete"],
  admin: ["view", "assets.write", "members.manage", "ledger.read", "org.manage"],
  security: ["view", "assets.write", "ledger.read"],
  auditor: ["view", "ledger.read"],
  viewer: ["view"],
};

export const can = (role: Role | undefined, p: Permission): boolean => !!role && GRANTS[role].includes(p);
export const permissionsOf = (role: Role | undefined): Permission[] => (role ? GRANTS[role] : []);

/** Roles a member with this role may hand out. Nobody grants more than they hold. */
export function assignable(role: Role | undefined): Role[] {
  if (role === "owner") return ["owner", "admin", "security", "auditor", "viewer"];
  if (role === "admin") return ["admin", "security", "auditor", "viewer"];
  return [];
}

export interface ScanOptions {
  admin: boolean;
  /** Token for private GitHub repositories (the server owner's only). */
  githubToken?: string;
}

export function scanOptionsFor(userId: string | undefined): ScanOptions {
  const admin = isAdminUser(userId ? store.user(userId) : undefined);
  const token = (process.env.LUCENT_GITHUB_TOKEN ?? "").trim();
  return admin ? { admin, githubToken: token || undefined } : { admin };
}
