import type { IncomingMessage, ServerResponse } from "node:http";
import type { Org, Role, User } from "../store.ts";
import type { Session } from "../sessions.ts";
import type { Scope } from "../departments.ts";
import { record, type RecordInput } from "../ledger.ts";
import { can, type Permission } from "../access.ts";
import { json } from "../http.ts";

/** Everything a signed-in request carries. */
export interface Ctx {
  req: IncomingMessage;
  res: ServerResponse;
  url: URL;
  path: string;
  method: string;
  ip: string;
  token: string;
  session: Session;
  user: User;
  /** The platform admin (LUCENT_ADMIN_EMAIL). */
  admin: boolean;
  /** The organisation the person is working in, and their role there. */
  org: Org;
  role: Role;
  /** Set when the member is limited to their departments: what they may see. null for the whole organisation. */
  scope: Scope | null;
}

/** Records an action in the Trust Ledger as this person, in this organisation. */
export function audit(ctx: Ctx, action: string, target?: string | null, detail: Record<string, unknown> = {}, orgId: string | null = ctx.org.id): void {
  const input: RecordInput = { action, orgId, actorId: ctx.user.id, actorEmail: ctx.user.email, target, detail: { role: ctx.role, ...detail }, ip: ctx.ip };
  record(input);
}

/** Sends 403 and returns false when the person's role does not allow this. */
export function need(ctx: Ctx, p: Permission): boolean {
  if (can(ctx.role, p)) return true;
  json(ctx.res, 403, { error: "Your role in this organisation does not allow this.", code: "forbidden" });
  return false;
}

/** Whether this person may see the asset (members limited to departments see only theirs). */
export const sees = (ctx: Ctx, assetId: string | null | undefined): boolean => !ctx.scope || (!!assetId && ctx.scope.assets.has(assetId));
/** The asset ids a limited member may see, for queries; null for the whole organisation. */
export const assetScope = (ctx: Ctx): string[] | null => (ctx.scope ? [...ctx.scope.assets] : null);
/** Sends 403 and returns false for members limited to their departments, on pages that cover the whole organisation. */
export function orgWide(ctx: Ctx): boolean {
  if (!ctx.scope) return true;
  json(ctx.res, 403, { error: "This covers the whole organisation. Your access is limited to your departments; ask an owner or admin.", code: "department_scope" });
  return false;
}
