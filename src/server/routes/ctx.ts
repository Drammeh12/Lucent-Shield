import type { IncomingMessage, ServerResponse } from "node:http";
import type { Org, Role, User } from "../store.ts";
import type { Session } from "../sessions.ts";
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
