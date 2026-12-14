// Types for Lucent Shield Guard (lucent-guard.mjs), for TypeScript apps.

export interface Finding { kind: string; status?: number; instant?: boolean; [k: string]: unknown }

export interface GuardOptions {
  /** Your Lucent Shield address, e.g. https://lucent.example.com */
  url?: string;
  /** The app key from Lucent Shield (starts with lsk_). */
  key?: string;
  /** Called when a visitor is locked out, so you can lock their account too. */
  onLock?: (info: { ids: string[]; kind: string; path?: string; [k: string]: unknown }) => void | Promise<void>;
  /** Called when a signed-in session is used from a second device (a copied cookie or token). Revoke it in your app too. */
  onSessionStolen?: (req: any) => void | Promise<void>;
  /** "block" stops attacks; "watch" only records them. */
  mode?: "block" | "watch";
  syncSeconds?: number;
  /** Paths whose body may hold code on purpose (an AI tutor, a code editor): prefixes or regular expressions. */
  codeAllowed?: (string | RegExp)[];
  enabled?: boolean;
}

export interface Decision { block: boolean; status?: number; message?: string; kind?: string; cookie?: string | null; [k: string]: unknown }

export function inspect(req: { path?: string; query?: string; userAgent?: string; referer?: string; cookie?: string; body?: string; contentType?: string }): Finding | null;
export function uploadProblem(text: string): Finding | null;
/** The kind of device a user agent describes: system and browser, e.g. "android|chrome". */
export function deviceKind(userAgent: string): string;
export function message(v: { kind?: string; [k: string]: unknown }): string;

export class LucentGuard {
  constructor(options?: GuardOptions);
  fingerprint(text: string): Promise<string>;
  identities(input: { ip?: string; cookie?: string; authorization?: string; h?: Record<string, string | string[] | undefined> }): Promise<string[]>;
  sync(force?: boolean): Promise<void>;
  banned(ids: string[]): boolean;
  decide(input: Record<string, unknown>): Promise<Decision>;
  afterResponse(input: Record<string, unknown>): Promise<void>;
  markCookie(secure?: boolean): string;
  /** Express or Connect middleware: app.use(guard.express()) */
  express(): (req: any, res: any, next: (err?: unknown) => void) => void;
  /** Fetch-style handler (Next.js middleware, Hono, Bun, Deno). */
  handle(request: Request, next: () => Response | Promise<Response>): Promise<Response>;
  [k: string]: any;
}

export default LucentGuard;
