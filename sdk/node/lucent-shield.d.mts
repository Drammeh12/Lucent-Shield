// Types for the Lucent Shield SDK for Node.js.
export interface LucentShieldOptions { url: string; key: string; flushSeconds?: number; enabled?: boolean }
export interface EventInfo { ip?: string; user?: string | null; path?: string; status?: number }
export class LucentShield {
  constructor(options: LucentShieldOptions);
  loginFailed(info?: EventInfo): void;
  loginSucceeded(info?: EventInfo): void;
  accessDenied(info?: EventInfo): void;
  error(err: unknown, info?: { path?: string }): void;
  /** Middleware for Express-style servers: counts refused (401, 403) and failed (5xx) answers. */
  express(options?: { ip?: (req: any) => string }): (req: any, res: any, next: () => void) => void;
  /** Sends what has been seen since the last send. Resolves to Lucent Shield's answer, or null. */
  flush(): Promise<{ ok: boolean; incident: { id: string; title: string } | null } | null>;
  close(): void;
  hashUser(user: unknown): string;
}
