// Lucent Shield SDK for Node.js (18 or newer). One file, no packages.
//
// Tells Lucent Shield's Detective what your application sees: failed and
// successful sign-ins, refused requests and errors. Every 30 seconds it sends
// a summary: counts, the busiest addresses and a few examples. It never sends
// request bodies, headers, cookies or query strings, and user names are
// hashed with your app key before they leave your server.
//
//   import { LucentShield } from "./lucent-shield.mjs";
//   const shield = new LucentShield({ url: "https://shield.example.com", key: process.env.LUCENT_APP_KEY });
//   app.use(shield.express());           // counts 401, 403 and 5xx answers (Express, or any (req, res, next) server)
//   shield.loginFailed({ user, ip });     // in your sign-in route
//   shield.loginSucceeded({ user, ip });
//   shield.accessDenied({ ip, path });
//   shield.error(err, { path });
//
// If Lucent Shield cannot be reached, events are dropped, never retried
// forever, and your application is never slowed down or stopped.
import { createHmac } from "node:crypto";

const VERSION = "1.0.0";
const KINDS = ["loginFailed", "loginSucceeded", "accessDenied", "error"];

export class LucentShield {
  constructor({ url, key, flushSeconds = 30, enabled = true } = {}) {
    this.url = String(url || "").replace(/\/+$/, "");
    this.key = String(key || "");
    this.enabled = enabled && !!this.url && !!this.key;
    if (enabled && !this.enabled) console.warn("lucent-shield: url and key are needed; events will not be sent.");
    if (this.enabled && !/^https:\/\//.test(this.url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(this.url)) { console.warn("lucent-shield: the url must use https://; events will not be sent."); this.enabled = false; }
    this.reset();
    if (this.enabled) { this.timer = setInterval(() => this.flush().catch(() => {}), Math.max(5, flushSeconds) * 1000); this.timer.unref?.(); }
  }
  reset() {
    this.from = new Date().toISOString();
    this.counts = Object.fromEntries(KINDS.map((k) => [k, 0]));
    this.sources = new Map();
    this.users = new Set();
    this.errors = new Map();
    this.samples = [];
  }
  /** A short, one-way fingerprint of a user name: Lucent Shield can count accounts, never read them. */
  hashUser(user) { return user === undefined || user === null || user === "" ? "" : createHmac("sha256", this.key).update(String(user).toLowerCase()).digest("hex").slice(0, 16); }
  record(kind, { ip = "", user, path = "", status = 0 } = {}) {
    if (!this.enabled) return;
    this.counts[kind]++;
    const addr = String(ip || "").slice(0, 64);
    if (addr && kind !== "error") {
      if (!this.sources.has(addr) && this.sources.size >= 500) return;
      const s = this.sources.get(addr) || { ip: addr, loginFailed: 0, loginSucceeded: 0, accessDenied: 0, users: new Set() };
      if (kind in s) s[kind]++;
      const h = this.hashUser(user);
      if (h && kind === "loginFailed") s.users.add(h);
      this.sources.set(addr, s);
    }
    const h = this.hashUser(user);
    if (h && this.users.size < 5000) this.users.add(h);
    if (this.samples.length < 10) this.samples.push({ at: new Date().toISOString(), kind, ip: addr, path: String(path || "").split("?")[0].slice(0, 160), status: Number(status) || 0 });
  }
  loginFailed(o = {}) { this.record("loginFailed", o); }
  loginSucceeded(o = {}) { this.record("loginSucceeded", o); }
  accessDenied(o = {}) { this.record("accessDenied", o); }
  error(err, { path = "" } = {}) {
    if (!this.enabled) return;
    this.record("error", { path });
    const name = String(err?.name || "Error").slice(0, 60);
    const message = String(err?.message ?? err ?? "").split("\n")[0].slice(0, 160);
    const k = `${name}|${message}`;
    const e = this.errors.get(k) || { name, message, count: 0, path: String(path || "").split("?")[0].slice(0, 160) };
    e.count++;
    if (this.errors.size < 50 || this.errors.has(k)) this.errors.set(k, e);
  }
  /** Middleware for Express-style servers: counts refused (401, 403) and failed (5xx) answers. */
  express({ ip = (req) => req.ip || req.socket?.remoteAddress || "" } = {}) {
    return (req, res, next) => {
      res.on("finish", () => {
        const status = res.statusCode, path = req.originalUrl || req.url || "";
        if (status === 401 || status === 403) this.accessDenied({ ip: ip(req), path, status });
        else if (status >= 500) { this.record("error", { path, status }); const k = `HTTP ${status}|`; const e = this.errors.get(k) || { name: `HTTP ${status}`, message: "", count: 0, path: path.split("?")[0].slice(0, 160) }; e.count++; this.errors.set(k, e); }
      });
      next();
    };
  }
  summary() {
    const sources = [...this.sources.values()].map((s) => ({ ip: s.ip, loginFailed: s.loginFailed, loginSucceeded: s.loginSucceeded, accessDenied: s.accessDenied, users: s.users.size }))
      .sort((a, b) => b.loginFailed + b.accessDenied - (a.loginFailed + a.accessDenied)).slice(0, 10);
    return { sdk: `node/${VERSION}`, from: this.from, to: new Date().toISOString(), counts: this.counts, users: this.users.size, sources, errors: [...this.errors.values()].sort((a, b) => b.count - a.count).slice(0, 5), samples: this.samples };
  }
  /** Sends what has been seen since the last send. Nothing is sent when nothing happened. */
  async flush() {
    if (!this.enabled || !KINDS.some((k) => this.counts[k])) return null;
    const body = this.summary();
    this.reset();
    try {
      const r = await fetch(`${this.url}/api/v1/sdk/events`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${this.key}`, "user-agent": `lucent-shield-node/${VERSION}` }, body: JSON.stringify(body), signal: AbortSignal.timeout(10000) });
      if (r.status === 401) { console.warn("lucent-shield: the app key was refused; events will not be sent. Make a new key in Lucent Shield."); this.close(); }
      return r.ok ? await r.json() : null;
    } catch { return null; }
  }
  close() { clearInterval(this.timer); this.enabled = false; }
}
