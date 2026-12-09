/*
 * Passkeys in the browser: sign in with a fingerprint, face or device PIN.
 * Turns the server's options (base64url text) into what the browser wants,
 * and the browser's answer back into text the server can check.
 *   Passkey.supported()      -> true when this browser can use passkeys
 *   Passkey.create(options)  -> answer for "add a passkey"
 *   Passkey.get(options)     -> answer for "sign in"
 * Errors are turned into plain sentences.
 */
(function () {
  const toBuf = (s) => { const b = atob(String(s).replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(String(s).length / 4) * 4, "=")); const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u.buffer; };
  const toB64u = (buf) => { if (!buf) return null; const u = new Uint8Array(buf); let s = ""; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
  const plain = (e) => {
    const n = e && e.name;
    if (n === "NotAllowedError") return "Cancelled, or the time ran out. Try again.";
    if (n === "InvalidStateError") return "This device already has a passkey for this account.";
    if (n === "SecurityError") return "Passkeys only work on the real web address, over https.";
    if (n === "NotSupportedError") return "This device cannot make a passkey. Try another phone or laptop.";
    return (e && e.message) || "The passkey did not work. Try again.";
  };
  async function create(o) {
    if (!window.PublicKeyCredential) throw new Error("This browser cannot use passkeys. Update it, or use another one.");
    try {
      const c = await navigator.credentials.create({ publicKey: {
        ...o, challenge: toBuf(o.challenge), user: { ...o.user, id: toBuf(o.user.id) },
        excludeCredentials: (o.excludeCredentials || []).map((x) => ({ ...x, id: toBuf(x.id) })),
      } });
      return { id: c.id, rawId: toB64u(c.rawId), type: c.type, response: {
        clientDataJSON: toB64u(c.response.clientDataJSON), attestationObject: toB64u(c.response.attestationObject),
        transports: typeof c.response.getTransports === "function" ? c.response.getTransports() : [],
      } };
    } catch (e) { throw new Error(plain(e)); }
  }
  async function get(o) {
    if (!window.PublicKeyCredential) throw new Error("This browser cannot use passkeys. Update it, or use another one.");
    try {
      const c = await navigator.credentials.get({ publicKey: { ...o, challenge: toBuf(o.challenge), allowCredentials: (o.allowCredentials || []).map((x) => ({ ...x, id: toBuf(x.id) })) } });
      return { id: c.id, rawId: toB64u(c.rawId), type: c.type, response: {
        clientDataJSON: toB64u(c.response.clientDataJSON), authenticatorData: toB64u(c.response.authenticatorData),
        signature: toB64u(c.response.signature), userHandle: toB64u(c.response.userHandle),
      } };
    } catch (e) { throw new Error(plain(e)); }
  }
  const supported = () => !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);
  // A clean fingerprint line icon (paths from Lucide, ISC licence), drawn in the text colour.
  const PATHS = ["M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4", "M14 13.12c0 2.38 0 6.38-1 8.88", "M17.29 21.02c.12-.6.43-2.3.5-3.02", "M2 12a10 10 0 0 1 18-6", "M2 16h.01", "M21.8 16c.2-2 .131-5.354 0-6", "M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2", "M8.65 22c.21-.66.45-1.32.57-2", "M9 6.8a6 6 0 0 1 9 5.2v2"];
  const ATTRS = { viewBox: "0 0 24 24", width: "20", height: "20", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", focusable: "false", class: "pk-icon" };
  function icon() {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    for (const [k, v] of Object.entries(ATTRS)) svg.setAttribute(k, v);
    for (const d of PATHS) { const p = document.createElementNS(ns, "path"); p.setAttribute("d", d); svg.appendChild(p); }
    return svg;
  }
  const iconMarkup = `<svg ${Object.entries(ATTRS).map(([k, v]) => `${k}="${v}"`).join(" ")}>${PATHS.map((d) => `<path d="${d}"/>`).join("")}</svg>`;
  window.Passkey = { supported, create, get, icon, iconMarkup };
})();
