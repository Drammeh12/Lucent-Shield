/*
 * Paste guard (Lucent Shield). Adds a hidden trap field to every form (filled in only by
 * bots), and refuses pasting or dropping attack code (SQL injection,
 * script injection and similar) into any field on this site, and says why. Ordinary
 * text and emails paste normally, and password fields are never checked here (strong
 * passwords are full of symbols), so password managers keep working.
 * This is the first line only: the server-side shield checks everything that is sent,
 * typed or pasted, and locks attackers out after two warnings. A field that is meant
 * to hold code can opt out with data-allow-code.
 */
(function () {
  "use strict";
  var BAD = [
    /\bunion\b[\s\S]{0,40}\bselect\b/i,
    /\bselect\b[\s\S]{1,80}\bfrom\b[\s\S]{0,40}\b(users?|accounts?|passwords?|information_schema|pg_|sqlite_master|mysql)\b/i,
    /['"`]\s*(or|and|\|\||&&)\s*['"\d(]/i,
    /['"`]\s*;\s*(drop|delete|insert|update|alter|create|exec|shutdown)\b/i,
    /\b(drop|truncate)\s+(table|database)\b/i,
    /\b(sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b/i,
    /'\s*--|'\s*#|\/\*[\s\S]*?\*\//,
    /<\s*\/?\s*(script|iframe|object|embed|svg|img|body|style|link|meta|base)\b/i,
    /\bon(error|load|click|mouseover|focus|blur|animationstart|toggle)\s*=/i,
    /(java|vb)script\s*:|data\s*:\s*text\/html/i,
    /\$\{\s*jndi\s*:|\{\{[\s\S]*\}\}|<%[\s\S]*%>/i,
    /(\.\.[\\/]){2,}|\/etc\/passwd|\bcmd\.exe\b/i,
    /[;&|`]\s*(cat|curl|wget|nc|bash|sh|powershell|rm)\b/i,
    /&#x?[0-9a-f]+;|\\u00[0-9a-f]{2}|%3c|%27|%22/i
  ];
  function looksBad(text) {
    if (!text) return false;
    for (var i = 0; i < BAD.length; i++) if (BAD[i].test(text)) return true;
    return false;
  }
  var box = null, timer = 0;
  function warn(msg) {
    if (!box) {
      box = document.createElement("div");
      box.setAttribute("role", "alert");
      box.style.cssText = "position:fixed;left:50%;top:18px;transform:translateX(-50%);z-index:2147483647;max-width:min(92vw,460px);padding:12px 16px;border-radius:12px;background:#2a080c;border:1px solid #ff4d5e;color:#ffd5d9;font:600 14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;box-shadow:0 10px 30px rgba(0,0,0,.45)";
      document.body.appendChild(box);
    }
    box.textContent = msg;
    box.style.display = "block";
    clearTimeout(timer);
    timer = setTimeout(function () { box.style.display = "none"; }, 6000);
  }
  function field(t) {
    if (!t || !t.closest) return null;
    var el = t.closest("input, textarea, [contenteditable=''], [contenteditable='true']");
    if (!el || el.closest("[data-allow-code]")) return null;
    // Passwords are never refused: strong ones are full of quotes, dashes and symbols. The server
    // still checks them. A shown password (eye button) is a text field, so look at its name too.
    if (el.type === "password" || /password|passwd|pwd/i.test((el.autocomplete || "") + " " + (el.name || "") + " " + (el.id || ""))) return null;
    return el;
  }
  var MSG = "Pasting code here is not allowed. Lucent Shield protects this site, and attempts to attack it are blocked: after two warnings, the browser and the account are locked out.";
  document.addEventListener("paste", function (e) {
    if (!field(e.target)) return;
    var text = (e.clipboardData || window.clipboardData) ? (e.clipboardData || window.clipboardData).getData("text") : "";
    if (looksBad(text)) { e.preventDefault(); e.stopPropagation(); warn(MSG); }
  }, true);
  document.addEventListener("drop", function (e) {
    if (!field(e.target)) return;
    var text = e.dataTransfer ? e.dataTransfer.getData("text") : "";
    if (looksBad(text)) { e.preventDefault(); e.stopPropagation(); warn(MSG); }
  }, true);
  // Some phone keyboards insert clipboard text without a paste event.
  document.addEventListener("beforeinput", function (e) {
    if (!field(e.target)) return;
    if ((e.inputType === "insertFromPaste" || e.inputType === "insertFromDrop" || e.inputType === "insertReplacementText") && looksBad(e.data || (e.dataTransfer && e.dataTransfer.getData("text")) || "")) { e.preventDefault(); warn(MSG); }
  }, true);
  // The trap: a hidden field in every form. People never see it or reach it with the keyboard;
  // bots fill in every field they find. Filled in, the shield locks the sender out at once.
  function trap(form) {
    if (!form || form.querySelector("input[name=lucent_hp]") || form.closest("[data-no-trap]")) return;
    var i = document.createElement("input");
    i.type = "text"; i.name = "lucent_hp"; i.value = ""; i.tabIndex = -1;
    i.setAttribute("autocomplete", "off"); i.setAttribute("aria-hidden", "true");
    i.style.cssText = "position:absolute!important;left:-10000px!important;top:auto!important;width:1px!important;height:1px!important;opacity:0!important;pointer-events:none!important";
    form.appendChild(i);
  }
  function trapAll() { var f = document.forms; for (var k = 0; k < f.length; k++) trap(f[k]); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", trapAll); else trapAll();
  if (window.MutationObserver) new MutationObserver(trapAll).observe(document.documentElement, { childList: true, subtree: true });
  window.__pasteGuard = { looksBad: looksBad };
})();
