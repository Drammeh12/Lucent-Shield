// Lucent Shield Guard: blocks attacks in your own app, wherever it is hosted
// (Vercel, Railway, Render, your own server). One file, no packages. Works in
// Node.js 18+, Next.js middleware (Edge or Node), Bun and Deno.
//
// It does for your app what Lucent Shield does for apps on Bash Cloud:
//   - blocks SQL injection, script injection, command injection, path traversal
//     and requests for secret files, in the address, the cookies and the body;
//   - the first and second attack get a warning; the third within a day locks
//     that browser, that signed-in session and that phone on its network out;
//   - tells your code who to lock (onLock), so you can switch the account off too;
//   - ends a signed-in session that suddenly shows up from a second device (a stolen
//     session cookie or token), and tells your code (onSessionStolen) so you can revoke it.
// Blocks never rely on a bare network address, which many people share.
//
// Lucent Shield counts the attacks and keeps the list of who is locked out, so
// every copy of your app (serverless functions, several servers) agrees. If
// Lucent Shield cannot be reached, attacks are still blocked and counted here.
// Nothing your visitors type is ever sent: only one-way fingerprints of the
// browser, session and phone, the kind of attack and the path.
//
// Express (or any (req, res, next) server), after your body parser:
//   import { LucentGuard } from "./lucent-guard.mjs";
//   const guard = new LucentGuard({ url: "https://your-lucent-shield", key: process.env.LUCENT_APP_KEY,
//     onLock: (req) => disableAccount(req.user?.id) });
//   app.use(express.json()); app.use(guard.express());
//
// Next.js (middleware.js at the root of your project):
//   import { NextResponse } from "next/server";
//   import { LucentGuard } from "./lucent-guard.mjs";
//   const guard = new LucentGuard({ url: "https://your-lucent-shield", key: process.env.LUCENT_APP_KEY });
//   export function middleware(request) { return guard.handle(request, () => NextResponse.next()); }
//
// Anything with fetch-style Request/Response (Bun, Deno, Hono, Cloudflare):
//   return guard.handle(request, () => yourHandler(request));

const VERSION = "2.2.0";
const STRIKES = 3;
const WINDOW_MS = 24 * 60 * 60_000;
const BODY_MAX = 1024 * 1024;
const COOKIE = "__ls_v";
const SKIP_TYPES = /^\s*(multipart\/|image\/|audio\/|video\/|font\/|application\/(pdf|zip|gzip|x-tar|x-7z|vnd\.|wasm))/i;

const ATTACKS = [
  [/\$\{\s*jndi\s*:/i, "Log4Shell (JNDI lookup)"],
  [/['"`]\s*\)*\s*(or|and)\s+(true|false|not\s+false)\b/i, "SQL injection (always-true condition)"],
  [/^\s*-?\d+['"]?\s+(or|and)\s+\d+\s*(>=|<=|<>|!=|>|<)\s*\d+\s*(--|#|\)|$)/m, "SQL injection (always-true condition)"],
  [/\b(ascii|substring|substr|mid|ord|length|hex|unhex|lower|upper)\s*\(\s*\(?\s*select\b|\(\s*select\b[\s\S]{0,80}\bfrom\b[\s\S]{0,80}\b(limit|where|dual)\b/i, "SQL injection (sub-query)"],
  [/\b(pg_sleep|benchmark)\s*\(\s*\d|(\bselect|;|\band|\bor)\s*\(?\s*sleep\s*\(\s*\d|\bwaitfor\s+delay\s*['"]\d/i, "SQL injection (time delay)"],
  [/\d\s*;\s*(select|drop|delete|insert|update|exec|shutdown)\b/i, "SQL injection (stacked query)"],
  [/\border\s+by\s+\d+\s*(--|#)/i, "SQL injection (probing columns)"],
  [/\$\(\s*(sleep|ping|rm|python|perl|curl|wget|cat|id|whoami|sh|bash|nc)\b/i, "Command injection (subshell)"],
  [/\bnc(at)?\s+(-\S+\s+)*-e\s+\S|\s-e\s+\/bin\/(ba)?sh\b|\/dev\/tcp\/[\w.-]+\/\d+/i, "Command injection (reverse shell)"],
  [/\b[a-z]:\\(windows|winnt|inetpub)\\|\bboot\.ini\b|\\system32\\/i, "Reading system files"],
  [/\{\{\s*['"\d][\d\s*+\-\/'"]*['"\d]\s*\}\}|\{\{[^}]{0,80}\bconfig\.\w+\s*\(|[*@#$]\{\s*\d+\s*[*+\-\/]\s*\d+\s*\}|@\(\s*\d+\s*[*+\-\/]\s*\d+\s*\)/i, "Template injection"],
  [/\$\{[^{}]{0,30}\$\{\s*(::-|lower:|upper:|env:|sys:|date:|base64:|main:)/i, "Log4Shell (hidden lookup)"],
  [/(\.\.[\\/])|([\\/]\.\.(?:[\\/]|$))/, "Path traversal (../)"],
  [/\/etc\/(passwd|shadow)|\/proc\/self\/environ|boot\.ini|win\.ini/i, "Reading system files"],
  [/\bunion\b[\s\S]{0,40}\bselect\b/i, "SQL injection (UNION SELECT)"],
  [/['"`]\s*\)*\s*(or|and)\s+\(*\s*['"`]?\w+['"`]?\s*(=|like)\s*\(*\s*['"`]?\w+/i, "SQL injection (always-true condition)"],
  [/\b(or|and)\s+1\s*=\s*1\b/i, "SQL injection (1=1)"],
  [/\w['"`]\s*\)?\s*(--[\s+-]*$|#\s*$|\/\*)/m, "SQL injection (comment after a quote)"],
  [/\bunion\s+(all\s+)?select\s+(null|\d+|@@\w+|'[^'\n]{0,40}'|"[^"\n]{0,40}")\s*(,|--|#|\)|$)/im, "SQL injection (UNION SELECT)"],
  [/(^|[\s'"(])\d+['"]?\s+(or|and)\s+(\d+)\s*=\s*\3\b/im, "SQL injection (1=1)"],
  [/['"]\s*(or|and)\s*['"]{2}\s*=\s*['"]/i, "SQL injection (always-true condition)"],
  [/\b(sleep|pg_sleep)\s*\(\s*\d+(\.\d+)?\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\s*['"]/i, "SQL injection (time delay)"],
  [/information_schema|\bsysobjects\b|\bxp_cmdshell\b/i, "SQL injection (database probing)"],
  [/;\s*(drop|truncate|delete\s+from|insert\s+into|update\s+\w+\s+set)\b/i, "SQL injection (stacked query)"],
  [/<\s*script\b|<\s*\/\s*script\s*>/i, "Script injection (<script>)"],
  [/javascript\s*:\s*([\w$.\[\]'\"`+]{0,60}[(`]|(document|window|location|top|self|parent|this)\b)/i, "Script injection (javascript: link)"],
  [/<[^>]+\bon(error|load|mouseover|focus|click|animationstart)\s*=/i, "Script injection (event handler)"],
  [/<\s*(iframe|object|embed)\b/i, "Script injection (embedded frame)"],
  [/(;|\|\||&&|\|)\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|powershell)\b/i, "Command injection"],
  [/['"`]\s*\)*\s*(or|and|xor|\|\||&&)\s*\(*\s*['"`]?[\w.]+['"`]?\s*(=|<>|!=|<|>|\blike\b|\bis\b|\bin\s*\()/i, "SQL injection (condition after a quote)"],
  [/(^|[\s(])\d+['"]?\s+(or|and)\s+['"]?(\w+)['"]?\s*=\s*['"]?\3\b/im, "SQL injection (always-true condition)"],
  [/\b(extractvalue|updatexml|group_concat|load_file|dbms_pipe|utl_inaddr|sys_eval)\s*\(|\bconcat\s*\(\s*0x|\binto\s+(out|dump)file\b|@@(version|datadir|hostname)\b|\b(version|database|current_user|user|schema)\s*\(\s*\)\s*[,)]|\bchar\s*\(\s*\d+\s*(,\s*\d+\s*){2,}\)/i, "SQL injection (database functions)"],
  [/\(\s*select\b[\s\S]{0,80}?\b(from|sleep|pg_sleep|count|null|version)\b/i, "SQL injection (sub-query)"],
  [/['"`)]\s*;\s*(shutdown|drop|truncate|delete|insert|update|alter|create|exec|execute|declare|grant)\b/i, "SQL injection (stacked query)"],
  [/\bgroup\s+by\b[\s\S]{0,120}\bhaving\b|\border\s+by\s+\d+\s*(--|#|$)/im, "SQL injection (probing columns)"],
  [/<[^>]*[\s\/]on[a-z]{3,24}\s*=|['"]\s*(autofocus\s+)?on[a-z]{3,24}\s*=\s*['"]?\w/i, "Script injection (event handler)"],
  [/j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:\s*([\w$.\[\]'\"`+]{0,60}[(`]|(document|window|location|top|self|parent|this)\b)|v\s*b\s*s\s*c\s*r\s*i\s*p\s*t\s*:/i, "Script injection (javascript: link)"],
  [/<\s*(style|link|base|meta|form|svg|math|template)\b|@import\s*['"(]|\bexpression\s*\(/i, "Script injection (dangerous tag or style)"],
  [/['"`]\s*[-+*\/;,|&]\s*(alert|prompt|confirm|eval|fetch|import|top\[|window\[|document\.)\s*[(\[.]/i, "Script injection (breaking out of a script)"],
  [/(^|[;&|`]|\$\()\s*(sleep\s+\d|ping\s+-[a-z]|rm\s+-[rf]|chmod\s+[0-7+]|python\d?\s+-c|perl\s+-e|kill\s+-\d|cat\s+\/\w|whoami\b|uname\s+-\w|ls\s+-\w|wget\s|curl\s)/im, "Command injection"],
  [/`\s*(curl|wget|id|whoami|cat|sleep|nc|bash|sh)\b[^`]*`/i, "Command injection (subshell)"],
  [/\{\{\s*[\d\s*+\-\/]+\}\}|\{\{[^}]{0,120}(constructor|__proto__|__class__|__mro__|__subclasses__|__globals__|__builtins__|config\.|self\.|request\.|lipsum|cycler|joiner|namespace|import|exec|eval|system|popen)[^}]{0,120}\}\}/i, "Template injection"],
  [/\$\{\s*\d+\s*[*+\-\/]\s*\d+\s*\}|#\{\s*\d+\s*[*+\-\/]\s*\d+\s*\}|<%=?\s*[\d\s*+\-\/]+%>|\$\{[^}]{0,120}(process\.|require\(|java\.lang|runtime|getclass|class\.forname)[^}]{0,120}\}/i, "Template injection"],
  [/(\.{2,4}[\\/]+){2,}|file:\/\/\/|%c0%ae|%c1%9c/i, "Path traversal (../)"],
  [/(\.\.[\\/]){2,}|(^|[\\/])\.\.\\/, "Path traversal (../)"],
  [/`[^`]*\b(cat|id|whoami|wget|curl)\b[^`]*`|\$\(\s*(cat|id|whoami|wget|curl|sh|bash)\b/i, "Command injection (subshell)"],
];
// Bodies hold what people wrote, where "select" or "drop" are ordinary words: only attack shapes.
const BODY_ATTACKS = [
  [/\$\{\s*jndi\s*:/i, "Log4Shell (JNDI lookup)"],
  [/['"`]\s*\)*\s*(or|and)\s+(true|false|not\s+false)\b/i, "SQL injection (always-true condition)"],
  [/^\s*-?\d+['"]?\s+(or|and)\s+\d+\s*(>=|<=|<>|!=|>|<)\s*\d+\s*(--|#|\)|$)/m, "SQL injection (always-true condition)"],
  [/\b(ascii|substring|substr|mid|ord|length|hex|unhex|lower|upper)\s*\(\s*\(?\s*select\b|\(\s*select\b[\s\S]{0,80}\bfrom\b[\s\S]{0,80}\b(limit|where|dual)\b/i, "SQL injection (sub-query)"],
  [/\b(pg_sleep|benchmark)\s*\(\s*\d|(\bselect|;|\band|\bor)\s*\(?\s*sleep\s*\(\s*\d|\bwaitfor\s+delay\s*['"]\d/i, "SQL injection (time delay)"],
  [/\d\s*;\s*(select|drop|delete|insert|update|exec|shutdown)\b/i, "SQL injection (stacked query)"],
  [/\border\s+by\s+\d+\s*(--|#)/i, "SQL injection (probing columns)"],
  [/\$\(\s*(sleep|ping|rm|python|perl|curl|wget|cat|id|whoami|sh|bash|nc)\b/i, "Command injection (subshell)"],
  [/\bnc(at)?\s+(-\S+\s+)*-e\s+\S|\s-e\s+\/bin\/(ba)?sh\b|\/dev\/tcp\/[\w.-]+\/\d+/i, "Command injection (reverse shell)"],
  [/\b[a-z]:\\(windows|winnt|inetpub)\\|\bboot\.ini\b|\\system32\\/i, "Reading system files"],
  [/\{\{\s*['"\d][\d\s*+\-\/'"]*['"\d]\s*\}\}|\{\{[^}]{0,80}\bconfig\.\w+\s*\(|[*@#$]\{\s*\d+\s*[*+\-\/]\s*\d+\s*\}|@\(\s*\d+\s*[*+\-\/]\s*\d+\s*\)/i, "Template injection"],
  [/\$\{[^{}]{0,30}\$\{\s*(::-|lower:|upper:|env:|sys:|date:|base64:|main:)/i, "Log4Shell (hidden lookup)"],
  [/\/etc\/(passwd|shadow)\b|\/proc\/self\/environ/i, "Reading system files"],
  [/\bunion\s+(all\s+)?select\b[\s\S]{0,80}\bfrom\b/i, "SQL injection (UNION SELECT)"],
  [/['"`]\s*\)*\s*(or|and)\s+\(*\s*['"`]?\w+['"`]?\s*=\s*\(*\s*['"`]?\w+['"`]?\s*\)*\s*(--|#|\/\*|$)/im, "SQL injection (always-true condition)"],
  [/\w['"`]\s*\)?\s*(--|#)\s*$|\w['"`]\s*\/\*/m, "SQL injection (comment after a quote)"],
  [/\bunion\s+(all\s+)?select\s+(null|\d+|@@\w+|'[^'\n]{0,40}'|"[^"\n]{0,40}")\s*(,|--|#|\)|$)/im, "SQL injection (UNION SELECT)"],
  [/(^|[\s'"(])\d+['"]?\s+(or|and)\s+(\d+)\s*=\s*\3\b/im, "SQL injection (1=1)"],
  [/['"]\s*(or|and)\s*['"]{2}\s*=\s*['"]/i, "SQL injection (always-true condition)"],
  [/;\s*(drop\s+(table|database)\s+\w+|truncate\s+table\s+\w+|delete\s+from\s+\w+\s*(where\b|--|#|;|$)|insert\s+into\s+\w+\s*(\(|values\b|select\b)|update\s+\w+\s+set\s+\w+\s*=|exec(ute)?\s+(xp_|master\.))/im, "SQL injection (stacked query)"],
  [/(\.\.[\\/]){2,}/, "Path traversal (../)"],
  [/(^|[;&|`]|\$\()\s*(whoami\b|uname\s+-\w|cat\s+\/\w|ls\s+-\w|wget\s+(-\S+\s+)*https?:|curl\s+(-\S+\s+)*https?:|nc\s+(-\S+\s+)*[\w.-]+\s+\d{2,5}|bash\s+-[ic]|sh\s+-c\b|\/bin\/(ba)?sh\b|powershell(\.exe)?\s+-)/im, "Command injection"],
  // "id" counts only after a command separator: the word alone is an ordinary field name or value.
  [/([;&|`]|\$\()\s*id\s*($|[;&|)`])/im, "Command injection"],
  [/(^|\n)\s*j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:\s*([\w$.\[\]'\"`+]{0,60}[(`]|(document|window|location|top|self|parent|this)\b)/im, "Script injection (javascript: link)"],
  [/['"`]\s*\)*\s*(or|and|xor|\|\||&&)\s*\(*\s*['"`]?[\w.]+['"`]?\s*(=|<>|!=|<|>|\blike\b|\bin\s*\()\s*['"`(\d\w]/i, "SQL injection (condition after a quote)"],
  [/\b(extractvalue|updatexml|group_concat|load_file|dbms_pipe|utl_inaddr|sys_eval)\s*\(|\bconcat\s*\(\s*0x|\binto\s+(out|dump)file\b|@@(version|datadir|hostname)\b|\bchar\s*\(\s*\d+\s*(,\s*\d+\s*){2,}\)/i, "SQL injection (database functions)"],
  [/['"`)\d]\s*(and|or|\|\|)\s*\(\s*select\b|=\s*\(\s*select\s+(count|\d|null|sleep|pg_sleep)/i, "SQL injection (sub-query)"],
  [/['"`)]\s*;\s*(shutdown|drop|truncate|delete|insert|update|alter|exec|execute|declare|grant)\b/i, "SQL injection (stacked query)"],
  [/['"`)\d]\s*(--|#)?\s*\bgroup\s+by\b[\s\S]{0,120}\bhaving\b/i, "SQL injection (probing columns)"],
  [/<[^>]*[\s\/]on[a-z]{3,24}\s*=|['"]\s*(autofocus\s+)?on[a-z]{3,24}\s*=\s*['"]?\w/i, "Script injection (event handler)"],
  [/\b(href|src|action|formaction|data|xlink:href)\s*=\s*['"]?\s*j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:/i, "Script injection (javascript: link)"],
  [/<\s*style\b[^>]*>[\s\S]{0,200}(@import|expression\s*\(|url\s*\(\s*['"]?\s*javascript)|<\s*(base|meta)\b[^>]*\b(href|http-equiv)\s*=/i, "Script injection (dangerous tag or style)"],
  [/['"`]\s*[-+*\/;,|&]\s*(alert|prompt|confirm|eval)\s*\(/i, "Script injection (breaking out of a script)"],
  [/(^|[;&|`]|\$\()\s*(sleep\s+\d+\s*($|[;&|`])|ping\s+-[a-z]|rm\s+-[rf]|chmod\s+[0-7]{3}|python\d?\s+-c|perl\s+-e|kill\s+-\d)/im, "Command injection"],
  [/\{\{\s*[\d\s*+\-\/]+\}\}|\{\{[^}]{0,120}(constructor|__proto__|__class__|__mro__|__subclasses__|__globals__|__builtins__|lipsum|cycler|joiner|popen|\bexec\b|\beval\b)[^}]{0,120}\}\}/i, "Template injection"],
  [/\$\{\s*\d+\s*[*+\-\/]\s*\d+\s*\}|#\{\s*\d+\s*[*+\-\/]\s*\d+\s*\}|<%=?\s*[\d\s*+\-\/]+%>|\$\{[^}]{0,120}(process\.|require\(|java\.lang|getclass|class\.forname)[^}]{0,120}\}/i, "Template injection"],
  [/(\.{2,4}[\\/]+){2,}|file:\/\/\/(etc|proc|c:)/i, "Path traversal (../)"],
  [/<\s*(object|embed)\b[^>]*\b(data|src)\s*=/i, "Script injection (embedded object)"],
  [/['"`]\s*(or|and)\s+1\s*=\s*1\b/i, "SQL injection (1=1)"],
  [/['"`)]\s*;?\s*(and|or)?\s*(sleep|pg_sleep|benchmark)\s*\(\s*\d/i, "SQL injection (time delay)"],
  [/\binformation_schema\.(tables|columns)\b|\bxp_cmdshell\b/i, "SQL injection (database probing)"],
  [/['"`]\s*;\s*(drop\s+(table|database)|truncate\s+table|delete\s+from\s+\w+\s*(--|;|$))/im, "SQL injection (stacked query)"],
  [/<\s*script\b[^>]*>/i, "Script injection (<script>)"],
  [/<[^>]+\bon(error|load|mouseover|mouseenter|focus|focusin|blur|click|toggle|animationstart|pointerover|begin|input|change)\s*=/i, "Script injection (event handler)"],
  [/<\s*(iframe|object|embed)\b[^>]*\bsrc\s*=/i, "Script injection (embedded frame)"],
  [/\bhref\s*=\s*['"]?\s*javascript\s*:/i, "Script injection (javascript: link)"],
  [/\$\(\s*(cat|id|whoami|wget|curl|sh|bash|nc)\b[^)]*\)|`\s*(cat|id|whoami|wget|curl)\s[^`]*`/i, "Command injection (subshell)"],
];

// Attack tools that name themselves: locked out on the first request.
const TOOLS = /\b(sqlmap|nikto|nuclei|acunetix|nessus|openvas|w3af|wpscan|dirbuster|gobuster|ffuf|feroxbuster|masscan|zgrab|havij|netsparker|arachni|skipfish|jaeles|commix|xsstrike|dalfox|wfuzz|dirsearch|nmap scripting engine|zmeu|morfeus|joomscan|droopescan|whatweb|interactsh|zaproxy|owasp zap|fuzz faster u fool|hydra|medusa|qualys|openwebscan|struts-pwn|log4shell-scan)\b/i;
// Addresses only scanners ask for. When your app answers "not found" to one, it counts as an attack.
const PROBES = /^\/(wp-admin|wp-login\.php|wp-content\/plugins|wp-includes|xmlrpc\.php|phpmyadmin|pma|myadmin|mysqladmin|adminer(\.php)?|cgi-bin\/|vendor\/phpunit|actuator|hnap1|boaform|solr\/|manager\/html|jmx-console|shell\.php|cmd\.php|c99\.php|r57\.php|webshell|eval-stdin\.php|config\.php|configuration\.php|server-status|server-info|owa\/|autodiscover|ecp\/|telescope|_ignition|debug\/default|console\/|elmah\.axd|trace\.axd|phpinfo\.php|info\.php|test\.php|install\.php|setup\.php|admin\.php|administrator\/|backup|db\.|dump|old\/|bak\/)/i;
// The hidden field the paste guard adds to every form: people never fill it in, bots do.
const TRAP = /(^|\n)lucent_hp\n[^\n]*\S/;
const NOT_FOUND_MAX = 30;
// Sign-in pages, and how many different accounts one visitor may try in ten minutes.
const LOGIN = /(^|\/)(login|log-in|signin|sign-in|logon|session|sessions|wp-login\.php|oauth\/token|token)(\/|$)|(^|\/)auth\/(login|signin|token|callback\/credentials)(\/|$)|(^|\/)api\/(auth|login|signin|session)(\/|$)/i;
const ACCOUNTS_MAX = 5;
function accountOf(raw) {
  const m = /"(?:email|username|user|login|phone|identifier|account)"\s*:\s*"([^"]{1,200})"/i.exec(raw) || /(?:^|&)(?:email|username|user|login|phone|identifier|account)=([^&]{1,300})/i.exec(raw);
  if (!m) return null;
  let v = m[1];
  try { v = decodeURIComponent(v.replace(/\+/g, " ")); } catch { /* as it is */ }
  return v.trim().toLowerCase() || null;
}

// Uploads: files a web server would run, web shells hidden in any file, scripts in SVG images.
const SERVER_SCRIPT = /\.(php\d?|phtml|phar|pht|phps|shtml|jsp|jspx|jsw|jsv|asp|aspx|ashx|asmx|axd|cer|asa|cgi|htaccess|user\.ini)$|\.(php\d?|phtml|phar|jsp|asp|aspx)\./i;
const WEB_SHELL = /<\?php|<\?=|<%@\s*page|<%\s*(eval|execute|response\.write)|<jsp:(scriptlet|expression)|\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(|\b(system|passthru|shell_exec|proc_open|popen|exec|assert)\s*\(\s*\$_(get|post|request|cookie|server)\b|\$_(get|post|request)\s*\[[^\]]{1,40}\]\s*\(|runtime\.getruntime\(\)\.exec\s*\(|processbuilder\s*\(.{0,40}cmd|cmd\.exe\s+\/c\s/i;
const SVG_SCRIPT = /<svg[\s\S]{0,4000}?(<script\b|\bon(load|error|click|mouseover|begin|end)\s*=|javascript:)/i;
export function uploadProblem(text) {
  for (const m of text.matchAll(/filename\*?=(?:utf-8'')?"?([^"\r\n;]{1,255})/gi)) {
    let name = m[1];
    try { name = decodeURIComponent(name); } catch { /* as it is */ }
    if (SERVER_SCRIPT.test(name.trim())) return { kind: "attack", rule: `Uploading a file a web server would run (${name.trim().slice(0, 60)})`, status: 403 };
  }
  if (WEB_SHELL.test(text)) return { kind: "attack", rule: "A web shell hidden in an uploaded file", status: 403, instant: true };
  if (SVG_SCRIPT.test(text)) return { kind: "attack", rule: "A script hidden in an SVG image", status: 403 };
  return null;
}

function decode(s) {
  let out = String(s);
  for (let i = 0; i < 3; i++) { try { const n = decodeURIComponent(out.replace(/\+/g, " ")); if (n === out) break; out = n; } catch { break; } }
  return out;
}
/** Undoes the usual tricks: SQL comments, HTML character codes, escapes and invisible characters. */
function unmask(text) {
  return text
    .replace(/\\u\{([0-9a-f]{1,6})\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi, (m, b, u, x) => { try { return String.fromCodePoint(parseInt(b ?? u ?? x, 16)); } catch { return m; } })
    .replace(/&#x([0-9a-f]{1,6});?|&#(\d{1,7});?/gi, (m, h, d) => { try { return String.fromCodePoint(h ? parseInt(h, 16) : Number(d)); } catch { return m; } })
    .replace(/&(lt|gt|quot|apos|colon|lpar|rpar|sol|tab|newline);/gi, (_m, n) => ({ lt: "<", gt: ">", quot: '"', apos: "'", colon: ":", lpar: "(", rpar: ")", sol: "/", tab: "\t", newline: "\n" })[n.toLowerCase()])
    .replace(/\/\*!?\d*|\*\//g, " ")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f­​-‏⁠﻿]/g, "");
}
function secretFile(path) {
  const segs = path.split("/").filter(Boolean);
  for (const s of segs) if (s.startsWith(".") && s !== ".well-known") return `Secret or hidden file (${s.slice(0, 40)})`;
  const last = (segs[segs.length - 1] ?? "").toLowerCase();
  if (/\.(sql|sqlite3?|db|bak|old|orig|swp|save)$/.test(last) || /\.(sql|tar|zip)\.(gz|bz2)$/.test(last)) return `Database dump or backup (${last.slice(0, 40)})`;
  if (/^(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\.pub)?$/.test(last) || /^wp-config\.php\./.test(last)) return `Private key or config copy (${last.slice(0, 40)})`;
  return null;
}
function bodyText(raw, type) {
  let t = String(raw);
  if (/json/i.test(type) || /^\s*[{[]/.test(t)) {
    try {
      const out = [];
      const walk = (v, d) => { if (d > 20 || out.length > 5000) return; if (typeof v === "string") out.push(/%[0-9a-f]{2}/i.test(v) ? `${v}\n${decode(v)}` : v); else if (Array.isArray(v)) v.forEach((x) => walk(x, d + 1)); else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) { out.push(k); walk(x, d + 1); } };
      walk(JSON.parse(t), 0);
      return unmask(out.join("\n"));
    } catch { /* not JSON after all */ }
  }
  if (/x-www-form-urlencoded/i.test(type) || /^[^\s=&]+=[^\s]*(&[^\s=&]+=[^\s]*)*\s*$/.test(t.slice(0, 4096))) {
    try { t = [...new URLSearchParams(t)].map(([k, v]) => `${k}\n${decode(v)}`).join("\n"); } catch { t = decode(t); }
  } else t = decode(t);
  return unmask(t);
}
/** What is wrong with a request, or null. */
export function inspect({ path = "/", query = "", userAgent = "", referer = "", cookie = "", body = "", contentType = "" }) {
  const tool = TOOLS.exec(String(userAgent));
  if (tool) return { kind: "attack", rule: `Attack tool (${tool[1].toLowerCase()})`, status: 403, instant: true };
  const p = decode(path);
  const secret = secretFile(p);
  if (secret) return { kind: "secret-file", rule: secret, status: 404 };
  const hay = unmask(`${p}?${decode(query)}\n${userAgent}\n${referer}`);
  for (const [re, rule] of ATTACKS) if (re.test(hay)) return { kind: "attack", rule, status: 403 };
  if (cookie) {
    const jar = unmask(cookie.split(";").map((c) => decode(c.slice(c.indexOf("=") + 1).trim())).join("\n"));
    for (const [re, rule] of BODY_ATTACKS) if (re.test(jar)) return { kind: "attack", rule: `${rule}, in a cookie`, status: 403 };
  }
  if (body) {
    const t = bodyText(body, contentType);
    if (TRAP.test(t)) return { kind: "attack", rule: "Trap: a hidden form field was filled in (a bot)", status: 403, instant: true };
    for (const [re, rule] of BODY_ATTACKS) if (re.test(t)) return { kind: "attack", rule: `${rule}, in the form or body`, status: 403 };
  }
  return null;
}

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
function cookiesOf(header) {
  const out = [];
  for (const part of String(header || "").slice(0, 8192).split(";")) { const i = part.indexOf("="); if (i > 0) out.push([part.slice(0, i).trim(), part.slice(i + 1).trim()]); }
  return out;
}

const SESSION_NAME = /sess|sid|token|auth|jwt|login|remember|connect\.sid|^_?_?(host-|secure-)?(next-auth|authjs|supabase|sb-)/i;
const tokenLike = (v) => v.length >= 20 && /[a-z]/i.test(v) && /\d/.test(v) && new Set(v).size >= 12;
/** The kind of device a request comes from: its system and browser, e.g. "android|chrome". */
export function deviceKind(userAgent) {
  const ua = String(userAgent || "").toLowerCase();
  const os = /android/.test(ua) ? "android" : /iphone|ipad|ipod/.test(ua) ? "ios" : /cros/.test(ua) ? "chromeos" : /windows/.test(ua) ? "windows" : /mac os|macintosh/.test(ua) ? "mac" : /linux/.test(ua) ? "linux" : "other";
  const br = /edg\//.test(ua) ? "edge" : /opr\/|opera/.test(ua) ? "opera" : /samsungbrowser/.test(ua) ? "samsung" : /firefox|fxios/.test(ua) ? "firefox" : /chrome|crios|chromium/.test(ua) ? "chrome" : /safari/.test(ua) ? "safari" : "other";
  return `${os}|${br}`;
}

export function message(v) {
  if (v.kind === "stolen-session") return "For your safety, you have been signed out. Your session was used from another device at the same time, which can mean someone copied it. Please sign in again. If this keeps happening, change your password.";
  if (v.locked) return "Access blocked. This browser and your account have been locked out of this site, because it attacked the site again after two warnings. If you think this is a mistake, contact the site's owner.";
  if (v.kind === "secret-file") return "There is nothing at this address.";
  if (v.strike && v.of && v.strike < v.of) {
    const left = v.of - v.strike, warn = v.strike === v.of - 1 ? `Final warning (${v.strike} of ${v.of - 1})` : `Warning ${v.strike} of ${v.of - 1}`;
    return `Blocked by Lucent Shield: this looked like an attack (for example code typed into a form). ${warn}: ${left === 1 ? "one more attempt" : `${left} more attempts`} and this browser and your account will be locked out of this site. If it was a mistake, remove the special characters and try again.`;
  }
  return "Blocked by Lucent Shield: this looked like an attack. If it was a mistake, remove the special characters and try again.";
}
function page(v) {
  const title = v.kind === "stolen-session" ? "Please sign in again" : v.locked ? "Access blocked" : v.kind === "secret-file" ? "Page not found" : v.strike && v.of && v.strike === v.of - 1 ? "Final warning" : v.strike ? `Warning ${v.strike} of ${v.of - 1}` : "Request blocked";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:#060a12;color:#e7edf8}main{max-width:520px;padding:32px;text-align:center}h1{font-size:26px;margin:14px 0 8px}p{color:#8fa0c2;line-height:1.55}small{color:#5b6690}</style></head><body><main><svg width="56" height="62" viewBox="0 0 160 180" aria-hidden="true"><path d="M80 6 L146 30 V84 C146 128 118 160 80 174 C42 160 14 128 14 84 V30 Z" fill="#0c2b22" stroke="#2fe6a6" stroke-width="6"/><path d="M62 90 V76 a18 18 0 0 1 36 0 V90" fill="none" stroke="#2fe6a6" stroke-width="9" stroke-linecap="round"/><rect x="52" y="88" width="56" height="48" rx="10" fill="#2fe6a6"/></svg><h1>${title}</h1><p>${message(v)}</p><p><small>Protected by Lucent Shield</small></p></main></body></html>`;
}

export class LucentGuard {
  /**
   * url, key: your Lucent Shield address and this app's key (Assets, then "Connect your app").
   * onLock(req): called once when someone is locked out, with their request, so you can
   *   switch their account off (find the user from their session as you normally do).
   * onSessionStolen(req): called when a signed-in session is used from a second device at the
   *   same time (a copied cookie or token). The session is refused from then on; revoke it in
   *   your app too (log the user out everywhere) so a stolen token stops working for good.
   * mode: "block" (default) or "watch" (records and reports, blocks nothing).
   * syncSeconds: how often the lock-out list is refreshed from Lucent Shield (default 20).
   * codeAllowed: paths whose request body may hold code on purpose (an AI tutor, a code
   *   editor), as path prefixes or regular expressions. Their body is not checked; the
   *   address, cookies and everything else still are. Example: ["/api/secvora"].
   */
  constructor({ url, key, onLock, onSessionStolen, mode = "block", syncSeconds = 20, enabled = true, codeAllowed = [] } = {}) {
    this.onSessionStolen = typeof onSessionStolen === "function" ? onSessionStolen : null;
    this.sessionsSeen = new Map(); // session fingerprint -> { dev, kind, at }
    this.endedSessions = new Set(); // session fingerprints ended because they were stolen
    this.codeAllowed = (Array.isArray(codeAllowed) ? codeAllowed : [codeAllowed]).filter(Boolean);
    this.url = String(url || "").replace(/\/+$/, "");
    this.key = String(key || "");
    this.onLock = typeof onLock === "function" ? onLock : null;
    this.mode = mode === "watch" ? "watch" : "block";
    this.online = enabled && !!this.url && /^lsk_/.test(this.key) && (/^https:\/\//.test(this.url) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(this.url));
    if (enabled && (this.url || this.key) && !this.online) console.warn("lucent-guard: the url (https://) and an lsk_ app key are needed to share lock-outs; blocking still works on this server only.");
    this.bans = new Map(); // id -> until (Infinity for good)
    this.strikes = new Map(); // id -> [times], used when Lucent Shield cannot be reached
    this.synced = 0;
    this.syncMs = Math.max(5, syncSeconds) * 1000;
    this.hmacKey = null;
  }

  async fingerprint(text) {
    if (!this.hmacKey) this.hmacKey = await crypto.subtle.importKey("raw", enc.encode(this.key || "lucent-guard-local"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return hex(await crypto.subtle.sign("HMAC", this.hmacKey, enc.encode(text))).slice(0, 32);
  }

  /** Who the visitor is, as one-way fingerprints: browser mark, sessions, phone on its network. */
  async identities({ ip, cookie, authorization, h }) {
    const ids = [];
    let dev = null;
    for (const [k, v] of cookiesOf(cookie)) {
      if (k === COOKIE && /^[a-f0-9]{32}$/.test(v)) { dev = v; ids.push(`dev:${await this.fingerprint(`dev|${v}`)}`); }
      else if (k && v.length >= 20 && /^[A-Za-z0-9._~+/=%-]+$/.test(v)) ids.push(`ses:${await this.fingerprint(`ses|${k}=${v}`)}`);
    }
    const bearer = /^Bearer\s+(\S{20,})$/i.exec(String(authorization || ""));
    if (bearer) ids.push(`ses:${await this.fingerprint(`bearer|${bearer[1]}`)}`);
    const v6 = String(ip || "").includes(":") ? String(ip).split(":").slice(0, 4).join(":") : String(ip || "");
    ids.push(`sig:${await this.fingerprint(`sig|${v6}|${h("user-agent")}|${h("accept-language")}|${h("sec-ch-ua")}|${h("sec-ch-ua-platform")}|${h("sec-ch-ua-mobile")}`)}`);
    // The shared watchlist: the same phone on the same network, fingerprinted the same way for
    // every app using Lucent Shield, so someone locked out of one starts at the final warning on the others.
    const watch = hex(await crypto.subtle.digest("SHA-256", enc.encode(`lucent-watch|${v6}|${h("user-agent")}|${h("accept-language")}`))).slice(0, 32);
    // Signed-in sessions only: session cookies with a random value, and bearer tokens. A cookie
    // everyone shares (a consent or theme setting) is never one, so it can never sign people out.
    const sessions = [];
    for (const [k, v] of cookiesOf(cookie)) if (k !== COOKIE && SESSION_NAME.test(k) && tokenLike(v) && /^[A-Za-z0-9._~+/=%-]+$/.test(v)) sessions.push(`ses:${await this.fingerprint(`ses|${k}=${v}`)}`);
    if (bearer && tokenLike(bearer[1])) sessions.push(`ses:${await this.fingerprint(`bearer|${bearer[1]}`)}`);
    return { ids: ids.slice(0, 8), dev, watch, sessions: sessions.slice(0, 6), kind: deviceKind(h("user-agent")) };
  }

  async sync(force = false) {
    if (!this.online || (!force && Date.now() - this.synced < this.syncMs)) return;
    this.synced = Date.now();
    try {
      const r = await fetch(`${this.url}/api/v1/guard/bans`, { headers: { authorization: `Bearer ${this.key}` }, signal: AbortSignal.timeout(2500) });
      if (!r.ok) return;
      const d = await r.json();
      const next = new Map();
      for (const b of d.bans || []) { next.set(b.id, b.until === null ? Infinity : Date.parse(b.until)); if (b.reason === "stolen-session") this.endedSessions.add(b.id); }
      // keep local locks the server has not confirmed yet
      for (const [id, until] of this.bans) if (!next.has(id) && until > Date.now() && Date.now() - (this.lockedAt?.get(id) ?? 0) < 60_000) next.set(id, until);
      this.bans = next;
    } catch { /* Lucent Shield unreachable: keep what we have */ }
  }

  banned(ids) { const now = Date.now(); return ids.some((id) => (this.bans.get(id) ?? 0) > now); }

  /** Counts an attack: at Lucent Shield (shared by every copy of the app), or here if it cannot be reached. */
  async strike(ids, found, { path, method, ip, watch }) {
    if (this.online) {
      try {
        const r = await fetch(`${this.url}/api/v1/guard/strike`, { method: "POST", headers: { authorization: `Bearer ${this.key}`, "content-type": "application/json" },
          body: JSON.stringify({ ids, watch, instant: !!found.instant, kind: found.kind, rule: found.rule, path: String(path).slice(0, 200), method, ip: String(ip || "").slice(0, 64), sdk: `node-guard/${VERSION}` }), signal: AbortSignal.timeout(2500) });
        if (r.ok) { const d = await r.json(); if (d.locked) this.lockLocal(ids); return { strike: d.strike, of: d.of, locked: !!d.locked }; }
      } catch { /* fall through to local counting */ }
    }
    const now = Date.now();
    let n = 0;
    for (const id of ids) { const l = (this.strikes.get(id) || []).filter((t) => now - t < WINDOW_MS); l.push(now); this.strikes.set(id, l); n = Math.max(n, l.length); }
    if (this.strikes.size > 50_000) this.strikes.clear();
    if (n >= STRIKES || found.instant) { this.lockLocal(ids); return { strike: STRIKES, of: STRIKES, locked: true }; }
    return { strike: n, of: STRIKES, locked: false };
  }
  /**
   * A signed-in session is remembered with the browser mark and the kind of device it was first seen
   * on. If it then arrives from a different browser mark AND a different kind of device (say a
   * Windows Chrome session suddenly used from an Android phone), someone copied it. A new browser
   * mark on the same kind of device is the person clearing their cookies, and is simply learnt.
   */
  stolenSessions(who) {
    if (!who.dev || !who.sessions?.length) return [];
    const now = Date.now(), out = [];
    for (const s of who.sessions) {
      const seen = this.sessionsSeen.get(s);
      if (!seen || now - seen.at > 30 * 24 * 60 * 60_000) { this.sessionsSeen.set(s, { dev: who.dev, kind: who.kind, at: now }); continue; }
      if (seen.dev === who.dev) { seen.at = now; continue; }
      if (seen.kind === who.kind) { seen.dev = who.dev; seen.at = now; continue; }
      out.push(s);
    }
    if (this.sessionsSeen.size > 100_000) this.sessionsSeen.clear();
    return out;
  }
  endSessions(sessions, { path, method, ip, kind }) {
    const now = Date.now();
    this.lockedAt = this.lockedAt || new Map();
    for (const s of sessions) { this.bans.set(s, Infinity); this.lockedAt.set(s, now); this.endedSessions.add(s); this.sessionsSeen.delete(s); }
    if (!this.online) return;
    fetch(`${this.url}/api/v1/guard/strike`, { method: "POST", headers: { authorization: `Bearer ${this.key}`, "content-type": "application/json" },
      body: JSON.stringify({ ids: sessions, kind: "stolen-session", rule: `A signed-in session was used from a second device (${kind})`, path: String(path).slice(0, 200), method, ip: String(ip || "").slice(0, 64), sdk: `node-guard/${VERSION}` }), signal: AbortSignal.timeout(2500) })
      .catch(() => { /* still ended here */ });
  }
  lockLocal(ids) {
    const now = Date.now();
    this.lockedAt = this.lockedAt || new Map();
    for (const id of ids) { this.bans.set(id, Infinity); this.lockedAt.set(id, now); this.strikes.delete(id); }
  }

  /** The core: returns null to let the request through, or { status, verdict } to refuse it. */
  async decide({ method, path, query, ip, h, cookie, authorization, body, contentType, req, uploadText = "" }) {
    await this.sync();
    const who = await this.identities({ ip, cookie, authorization, h });
    if (this.mode === "block" && this.banned(who.ids)) {
      // Only an ended (stolen) session matched: ask the person to sign in again, they are not an attacker.
      const hits = who.ids.filter((id) => (this.bans.get(id) ?? 0) > Date.now());
      if (hits.length && hits.every((id) => this.endedSessions.has(id))) return { who, refuse: { status: 401, verdict: { kind: "stolen-session" } } };
      return { who, refuse: { status: 403, verdict: { kind: "attack", locked: true } } };
    }
    const stolen = this.stolenSessions(who);
    if (stolen.length) {
      this.endSessions(stolen, { path, method, ip, kind: who.kind });
      if (this.onSessionStolen) { try { await this.onSessionStolen(req); } catch (e) { console.error("lucent-guard: onSessionStolen:", e?.message || e); } }
      if (this.mode === "block") return { who, refuse: { status: 401, verdict: { kind: "stolen-session" } } };
    }
    let found = /^\s*multipart\//i.test(contentType) ? (uploadText ? uploadProblem(uploadText) : null) : null;
    const codeOk = this.codeAllowed.some((p) => (p instanceof RegExp ? p.test(path) : path === p || path.startsWith(`${String(p).replace(/\/+$/, "")}/`)));
    if (!found) found = inspect({ path, query, userAgent: h("user-agent"), referer: h("referer"), cookie, body: /^\s*multipart\//i.test(contentType) || codeOk ? "" : body, contentType });
    // A stolen list of emails and passwords: one visitor trying many different accounts.
    if (!found && method === "POST" && LOGIN.test(path) && body) {
      const acct = accountOf(body);
      if (acct) {
        const key = who.ids[who.ids.length - 1], now = Date.now();
        this.tried = this.tried || new Map();
        const seen = this.tried.get(key) || new Map();
        for (const [a, t] of seen) if (now - t > 10 * 60_000) seen.delete(a);
        seen.set(await this.fingerprint(`acct|${acct}`), now);
        this.tried.set(key, seen);
        if (this.tried.size > 50_000) this.tried.clear();
        if (seen.size > ACCOUNTS_MAX) found = { kind: "attack", rule: `Trying many accounts (${seen.size} in 10 minutes): a stolen password list`, status: 403 };
      }
    }
    if (!found) return { who, refuse: null };
    const s = await this.strike(who.ids, found, { path, method, ip, watch: who.watch });
    if (s.locked && this.onLock) { try { await this.onLock(req); } catch (e) { console.error("lucent-guard: onLock:", e?.message || e); } }
    if (this.mode === "watch") return { who, refuse: null };
    return { who, refuse: { status: found.status, verdict: { ...found, ...s } } };
  }

  /** After your app answered: a scanner's address it does not have, or a flood of "not found", counts as an attack. */
  async afterResponse({ status, path, method, ip, who, req }) {
    if (status !== 404 || this.mode !== "block") return;
    let found = null;
    if (PROBES.test(decode(path))) found = { kind: "attack", rule: `Scanning for weak spots (${String(path).slice(0, 120)})`, status: 404 };
    else {
      const key = who.ids[who.ids.length - 1], now = Date.now();
      this.nf = this.nf || new Map();
      const n = this.nf.get(key);
      if (!n || now - n.start >= 60_000) { this.nf.set(key, { start: now, count: 1, struck: false }); if (this.nf.size > 50_000) this.nf.clear(); return; }
      if (++n.count > NOT_FOUND_MAX && !n.struck) { n.struck = true; found = { kind: "attack", rule: `Scanning: more than ${NOT_FOUND_MAX} missing pages in a minute`, status: 404 }; }
    }
    if (!found) return;
    const s = await this.strike(who.ids, found, { path, method, ip, watch: who.watch });
    if (s.locked && this.onLock) { try { await this.onLock(req); } catch (e) { console.error("lucent-guard: onLock:", e?.message || e); } }
  }

  markCookie(secure) { return `${COOKIE}=${hex(crypto.getRandomValues(new Uint8Array(16)))}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000${secure ? "; Secure" : ""}`; }

  /** Express / Connect / Node http middleware. Put it after your body parser. */
  express() {
    return (req, res, next) => {
      const h = (n) => String(req.headers[n] ?? "").slice(0, 400);
      const u = String(req.originalUrl || req.url || "/");
      const q = u.indexOf("?");
      let body = "";
      if (req.body !== undefined && req.body !== null && !SKIP_TYPES.test(h("content-type"))) body = typeof req.body === "string" ? req.body : Buffer.isBuffer?.(req.body) ? req.body.toString("utf8") : JSON.stringify(req.body);
      const secure = req.secure || h("x-forwarded-proto") === "https";
      this.decide({ method: (req.method || "GET").toUpperCase(), path: q < 0 ? u : u.slice(0, q), query: q < 0 ? "" : u.slice(q + 1), ip: req.ip || req.socket?.remoteAddress || "", h,
        cookie: h("cookie"), authorization: h("authorization"), body: body.slice(0, BODY_MAX), contentType: h("content-type"), req })
        .then(({ who, refuse }) => {
          if (!who.dev) res.setHeader?.("Set-Cookie", [...[].concat(res.getHeader?.("Set-Cookie") || []), this.markCookie(secure)]);
          if (!refuse) {
            res.on?.("finish", () => { this.afterResponse({ status: res.statusCode, path: q < 0 ? u : u.slice(0, q), method: req.method, ip: req.ip || req.socket?.remoteAddress || "", who, req }).catch(() => {}); });
            return next();
          }
          const json = /json/i.test(h("accept")) || /json/i.test(h("content-type")) || (req.method !== "GET" && !/text\/html/i.test(h("accept")));
          res.statusCode = refuse.status;
          res.setHeader("Content-Type", json ? "application/json; charset=utf-8" : "text/html; charset=utf-8");
          res.setHeader("Cache-Control", "no-store");
          res.end(json ? JSON.stringify({ error: message(refuse.verdict), blockedBy: "Lucent Shield", ...(refuse.verdict.strike && !refuse.verdict.locked ? { warning: refuse.verdict.strike, of: refuse.verdict.of } : {}), ...(refuse.verdict.locked ? { locked: true } : {}) }) : page(refuse.verdict));
        })
        .catch((e) => { console.error("lucent-guard:", e?.message || e); next(); });
    };
  }

  /** Fetch-style: Next.js middleware, Bun, Deno, Hono. next() makes your normal response. */
  async handle(request, next) {
    const url = new URL(request.url);
    const h = (n) => String(request.headers.get(n) ?? "").slice(0, 400);
    let body = "", uploadText = "";
    const method = request.method.toUpperCase();
    // Uploads (up to 10 MB) are read for web shells and server scripts.
    if (["POST", "PUT", "PATCH"].includes(method) && /^\s*multipart\//i.test(h("content-type")) && Number(h("content-length") || 0) <= 10 * BODY_MAX) {
      try { uploadText = new TextDecoder("latin1").decode(await request.clone().arrayBuffer()); } catch { uploadText = ""; }
    }
    if (!["GET", "HEAD", "OPTIONS"].includes(method) && !SKIP_TYPES.test(h("content-type")) && Number(h("content-length") || 0) <= BODY_MAX) {
      try { body = (await request.clone().text()).slice(0, BODY_MAX); } catch { body = ""; }
    }
    const ip = h("x-real-ip") || h("x-forwarded-for").split(",")[0].trim() || "";
    const { who, refuse } = await this.decide({ method, path: url.pathname, query: url.search.slice(1), ip, h, cookie: h("cookie"), authorization: h("authorization"), body, contentType: h("content-type"), req: request, uploadText });
    let res;
    if (refuse) {
      const json = /json/i.test(h("accept")) || /json/i.test(h("content-type")) || (method !== "GET" && !/text\/html/i.test(h("accept")));
      const v = refuse.verdict;
      res = new Response(json ? JSON.stringify({ error: message(v), blockedBy: "Lucent Shield", ...(v.strike && !v.locked ? { warning: v.strike, of: v.of } : {}), ...(v.locked ? { locked: true } : {}) }) : page(v),
        { status: refuse.status, headers: { "content-type": json ? "application/json; charset=utf-8" : "text/html; charset=utf-8", "cache-control": "no-store" } });
    } else {
      res = await next();
      if (res?.status === 404) await this.afterResponse({ status: 404, path: url.pathname, method, ip, who, req: request }).catch(() => {});
    }
    if (!who.dev) { try { res.headers.append("Set-Cookie", this.markCookie(url.protocol === "https:")); } catch { /* immutable response: no mark this time */ } }
    return res;
  }
}

export default LucentGuard;
