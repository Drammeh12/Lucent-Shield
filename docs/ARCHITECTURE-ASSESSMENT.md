# Lucent Shield: architecture assessment and roadmap

Written for version 0.20 (November 2026), against the "Master Product Architecture" directive.

## 1. What was inspected

| Area | Before 0.20 | Assessment |
|---|---|---|
| Runtime | Node.js 22 + TypeScript run by `tsx`, no framework, no build step | Sound and small. Kept. |
| HTTP server | One 740-line `server.ts` with every route | Too much in one file. Split by job (see 3). |
| Storage | JSON files rewritten whole on every change (`users.json`, `assets.json`, ...) | Not safe under concurrent writes; no constraints; whole-file rewrites do not scale. Replaced. |
| Accounts | Email + scrypt password, mandatory TOTP two-step login, recovery codes, lockout | Good. Kept unchanged. |
| Tenancy | Each asset belonged to one user (`ownerId`) | No teams, no roles. Replaced by organisations. |
| Audit | `authorizations.json` (who allowed each scan) and `logins.json` | Useful but editable and unchained. Kept, and a tamper-evident ledger was added beside it. |
| Scanning engine | Own white-box (secrets, taint analysis, dependency audit against OSV), black-box web checks, forensics; benchmark 104/104, 0 false alarms | The strongest part. Untouched. |
| Monitoring | Background re-scans, alerts, webhook | Kept; made organisation-aware. |
| Billing | Per-user free tier and three paid plans, no payment provider | Replaced by an organisation-level entitlement engine with trials and editions. |
| Bash Cloud link | Lucent Shield asked Bash Cloud "is this host yours?" | Kept, and real single sign-on and signed deployment events were added. |
| Frontend | Vanilla JS single page, strict CSP, no build | Kept. New pages added as a separate module. |
| Deployment | Dockerfile, data on a mounted disk at `/data` | Unchanged and compatible: the database file lives on the same disk. |

## 2. Gap analysis against the directive

| Directive area | State after 0.20 |
|---|---|
| Database with migrations and constraints | Done (SQLite, numbered migrations, foreign keys, unique keys, append-only triggers). PostgreSQL-ready SQL. |
| Organisations, RBAC, tenant isolation | Done: five roles, server-side checks on every route, isolation tested by changing ids. Departments (four levels) with delegated leads and members limited to their departments since 0.25. |
| Trust Ledger (hash chain, signed checkpoints, exports) | Done. |
| BashCloud single sign-on, signed deployment events, automatic registration, trial | Done. |
| Trials and editions engine (backend-enforced, discounts, annual billing) | Done, with online payment through Paystack since 0.32. The platform admin can still switch plans on for bank transfers and agreements. |
| God-Eye: application inventory, vulnerability assessment | Inventory of apps, sites and repositories with hosting and deployment details; assessment engine existed. Cloud resource discovery (AWS, Azure, GCP), containers, topology: not built. |
| Detective (correlation, AI explanations) | Not built. Plain-language explanations exist and are deterministic (no AI). |
| Virtual Lab, Self-Healer, Sentinel, Fortress, Continuity, Command | Not built. |
| Governance and policy centre, change management, compliance mapping | Compliance evidence done in 0.24. Governance centre and change management not built. |
| Security and Trust Centre | Done (`/trust`), listing only verified claims. |
| SDKs, agents, mTLS, external cloud gateway | Not built. |
| Next.js / Fastify / Postgres / Redis stack | Deliberately not adopted yet (see 4). |

## 3. How the code is organised now

```
src/server/
  server.ts        wiring only: static pages, then the route modules in order
  http.ts          JSON responses, body reading, cookies, client address, rate limiter
  db.ts            the SQLite database, migrations, one-time import of the old JSON files
  store.ts         every query; each one that reads organisation data takes the organisation id
  ledger.ts        Trust Ledger: append, verify, checkpoint, export
  plans.ts         editions, trials, prices, limits (the only place that decides what is allowed)
  access.ts        roles and permissions
  sessions.ts      sessions, two-step tickets, Bash Cloud link tickets
  bashcloud.ts     Bash Cloud signed-message verification, app registration
  monitor.ts       background re-scans and queued first assessments
  routes/          auth, assets, orgs, ledger, integrations, admin
```

## 4. Decisions, and why

- **SQLite now, PostgreSQL later.** SQLite runs in the same process, needs nothing set up, and already powers Bash Cloud. Queries are plain SQL with a JSON `doc` column for details, so moving to PostgreSQL (with `jsonb`) is a driver change plus the migrations, not a rewrite. Move when one server is no longer enough, or when a customer needs a managed database.
- **No framework change yet.** Rewriting the working UI in Next.js and the server in Fastify would have spent the whole stage on moving code instead of adding capability. The modules above are framework-independent; Fastify can take them route by route.
- **Two-step login stays compulsory** for everyone (decided by the founder), including people who arrive through Bash Cloud.
- **Ed25519 signatures between Bash Cloud and Lucent Shield**, not a shared secret: Lucent Shield holds only a public key, so a leak on its side cannot be used to forge Bash Cloud messages.
- **Trials once per person**, keyed by a hash of the email and the Bash Cloud account id, recorded in a table that survives account deletion.

## 5. Roadmap (in order)

Payments (Paystack) came last, by the founder's decision, and are done in 0.32.

1. ~~Findings as records~~ **done in 0.21**: status (open, in progress, risk accepted, fixed), owner, history, comments, fixes confirmed by the next assessment, time-to-fix metrics.
2. ~~Detective, deterministic first~~ **done in 0.22**: Bash Cloud sends deployments, failures, crashes, restarts and per-minute attack summaries; assessments add new serious weaknesses and unreachable sites; fixed rules open incidents with evidence, confidence, probable cause, alternatives and next steps. Still to come: AI-written explanations (optional, behind a policy switch, never deciding on their own) and anomaly detection over longer baselines.
3. ~~Self-Healer, starting with Bash Cloud~~ **done in 0.23**: policy engine with four risk levels, approvals with separation of duties, critical assets, emergency switches (organisation and installation), signed requests to Bash Cloud under the customer's own permission, validation, health checks before and after, one retry, undo, Detective's suggestions. Still to come: Virtual Lab (testing a fix in a sandbox first), GitHub and GitLab pull requests with code fixes, repairs outside Bash Cloud.
4. ~~Compliance evidence~~ **done in 0.24**: 32 controls from ISO 27001:2022, SOC 2, NIST CSF 2.0 and Nigeria's NDPA 2023, each linked to twelve checks over the platform's own records; statements by owners and admins for what the platform cannot see, with expiry; "not applicable" with a reason; daily summaries; Markdown and JSON exports carrying the Trust Ledger head. Statuses are "evidence supports it", "partly", "gap", "needs a statement" and "not applicable"; never "compliant". Still to come: more frameworks (PCI DSS, CBN guidelines), evidence from outside sources, auditor sharing links.
5. ~~Departments and delegated administration, then the Sovereign installation guide~~ **done in 0.25**: nested departments, members limited to their departments (assets, findings, incidents, repairs, alerts), leads who add people, invite into their department, create sub-departments and move assets without being admins; sovereign mode (`LUCENT_SOVEREIGN=1`, no outside calls of its own, internal advisory mirror), a list of every outbound destination for the administrator, closed sign-ups that still admit invited people, and `docs/SOVEREIGN.md`. Still to come: identity-provider single sign-on (SAML, OIDC), HSM or KMS keys and rotation, PostgreSQL and more than one server, a shipped advisory mirror.
6. **External cloud integrations, the Docker agent, SDKs.** ~~AWS with a read-only key and the Docker agent~~ **done in 0.26**: SigV4 signing written and tested against AWS's published test suite, 10 kinds of AWS check across identity, network, storage, logging and encryption, keys encrypted and bound to their asset; an agent program with no packages that reports Docker settings, 12 container checks run on the server, tokens stored as hashes, silent agents noticed. ~~AWS through an assumed role~~ **done in 0.28**: a role with only SecurityAudit, trusting Lucent Shield's account with a per-organisation external ID, a CloudFormation template, and moving key-based accounts to a role. ~~Azure, Google Cloud and Kubernetes~~ **done in 0.29**: Azure with a read-only app registration (8 kinds of check), Google Cloud with a read-only service account (11), and the same agent for Kubernetes clusters (11 checks) with a read-only role and a locked-down pod. ~~Azure and Google Cloud without secrets, and application SDKs~~ **done in 0.30**: Lucent Shield as an OpenID Connect issuer trusted by Azure federated credentials and Google workload identity pools; SDKs for Node.js and Python feeding Detective. ~~SDKs for Go and Java, and replacing the token-signing key~~ **done in 0.31**: one file each, no libraries, tested by compiling and running them against the server; the key is replaced in two steps, published an hour before it signs.
7. ~~The new dashboard design~~ **done in 0.27**: the Overview, with six headline figures, a globe of your infrastructure, security insights, recent activity, open findings by severity, a live feed and compliance evidence, all from real records; search across assets, findings and incidents (Ctrl K); counts on Findings and Incidents in the menu; the trial in the side bar.
8. ~~Payments~~ **done in 0.32**: Paystack checkout, a signed webhook and a check on return, reusing the entitlement engine and its server-side prices; a plan switches on once, only for the exact amount asked for.
