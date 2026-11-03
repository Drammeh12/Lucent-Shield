# Implementation report: Lucent Shield 0.21 and Bash Cloud

Stage 1 of the Master Product Architecture directive: **foundation and the Bash Cloud link**, chosen by the founder from three options. Database: SQLite now, PostgreSQL-ready. Two-step login: stays compulsory for everyone.

## Stage 2 (0.21): findings you can track

- Every assessment is compared with what is already known for the asset: new problems are opened, known ones keep their status and owner, and ones a successful assessment no longer finds are marked **fixed** with the date. A problem that comes back is reopened, with its history kept. An assessment that could not reach the asset changes nothing.
- People move findings between open, in progress and risk accepted (owners and admins only, with a reason). Nobody can mark a finding fixed by hand.
- Assigning, comments and a full history per finding; status changes, assignments and accepted risks go to the Trust Ledger.
- Findings page with real metrics: open by severity, in progress, fixed in 30 days, average time to fix, oldest open critical or high, unassigned.
- Existing assets' last results became findings on upgrade.
- Files: `src/server/findings.ts`, `routes/findings.ts`, migration 4, Findings page in `src/ui/workspace.js`. Tested end to end in `test/findings.test.ts` (open, line moves, assign, refused manual "fixed", accepted-risk rules, confirmed fix, reopen, isolation).
- Tests: **85 of 85** pass.

## What was inspected

Both codebases in full: Lucent Shield's server, storage, accounts, scanning engine, monitor and UI; Bash Cloud's server, store and migrations, deployer events, billing, shield and UI. Findings are in `ARCHITECTURE-ASSESSMENT.md`.

## What was preserved

The scanning engine (white box, black box, forensics) and its benchmark; accounts, passwords and two-step login; ownership verification (DNS, file, team review); monitoring and alerts; reports; the admin page; every existing `/api/...` endpoint the dashboard uses; the Docker deployment and the `/data` disk; Bash Cloud's deployment, shield, billing and team features.

## What was created

| Piece | Files | Status |
|---|---|---|
| SQLite database with numbered migrations, constraints, one-time import of the old JSON files (kept as backup) | `src/server/db.ts`, `store.ts` | Fully working, tested (`migration.test.ts`) |
| Organisations, five roles, invitations, switching, server-side permission checks, isolation | `access.ts`, `routes/orgs.ts`, UI `workspace.js` | Fully working, tested (`orgs.test.ts`) |
| Trust Ledger: append-only (database triggers), SHA-256 chain, HMAC-signed checkpoints, integrity check, export, page | `ledger.ts`, `routes/ledger.ts` | Fully working, tamper test included (`server.test.ts`) |
| Trials and editions engine: 14 days for everyone, 30 for Bash Cloud, once per person; Community after; Starter, Professional, Business (monthly or yearly), Enterprise, Sovereign, MSSP by contract; Bash Cloud 25% off; all enforced by the server | `plans.ts`, plans drawer | Fully working, tested (`plans.test.ts`) |
| Bash Cloud single sign-on (Ed25519, 2-minute single-use messages, no passwords between products) | Bash Cloud `src/core/lucent.ts`; Lucent `bashcloud.ts`, `routes/auth.ts` | Fully working, tested on both sides |
| Signed deployment events with a retrying outbox (Bash Cloud) and idempotent, replay-proof handling (Lucent Shield) | same | Fully working, tested |
| "Your application is live" card, Security page, activate buttons (Bash Cloud) | Bash Cloud `src/ui/app.js` | Working, checked in a browser |
| "Let's protect your application" flow with real step results | `routes/integrations.ts`, `workspace.js` | Working, checked in a browser |
| Integrations page with honest states | `routes/integrations.ts` | Working |
| Security and Trust Centre | `src/ui/trust.html` | Published at `/trust`; verified claims only |
| Server split into modules | `http.ts`, `sessions.ts`, `routes/*` | Done |
| Documents | `docs/` | Architecture assessment, API, threat model, this report |

## What was modified

`server.ts` (now wiring only), `store.ts` (rewritten over SQLite, same method names where possible), `monitor.ts` (organisation-aware, runs queued first assessments, pauses monitoring when a trial ends), `plans.ts` (rewritten), the dashboard (organisation switcher, new pages, role-aware buttons, plans drawer), About pages of both products, the README. Bash Cloud `server.ts` gained the signing-key endpoint, sign-on, the event outbox hook and `/api/security`.

## Partially implemented

- **Payments** (scheduled last, by decision): the prices and the rules are enforced, but there is no checkout. The platform admin switches an edition on after payment; the server works out and records the amount.
- **Application inventory**: apps, sites and repositories with Bash Cloud hosting and deployment details. No cloud resource, container, database or API inventory.
- **Organisation hierarchy**: one level (organisations). No business units or departments yet.
- **Educational animations**: the existing guided video was not updated for organisations, the ledger or the Bash Cloud flow.

## Needs outside credentials or setup

- `LUCENT_BASHCLOUD_URL` on Lucent Shield and `BASHCLOUD_LUCENT_SHIELD_URL` on Bash Cloud, to link the two (both must be redeployed).
- `LUCENT_LEDGER_KEY` (recommended) for the ledger's signing key.
- A Paystack key, when payments are switched on.

## Not implemented (later stages)

God-Eye cloud discovery and topology, Detective, Virtual Lab, Self-Healer, Sentinel, Fortress, Continuity, Command, the Governance and Policy Centre, change management, compliance mapping, the executive view, SDKs, agents, mutual TLS, OIDC with outside identity providers, the Sovereign installation, PostgreSQL, Next.js and Fastify. Nothing on the dashboard pretends these exist; the Integrations page marks the outside ones as **Planned**.

## Known security limitations

- The Trust Ledger is tamper-evident, not tamper-proof: someone controlling the whole server could rewrite it with its key. Regular exports kept elsewhere close the gap.
- The database file is not encrypted by Lucent Shield itself; it relies on the disk.
- Sessions live in memory: a restart signs everyone out (safe, but inconvenient).
- Bash Cloud's public key is fetched over HTTPS unless pinned with `LUCENT_BASHCLOUD_PUBLIC_KEY`; pinning is recommended in production.
- Lucent Shield trusts a signed Bash Cloud message that the person owns the app it names. A compromised Bash Cloud could therefore vouch for apps; it still cannot read other organisations' data.

## Test results

- Lucent Shield: **84 of 84** automated tests pass (`npm test`), including tenant isolation by changing ids, role escalation attempts, forged, expired, misdirected and replayed Bash Cloud messages, ledger tampering, trial abuse by re-creating an account, and the upgrade from JSON files.
- Detection benchmark: **104 of 104** planted issues found, **0** false alarms (`npm run bench`).
- Bash Cloud: **44 of 44** tests pass, including sign-on signatures and the event retry.
- Type check: clean.

## Deploying

1. Push both repositories (done).
2. Bash Cloud: add `BASHCLOUD_LUCENT_SHIELD_URL=<Lucent Shield address>`, redeploy.
3. Lucent Shield: add `LUCENT_BASHCLOUD_URL=<Bash Cloud address>` and `LUCENT_LEDGER_KEY=<long random secret>`; keep `TRUST_PROXY=1`, `LUCENT_ADMIN_EMAIL`, `LUCENT_ADMIN_PASSWORD`; redeploy. The data disk must stay mounted at `/data`.
4. The first start imports the old data into `lucent.db` and keeps the old files in `json-backup-<date>/`. Rollback: see the README.
5. Check: Lucent Shield → Integrations shows **Connected**; Trust Ledger → **Check integrity** shows **Intact**.
