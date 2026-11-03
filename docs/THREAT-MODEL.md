# Lucent Shield threat model

Version 0.24. What could go wrong with Lucent Shield itself, what protects against it today, and what is still open.

## Assets worth protecting

Customer findings (they describe how to attack a customer), the authorization trail and Trust Ledger (legal evidence), accounts and sessions, the ledger signing key, Bash Cloud's trust in Lucent Shield and the reverse.

## Threats

| # | Threat | Protection today | Still open |
|---|---|---|---|
| 1 | **Stolen password** | Two-step login compulsory for every account; lockout after 8 failures per address for 15 minutes; scrypt hashes | Device and new-location alerts |
| 2 | **Session theft** | HttpOnly, SameSite=Lax, Secure cookies; 24-hour sessions; logout ends the session server-side; strict CSP blocks injected scripts | Session list and "sign out everywhere" |
| 3 | **Cross-site request forgery** | Origin/Referer must be Lucent Shield on every change, on top of SameSite | |
| 4 | **Tenant isolation failure** (reading another organisation's data by changing an id) | Every store query that reads organisation data takes the organisation id; another organisation's asset answers 404; covered by tests | Move findings to their own table with the same rule |
| 5 | **Privilege escalation inside an organisation** | Roles checked on the server for every route; nobody grants a role above their own; nobody changes their own role; the last owner cannot be removed; tested | Approval for owner changes (two people) |
| 6 | **Scanning someone else's site** (using Lucent Shield as an attack tool) | Ownership proof required (DNS, file, team review, or Bash Cloud signature); per-scan permission recorded; read-only checks; private and internal addresses refused | Rate limits per target across organisations |
| 7 | **Forged Bash Cloud sign-on or deployment events** | Ed25519 signatures checked against Bash Cloud's public key; audience, type and expiry checked (5 minutes for sign-on, 10 for events); each message id used once; forged and replayed messages are refused and logged | Pin the key in production with `LUCENT_BASHCLOUD_PUBLIC_KEY` (otherwise it is fetched over HTTPS from Bash Cloud) |
| 8 | **Account takeover through Bash Cloud** (someone with a Bash Cloud account using a victim's email) | Bash Cloud must vouch that the email is verified; an existing Lucent Shield account is never linked by email alone: its owner must log in with its own password first | |
| 9 | **Compromised Bash Cloud** | Lucent Shield trusts it only for: who the person is, and that they own the apps it names. It cannot read other organisations or run scans outside those apps | Per-app restricted agent credentials (planned) |
| 10 | **Audit log tampering** | Database triggers refuse edits and deletes; SHA-256 hash chain; HMAC-signed checkpoints with a key outside the database; integrity check in the app; exports | Someone with the whole server (database and key) can rewrite it: export regularly to storage they cannot reach; set `LUCENT_LEDGER_KEY` as a secret instead of the key file |
| 11 | **Malicious content in scan targets** (a site returning hostile HTML or huge bodies) | Responses are read as data, size-limited, never executed; reports are served with a CSP that blocks scripts | |
| 12 | **Supply-chain compromise** | One runtime dependency (`tsx`), pinned; no build pipeline; Lucent Shield scans its own code | Signed releases, dependency review in CI |
| 13 | **Denial of service** | Rate limits on sign-up, sign-in, two-step changes, single sign-on and events; one scan per asset at a time; plan limits | Global request limits; scan queue with fair sharing |
| 13b | **Malicious telemetry** (attack paths or error messages crafted to inject into the dashboard, or floods of events) | Detective keeps only known fields per signal type, clipped to fixed sizes and counts; values are shown as text, never markup; events are signed and rate-limited; the same event id is applied once | Per-organisation signal quotas |
| 14 | **AI prompt injection** | Not applicable yet: Detective uses fixed rules, no AI | Must be designed in before any AI explanations are added (treat all telemetry as untrusted, no AI-initiated actions) |
| 15 | **Unauthorised remediation** | Every repair goes through the policy: risk level, approvals by role, the proposer cannot approve high or critical repairs, two approvers and a recovery plan for critical assets, emergency switches per organisation and installation (checked again right before running). Requests to Bash Cloud are signed by Lucent Shield (Ed25519), valid 5 minutes, single use; Bash Cloud refuses them unless the owner allowed repairs, and only on that owner's apps; the owner is emailed each time. One repair per app at a time, at most two attempts, and a failure never triggers another repair | Testing fixes in a sandbox first (Virtual Lab) |
| 15b | **Stolen Lucent Shield signing key** | The key file is readable by the server only, or comes from `LUCENT_SIGNING_KEY`; Bash Cloud still requires the owner's permission and limits actions to six reversible-or-recoverable ones | Pin the key in Bash Cloud with `BASHCLOUD_LUCENT_PUBLIC_KEY`; key rotation |
| 15c | **Misleading compliance evidence** (a customer showing an auditor a status the records do not support) | Statuses come only from the organisation's own records; a person can never mark an evidence-based control as met, only add a statement where the control asks for one; statements need an owner or admin, carry their name and expire; every statement, withdrawal and export is in the Trust Ledger; exports carry the ledger head so their date can be checked; the word "compliant" is never used, and a test checks it | A signed export (Lucent Shield key) so an auditor can check a copy was not edited |
| 16 | **Data loss** | Data on a persistent disk; SQLite WAL mode; the old JSON files are kept after import | Scheduled backups of `lucent.db` with restore tests |
