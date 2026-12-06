# S5 — Device Agent: status and gaps

**S5 is NOT production-ready.** Nothing below was run on a real Windows machine, a real platform deployment, a real scheduler or a real TLS endpoint. Passing local tests is not security or production readiness.

## A. Implemented and tested LOCALLY (Node on Linux; memory store; fake clock; real authority/approval/run-start/order/core code)
- approve → `orders.enqueue`; device result → `core.applyOutcome`; `core.reconcile` (hook failure, expired/unclaimed/no-result orders, interrupted enqueue); one order per report, one live order per device+fix (`s5-integration` J1–J10).
- **Reconcile scheduler** (`lib/platform/reconcile-scheduler.mjs`, `s5-scheduler` R1–R4, J10): per-company isolation (own try/catch, own lease, own state), no overlap (CAS lease with expiry/takeover across instances; in-process re-entrancy guard), strict audit `reconcile_started` / `reconcile_finished` per company per run (flat scalar fields: ok, error, applied, requeued, failedItems, durationMs), fail closed when the audit sink is down (company skipped, not reconciled), per-run timeout that frees the lease, exponential back-off per company, bad tenant ids skipped.
  *Not provided:* the TRIGGER. Something must call `runOnce()` periodically (platform cron / scheduled function / external timer). `start()` is an in-process timer for a single instance only. Multiple triggers are safe (leases + idempotent reconcile). No such trigger is deployed.
- keyStorage is SELF-DECLARED; records carry `keyStorageAttested:false`; no code decides on it (`s5-keystorage` K1–K2).

## B. Agent / installer LOGIC tested under PowerShell 7 on LINUX (not Windows)
- Signed exec-request, release, config and device-auth verdicts agree between Node and PowerShell (`s5-agent-interop` I1–I5).
- **Enrolment token channel:** never a command-line argument. Installer takes a `SecureString` (or hidden prompt), writes `enroll.token` into the locked data directory, the Agent reads and WIPES it (zero-overwrite + delete) before any network call (a bad token is wiped too; file+parameter together is refused), the installer wipes again in `finally` and on failure, and fails loudly if the file cannot be removed (I11; static N7).
- **Update safety:** size/hash/on-disk re-hash/syntax check/version-in-file == signed version; floor raised BEFORE the swap (a tried version is never retried); `File.Replace` keeps `.prev`; health check of the new file (child self-test must report the new version); failure restores the previous file and re-verifies its hash; crash-loop gate rolls back after 3 starts without a completed platform round trip; single-instance lock shared by run-once and update (I6, I8–I10).
- Installer pure logic: safe-path rules, ACL rule (only SYSTEM/Administrators/TrustedInstaller, SYSTEM present, inheritance removed, trusted owner), version policy (no downgrade, never below the machine's floor), plan content (two SYSTEM tasks, no overlap, 10 min limit, no Bypass, no secrets) (`s5-installer` N1–N8). Order of operations is asserted statically on the script text.

## C. Needs REAL Windows verification (never executed)
- `icacls` (setowner / inheritance / grant / `/T`), `Get-Acl` read-back, reparse-point checks, behaviour on a pre-existing directory with foreign owner/ACEs.
- `Register-ScheduledTask` / SYSTEM runs / `IgnoreNew` / 1-minute repetition / daily update task; the one-shot enrolment task as SYSTEM; key creation in the SYSTEM key store (CNG, `-Tpm` with Platform Crypto Provider).
- `File.Replace` and `File.Copy` over a script that is running; antivirus/EDR interference; the child-process health check on Windows PowerShell 5.1.
- Restore point, service guard, admin check, measurement steps, real fixes (`ipconfig` etc.), TLS to the real endpoint, clock skew handling.
- Windows PowerShell 5.1 parsing of the whole agent (only pwsh 7 was used).
- Rollback of a FAILED INSTALL (backup/restore in the installer) is untested even on Linux: it is Windows-only code.

## D. Remaining risks / owner actions
- `OWNER_CONFIRMED` is empty: nothing can run until the owner confirms each fix individually. No automatic repair is enabled. No production key exists: the platform exec key and release key must be generated and pinned by the owner (installer takes the config + its SHA-256; the config is the root of trust).
- The enrolment token exists as plaintext (a) in the installer process memory and (b) in `enroll.token` for the short time between install and the SYSTEM enrolment task, readable by local administrators/SYSTEM only. A malicious local administrator can read it; the token is single-use and short-lived on the server side.
- The agent file is NOT Authenticode-signed; trust rests on the pinned-key signed release and the owner's SHA-256.
- keyStorage `tpm` is a claim without attestation: a device key is not proven to be hardware-protected.
- The platform exec key is the root of trust for approvals; its compromise allows forged execution requests (within the Agent's local allowlist: only dns/audio/update/printer, automatic only dns).
- No staged rollout / kill switch per version beyond the version floor; no external audit checkpoint or rollback detection (S6 — not started).
- AI gateway case state lives in memory and is not told the execution outcome.
- Download size of updates is bounded by the signed manifest (≤ 2 MB) but the HTTP client has no separate response-size cap.
