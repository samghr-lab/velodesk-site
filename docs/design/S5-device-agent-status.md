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
- Measurement probes inherited from the old Agent core (`msftconnecttest`, `cloudflare trace`, 6 s timeout, boolean use) still use `Invoke-WebRequest` without a body cap; they are part of the byte-for-byte shared core and cannot be changed without modifying the old Agent. Platform calls are all bounded.

## E. Final security review of bdfef54 — changes made (this commit)
Findings in the reviewed code and what was done:
1. **HTTP response size (was open):** all platform calls now use `Send-VdHttp`: chunked read aborted at a per-call cap (64 KiB API, 2.9 MB download = base64 of the 2 MiB release limit + envelope), overall deadline, no redirects, no automatic decompression and a `Content-Encoding` response refused, request body capped at 64 KiB, strict UTF-8. Non-2xx bodies are capped too. Tested against a local Node server through pwsh 7 (`s5-agent-http` H5–H7, including a mutation check that removing the cap makes H5 fail). Not tested on .NET Framework/PS 5.1 or over TLS (plan phases 1 and 5).
2. **Crash-loop gate was ineffective (bug):** `-Mode self-test` cleared `update-pending-health.txt`, and the update's own health check runs self-test, so the marker was gone before any real cycle. Now only a completed platform round trip clears it; static test H7 forbids self-test from touching it.
3. **Plain enrolment-token parameter on the Agent** (command-line leak path) removed: the token can only come from the protected `enroll.token`.
4. **Installer install-path rule was too weak:** `C:\Tools\...` passed, but a standard user usually can create/delete entries in the parent and could swap the directory. Paths must now be strictly inside Program Files / Program Files (x86) / ProgramData (N1).
5. **Installer failure path removed tasks of a previous working install:** now only tasks created by the failing run are removed (N9).
6. **Task repetition without duration** is rejected by Windows PowerShell 5.1 in some builds: explicit 3650-day duration added (N9; unverified on Windows).
7. **Scheduler:** a timed-out `reconcile` cannot be cancelled and may still be running; its lease was released (overlap possible). Now the lease is kept until it expires (leaseMs 5 min > runTimeoutMs 4 min) (R3). Residual: a reconcile that outlives the lease can overlap the next run; it is idempotent (outcome apply is CAS + `markApplied`), so the effect is duplicate work, not duplicate repairs.
8. Reviewed and unchanged: lease CAS/takeover, per-company isolation, strict audit before/after each run, fail-closed on audit failure (skip), back-off; trust boundaries: the Agent trusts only pinned exec/release keys from the ACL-locked config, verifies device/company/run/expiry itself, applies its own allowlist (dns/audio/update/printer; automatic only dns) and never executes text from the platform.

## F. Authenticode — decision
- **Is not a trust mechanism here.** Release integrity and authenticity come from the pinned release key (P-256 signature over hash+size+version) plus the owner's SHA-256 at install. Authenticode adds nothing to that chain and does not replace it.
- **Required BEFORE PRODUCTION / managed devices**, and before any pilot on a machine where AllSigned policy (GPO) or App Control/WDAC script enforcement is active. Per Microsoft's App Control documentation, scripts the policy does not approve are blocked or run in ConstrainedLanguage mode, which limits `New-Object` to allowed types and blocks method calls on unapproved types — the Agent's `ECDsa`/CNG/HTTP code would not run. EDR reputation is a second reason.
- **NOT required for the first lab pilot** on a disposable Windows 11 VM where W2-1/W2-2 of the test plan pass (no GPO policy, FullLanguage), because the installer/tasks use `-ExecutionPolicy RemoteSigned` on a locally written file (no Mark-of-the-Web).
- Consequences when signing: hash/manifest are computed on the signed bytes; the update path does not verify Authenticode itself (if a device enforces AllSigned and a release is unsigned, the health check fails and the update rolls back, which is the desired outcome). The execution-policy precedence/default claims are from general knowledge and from the Microsoft App Control page; `about_execution_policies` could not be fetched during this review, so test W2-1 reads the real policy on the machine instead of assuming.
- Open: no code-signing certificate exists; choosing a CA/HSM-backed signing process is an owner decision.

## G. What can be tested where
| Area | Linux (pwsh 7 / Node) — done | Windows 11 + PS 5.1 — required |
|---|---|---|
| Signature/policy/config/release verdicts, Node↔PS agreement | yes (I1–I5) | re-run unchanged with `VELODESK_PS_EXE` (plan phase 1) |
| Update swap, rollback, health gate, lock, token wipe, HTTP caps | logic with `File.Replace` on ext4 | NTFS semantics, running-file replace, AV/EDR, .NET Framework HTTP stack |
| Installer path/ACL/version rules | pure functions | `icacls`, owner, inheritance, reparse points, real ACL read-back |
| Scheduler / orders / core integration | yes (memory store, fake clock) | n/a (server side); needs real store (Blobs) and a real trigger in S8/S9 |
| Task Scheduler, SYSTEM context, CNG/TPM, restore point, services, admin, real fixes, TLS | no | yes (plan phases 3–7) |


## H. Windows evidence and S5 closure evaluation (2026-12-08)

Evidence level: hosted `windows-2025` (and, before the CI policy fix, `windows-11-arm`) runners, throwaway TEST keys and certificates, in-memory TLS test platform. **Not** an owner VM, no snapshot, no TPM, no managed-fleet policy. Details and per-test evidence: `S5-windows11-test-plan.md` §11–§12.

| Area | Status |
|---|---|
| Installer, ACL tree, owner, tasks, rollback, uninstall, junction refusal, standard-user denial | Verified on a real Windows host (phases 1–3, 17/17) after fixing two real defects (empty DACL after inheritance removal; backup-dir ACL) |
| Token channel / SYSTEM key / TLS refusal / HTTP bounds | Verified on a real Windows host (W4-1,2,4, W5-1..3); TPM not tested |
| Update, health gate, rollback, swap failure, tampering | Verified on a real Windows host (W6-1..6) with two caveats below |
| dns repair | Executed once under SYSTEM, result `inconclusive`, not closed; a verified-success repair is NOT demonstrated |
| Replay/tamper of orders | Verified (W7-3); wrong-device/expired not run end-to-end |

Open risks after this work (none removed by claiming): R-12 crash before the health gate is not rolled back (the gate sits in the script it protects; a tiny stable launcher or a gate at the very start of every mode would be needed; a bad release that breaks the top level can brick the agent until reinstalled); R-13 after a failed wipe the token file stays on disk (protected ACL, single-use, expiring; installer fails loudly); R-14 process-creation auditing was off, so event-log leakage was not measured; R-15 W6-5 interleaving weak; R-16 keyStorage remains self-declared; R-17 hosted runners differ from a managed fleet (GPO, EDR, WDAC/AllSigned, TPM, domain join); R-18 Authenticode decision unchanged (needed before managed/production); R-19 the config `deviceId` is only known after enrolment, so install needs a second config step (design gap found while building the harness).

Closure evaluation: **S5 is NOT closed as production-ready.** It is a reasonable candidate for a supervised pilot on an owner-controlled disposable Windows VM with snapshot, after the owner decides R-12/R-13/R-19 and runs W4-5 (TPM) and a verified dns repair there. Owner decisions still pending: per-fix `OWNER_CONFIRMED`, production key generation/pinning, scheduler trigger, Authenticode, AI provider/DPA, Service Desk, lockfile. S6 has not been started.

## I. R-12 / R-13 / R-19 hardening and re-evaluation (2026-12-09)

Design, threats, side effects, verification and rollback: `docs/design/S5-hardening-R12-R13-R19.md`. Evidence: `docs/design/S5-windows11-test-plan.md` §13 (hosted `windows-2025`, commit `175fb76`).

| Risk | Status | Basis |
|---|---|---|
| R-12 crash before the health gate | **Mitigated, verified on hosted Windows** | stable Launcher (installed only by the installer) runs the Agent as a child, parse-checks it and counts starts after an update; restores `.prev` by temp+Replace. Verified: crash after and before the gate, unparsable file, no `.prev` (fails closed; reinstall needs a package ≥ the downgrade floor). NOT covered: a faulty Launcher/PowerShell/OS, a broken `.prev`, misbehaviour that does not crash, a machine policy that blocks unsigned scripts |
| R-13 token remnant | **Mitigated, verified; no secure-erase claim** | the Agent never uses a token it cannot wipe (token never presented), the single-use/expiry rules stay, `revokeEnrollmentToken` kills an unused remnant, installer retries then `MoveFileEx` delete-at-reboot (bug found and fixed by the Windows run). NTFS delete/zero-overwrite is not a secure erase (MFT-resident data, journal, free clusters, VSS, SSD wear levelling): the guarantee is that the remnant is useless, not that the bytes are gone |
| R-19 second install | **Closed, verified** | `deviceId` no longer in the config; stored as `device-id.txt` after enrolment (SYSTEM-only ACL); authentication unchanged (P-256 signature + tenant/device checks); config id ≠ stored id → refused |
| 4688 limitation | Handled for this host | auditing + command-line capture enabled with a positive canary during the run, then restored; production fleets need the owner's audit policy/EDR |
| DNS repair verified as success | **NOT demonstrated** | W7-1c blocked by a design finding (measurement path blind to the client's negative cache); control W7-1b shows no false success |
| TPM (W4-5) | Blocked | needs owner VM/hardware (`Test-Tpm-Owner.ps1`) |
| WDAC / EDR / domain / GPO | Not tested (AllSigned and CLM emulated only) | needs an isolated environment |

Regression: `node --test tests/*.test.mjs` → 1037 tests, 1033 pass, **1 fail = M5-04 (unchanged baseline failure, not hidden or modified)**, 3 skipped (same three as the 1024 baseline; +13 new tests: S5-R12a–h, S5-R13a, S5-R19a–c, S5-D1 and the extended test-platform tests).

**Recommendation:** suitable for a SUPERVISED trial on a private, disposable Windows VM with a Snapshot (owner present, test platform or a non-production company, `dns` only, no real customer data), provided the owner first runs `Test-Tpm-Owner.ps1` if TPM storage matters. NOT production-ready. **Not enough evidence to close S5**: verified-success DNS repair, TPM, WDAC/EDR/domain, Authenticode, real platform/scheduler trigger, production keys and the per-fix `OWNER_CONFIRMED` decisions remain open.

## J. DNS measurement candidate (2026-12-09)
A candidate measurement through the application resolver path (`tools/dns-measure/`) is proven in ISOLATION on hosted Windows (D-1…D-8 Passed; healthy → inconclusive, fault seen before repair, recovery in 3 fresh processes with server-side re-query evidence, NXDOMAIN/outage/slow/unroutable → failed, unstable → inconclusive). It is NOT in any Agent; the shared core is byte-identical (pinned by `S5-DM4`). The proposed change and its impact are in `docs/design/S5-dns-measurement-proposal.md` and need owner approval. Limits: the negative entry lasts only ≈ 4 s on the tested host; getaddrinfo cannot separate NXDOMAIN from an outage; hosted runner + fake server only. **A verified-success DNS repair by the Agent is still not demonstrated and S5 is not closed.**

## K. DNS measurement merged (2026-12-10)
Shared core now measures DNS by old path + application path (`getaddrinfo`), keeps `observed_recovery` and `repair_verified` apart and downgrades unverified success to `inconclusive`. Result contract unchanged (no `dns_resolve_app`). Device agent rebuilt (`--check` OK). S5 remains OPEN: TPM (W4-5 Blocked), WDAC/EDR/domain (W8-3 Not Tested), Authenticode, production keys, OWNER_CONFIRMED, scheduler trigger, real VM with Snapshot. See proposal §8 and test plan §15.

## L. Completion pass (2026-12-10): what was done, what only the owner can do
| Item | Status | Evidence / what remains |
|---|---|---|
| Authenticode (signing path) | DONE for the code path; owner key still needed | `Sign-VeloDesk.ps1 -IncludeAgent` now signs COPIES of Endpoint Agent + Device Agent + Launcher + Installer (sources untouched). Hosted `windows-2025`, workflow `s5-windows-authenticode`, throwaway certificates: AS-1..AS-8 PASS (signed agent runs under AllSigned; unsigned, one-character-tampered and untrusted-publisher copies are refused). NOT proven: real CA chain/timestamp, hardware token, EDR/WDAC. Owner: provide the real certificate (`-Release -Thumbprint`), publish the thumbprint. |
| Scheduler trigger | Adapter DONE (off by default); real trigger needs the deployment | `lib/platform/reconcile-trigger.mjs` + `tests/s5-reconcile-trigger.test.mjs` (T1..T6, simulated): disabled unless `VD_RECONCILE_ENABLED=1` AND a platform provider is injected; contained errors; no double run. Deliberately NOT placed in `netlify/functions` (nothing is deployed). Remaining: the real platform deployment (store, tenant list, keys) and a scheduled function that calls `createReconcileTrigger({env, getScheduler}).handle()`. |
| OWNER_CONFIRMED | NOT changed: no owner decision was given | `docs/owner-decisions/fix-confirmations.json` (empty) + guard `tests/s5-owner-confirmation.test.mjs`: a fix may enter `OWNER_CONFIRMED` only with a complete owner record. Only `dns` has real-Windows evidence; audio/update/printer have none on Windows; network/sfc/slow/explorer are `human` and can never execute. |
| TPM (W4-5) | Tool ready, not run | `Test-Tpm-Owner.ps1`. Blocked: no TPM on hosted runners. |
| WDAC / AppLocker / EDR / domain (W8-3) | Tool ready, not run | `tools/win-vm-test/Test-Policy-Owner.ps1`: READ-ONLY inventory + harmless `self-test` probes (as-is, Bypass requested, signed copy); it never prints PASS, the owner records the verdict. |
| Real VM with Snapshot | Owner | Run the two owner scripts there. |
S5 is NOT closed.
