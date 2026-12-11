# S5 final closure review (2026-12-10)
**STATUS: CLOSED BY EXPLICIT OWNER DECISION (2026-12-10 23:50, Samer Gharbi) — with waived conditions, NOT production-ready.** See §0. The evidence review below (written before the decision) found the engineering state NOT CLOSED by the closure rules; it is kept unchanged.

## 0. Owner closure decision
The owner instructed: close S5, accepting it. Recorded as an owner risk acceptance, not as passed evidence:
- WAIVED by the owner (never executed, therefore NOT Passed): W4-5 TPM; W8-3 WDAC/AppLocker/EDR/domain; the owner-session script run on Windows; per-fix OWNER_CONFIRMED decisions; formal acceptance of R-14, R-16, R-17 (accepted by this decision).
- OWNER_CONFIRMED stays EMPTY: no per-fix decision was given, so nothing is enabled to execute (fail-closed, guard tests S5-OC1..3).
- Claude Security scan: requested, NOT run (the Workflow tool is unavailable in this session). No security-scan evidence exists for S5; the scan remains a recommended step before Production.
- "Production-ready" is NOT claimed and is not true: every item under 'Required before Production' in `S5-closure-plan.md` stays open (real Authenticode certificate, production keys, platform deployment and trigger activation, key attestation, AI provider/DPA, Service Desk, lockfile, Windows evidence for audio/update/printer, fleet audit/EDR). CI billing is also blocking hosted Windows runs.
- S5 is not reopened without a new proven defect or an explicit owner decision. S6 not started; no merge to main; no deploy.

Reason: the mandatory closure conditions below need the owner's machine or the owner's decisions, and none of that evidence exists yet. Nothing unexecuted is counted as passed. Classification of items is unchanged from `S5-closure-plan.md` (not re-classified by Claude).

## 1. Mandatory conditions still open (and the single action for each)
| Condition | Action | Evidence that closes it |
|---|---|---|
| W4-5 TPM | Run `Run-Owner-Session.ps1` once on your VM (Snapshot, elevated PS 5.1, Node 22) | `SUMMARY.txt` + `evidence\w4-5-tpm`: verdict Passed / Failed / Blocked |
| W8-3 WDAC/AppLocker/EDR/domain | Same session (same script); run it on your pilot machine if that is where domain/EDR exist | `evidence\w8-3-policy` + your verdict (a "Blocked by policy" result is valid and closes the item as tested) |
| OWNER_CONFIRMED | One line, see §3 | Record in `docs/owner-decisions/fix-confirmations.json` |
| R-14…R-17 | One word each (§2) | Your answer |
Optional (only if you do not accept the hosted W7-1c): a verified dns repair on your machine with `Run-Phase4567.ps1`.
When you send these, I do the final review once and issue CLOSED or NOT CLOSED.

## 2. R-14 … R-17 (one summary, one recommendation each)
| Risk | State and evidence | Recommendation |
|---|---|---|
| R-14 event-log leakage (4688) not measured | Measured on a hosted host: auditing + command-line capture enabled with a positive canary (20 events), token absent (H-R19, W4-1). Limit: no real EDR/SIEM or fleet audit policy | **Accept for S5.** Fleet audit policy/EDR = Production requirement |
| R-15 W6-5 interleaving weak | W6-5b Passed: 163 samples during a real swap, all parseable, 14 healthy claims, no rollback | **Closed by evidence.** Nothing to accept |
| R-16 `keyStorage` self-declared | Labelled `keyStorageAttested:false`; no code decides on it (K1–K2). Real hardware not tested until W4-5 | **Accept for S5** (it is labelled, not trusted). Attestation = Production requirement |
| R-17 hosted runners differ from a managed fleet | Covered by W8-3 on your machine (the owner session) | **Accept after W8-3 is recorded**, whatever its verdict; fleet rollout testing = Production |

## 3. OWNER_CONFIRMED (unchanged from the plan; answer in one line)
`dns` → **approved** (low risk, real-Windows evidence W7-1b/c/d; `automatic` only after your VM pilot). `audio`, `update` → defer (no Windows evidence). `printer` → defer (medium risk, deletes queued jobs, irreversible). `network`, `sfc`, `slow`, `explorer` → no (class `human`, never executed by the platform).
Example reply: `dns: approved; audio: defer; update: defer; printer: defer; others: no`.

## 4. What `Run-Owner-Session.ps1` does (proved, not assumed)
- Static proof (tests `S5-OS1..OS4`, 4/4 pass locally): no `Set-ExecutionPolicy`, no `Add/Set-MpPreference` (no AV/EDR exclusion), no service/registry/AppLocker/WDAC/firewall/bcdedit change, no installs, no outbound network; the ONLY deletion it performs is of its own throwaway folders (`pki`, `cfg`); it refuses (exit 2) without `-SnapshotTaken` (also run for real under pwsh on Linux: exits 2, creates nothing), without elevation, or outside Windows PowerShell 5.1; it never prints PASS for W8-3 and never says S5 is closed.
- Flow: TPM check → throwaway PKI + test config → `Test-Tpm-Owner.ps1` (BLOCKED, exit 3, if no ready TPM; otherwise creates and deletes one throwaway key in the Platform Crypto Provider) → `Test-Policy-Owner.ps1` (read-only inventory + three harmless `self-test` probes) → deletes throwaway material → `SUMMARY.txt`.
- NOT proven: it has never run on Windows. A hosted dry run was prepared (`s5-windows-owner-session-dryrun`) but GitHub refused to start any job: "recent account payments have failed or your spending limit needs to be increased" (account billing; every workflow failed in 2 s with zero steps, so this is NOT a code failure). The dry run is therefore **Not Tested**. A bug in the script could still surface on your machine; the cost is limited to a failed run (you have a Snapshot).

## 5. Already closed with evidence (not repeated)
Launcher/R-12, token remnant/R-13, single install/R-19, update/health gate/rollback (W6), token channel/TLS (W4/W5), replay/tamper (W7-3), wrong-device/expired (W7-3b), dns repair with independent before/after (W7-1c) and no false success (W7-1b/d), Authenticode signing path under AllSigned (AS-1..8), scheduler lease/isolation, reconcile trigger adapter. Local suite: 1063 tests, one known baseline failure (M5-04).
## 6. Not tested (limits)
TPM; WDAC/AppLocker/EDR/domain; real CA chain/timestamp/token for Authenticode; real platform deployment and scheduled trigger; VPN/split-DNS/DoH/IPv6 for dns; owner VM; the owner-session script on Windows.

## 7. Independent security review (2026-12-11) — NOT a Claude Security scan
Claude Security could not run (Workflow tool unavailable). Instead an independent read-only reviewer examined lib/platform, lib/integrity, agent/device, the endpoint agent and Sign-VeloDesk.ps1 by reading code only (no Windows run). Result: no signature bypass, replay, cross-tenant/device flaw, command injection, TLS override or token leak found.
| # | Finding | Severity | Action |
|---|---|---|---|
| 1 | Installer locked only the LEAF directory: a parent created by a standard user (e.g. `C:\ProgramData\VeloDesk`) could be used to rename the locked directory away and plant a config with attacker keys (local escalation to SYSTEM, conditional on a pre-planted parent). | Medium | **FIXED in code**: `Assert-VdParentsTrusted` (owner must be SYSTEM/Administrators/TrustedInstaller, no foreign write-class ACE, no reparse point, missing parents created and locked) runs before any leaf is locked; tests `S5-PC1..3` pass locally (pure functions). The real ACL walk is NOT tested on Windows (CI is blocked by billing) → verify on the owner machine. |
| 2 | Signed releases carry no expiry/"latest" counter: a compromised platform could replay an older genuine signed release. | Low | Not changed (needs a manifest/contract design change; outside S5). Production requirement: signed minimum-version counter or `expiresAt`. |
| 3 | Platform outage ≥4 min after an update triggers rollback to the previous agent and the floor then refuses re-applying that release. | Low | Not changed (changes the tested health-gate behaviour). Production requirement: count only runs that reached the platform. |
Below the bar (noted): enroll body has no explicit size cap (rate limited, platform caps requests); nonce purge has no caller; login error codes allow tenant-ID enumeration; cancelling a claimed order does not recall a delivered request (valid ≤15 min).
Security statement: this is a code-reading review, not a certificate. A real Claude Security scan, dependency scanning and a Windows run of the fixed installer remain recommended before Production.

## 8. Free scanners (2026-12-11), run in the Claude session
| Tool | Result |
|---|---|
| detect-secrets (used instead of gitleaks) | 116 candidates in 35 files, all triaged as false positives: SHA-256 values (MANIFEST.json, logs), variable names (`password` in login/register/reset code), UI strings, a `-----BEGIN PRIVATE KEY-----` header-only placeholder in a test harness and in `tests/key-acl.test.mjs`, a test-only dummy PFX password. No private key body, no `.pem/.pfx/.key/.env` file tracked. Limit: pattern/entropy scan of the CURRENT tree, not of git history. |
| Semgrep | NOT RUN: it downloads its rules from semgrep.dev, which this session's network blocks. |
| gitleaks | NOT RUN: its release download from GitHub is blocked here (403). |
| npm audit | NOT RUN: it needs a lockfile (none in the repo) and the npm registry, unreachable here. Only one runtime dependency exists (`@netlify/blobs ^8.1.0`). |
Owner actions (free, unaffected by the Actions billing problem): enable Dependabot alerts and Secret scanning + push protection in the repository's Security settings; run `npm install --package-lock-only` and commit the lockfile; run Semgrep (`semgrep scan --config p/javascript`) and gitleaks (`gitleaks detect`) on your own machine or any network that allows their downloads.
