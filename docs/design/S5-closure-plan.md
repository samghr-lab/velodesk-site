# S5 closure plan (2026-12-10) — short, executable
Rule: code readiness is separate from enabling production services. Passed evidence is not re-run without a new technical reason. Frozen: Decision Trees v10, /demo, the eight repairs, result-v3, old Agent. No merge, no deploy, no S6.

## A. Remaining items
| # | Item | Class | Owner of the work | Evidence required | What blocks it |
|---|---|---|---|---|---|
| 1 | W4-5 TPM (key in Platform Crypto Provider, `keyStorage=tpm`, not attested) | **Required to close S5** · needs YOU | You (VM with vTPM, Snapshot) | `evidence\w4-5-tpm` from `Run-Owner-Session.ps1` | Hosted runners have no TPM |
| 2 | W8-3 WDAC / AppLocker / EDR / domain: inventory + harmless probes | **Required to close S5** · needs YOU | You (same session; domain/EDR only if your pilot machine has them) | `evidence\w8-3-policy` (inventory.json + OBSERVED lines); verdict recorded by you (Passed / Failed / Blocked by policy) | Needs your machine/policy; a "Blocked by policy" is a valid result |
| 3 | `OWNER_CONFIRMED` decisions (table §B) | **Required to close S5** · needs YOU | You decide; I record in `docs/owner-decisions/fix-confirmations.json` and the constant | Signed-off record (decidedBy, decidedAt, scope) + guard test `S5-OC1..3` | No decision given yet |
| 4 | Accept residual risks R-14, R-15, R-16, R-17 (documented in the status doc, "Open risks") | **Required to close S5** · needs YOU | You | One line per risk: accepted / must fix | Owner acceptance |
| 5 | A verified dns repair on a non-hosted machine | Required to close S5 only if you do not accept the hosted W7-1c evidence (extended negative-cache, fake DNS) | You, optional | `Run-Phase4567.ps1` on the VM | Your decision on sufficiency |
| 6 | Real Authenticode certificate (signing path already proven with throwaway certs) | **Required before Production** · needs YOU | You provide cert / token | `Sign-VeloDesk.ps1 -Release -Thumbprint …` run + published thumbprint | The certificate |
| 7 | Production exec/release keys: generation, pinning, rotation | **Required before Production** · needs YOU | You (offline) | Pinned public keys in the deployment config; private keys never in repo | Your key ceremony |
| 8 | Platform deployment (real store, tenants, TLS) and activation of the reconcile trigger (`VD_RECONCILE_ENABLED=1`) | **Required before Production** | You + me after a deploy decision | Real-store multi-instance test, scheduled function calling `createReconcileTrigger(...).handle()` | No deployment exists (and none is allowed now) |
| 9 | R-16 real key attestation (today `keyStorage` is self-declared) | **Required before Production** | Me (design) + a TPM-equipped device | Attestation verifier + test on real TPM | Needs item 1 first |
| 10 | AI provider / DPA, Service Desk integration | **Required before Production** · needs YOU | You | Contract/DPA, integration decision | Business decisions |
| 11 | `package-lock.json` | **Required before Production** · 30-second owner step | You: `npm install --package-lock-only` then commit | Lockfile in repo | This session's network cannot reach the npm registry (tried) |
| 12 | Confirm audio/update/printer after real-Windows evidence | **Required before Production** | Me (tests on Windows) after your item-3 decision | Hosted-Windows test per fix, then your confirmation | Your decision; no test exists yet |
| 13 | Authenticode signing code path for the Device Agent family | DONE (AS-1..AS-8 on hosted Windows) | — | `s5-windows-authenticode` | — |
| 14 | Reconcile trigger adapter, off by default | DONE (T1..T6, simulated) | — | `tests/s5-reconcile-trigger.test.mjs` | — |
| 15 | Owner-confirmation guard, single owner session script | DONE | — | `S5-OC1..3`, `Run-Owner-Session.ps1` | — |
**Can I do anything else now without you?** Nothing that is not blocked by 1–11. The only code work that is safe and open is item 12 (Windows tests for audio/update/printer), which I will do ONLY if you confirm in §B that you want to pursue those fixes (otherwise it is wasted work).

## B. OWNER_CONFIRMED — decide all at once
Categories come from `SYSTEM_CLASS`; confirmation only makes a fix eligible. `automatic` additionally requires the company to opt in. `human` fixes never execute whatever you decide.
| Fix | Command (frozen) | Class | Risk | Windows evidence | Recommendation |
|---|---|---|---|---|---|
| dns | `ipconfig /flushdns` | automatic_eligible | low, reversible; worst case a brief re-resolution delay | Yes: W7-1b/1c/1d on hosted Windows; agent downgrades unverified success to `inconclusive` | **Confirm as `approved` (technician approval) now.** Allow `automatic` for a company only after your VM pilot (item 5) |
| audio | `Restart-Service Audiosrv -Force` | approved | low-medium: drops sound in a live call/meeting | None on Windows | **Defer** until a Windows test exists (item 12) |
| update | `Restart-Service wuauserv; bits` | approved | low; may interrupt a running update download | None on Windows | **Defer** (item 12) |
| printer | stop Spooler, delete `spool\PRINTERS\*`, start Spooler | approved | **medium, not reversible**: queued print jobs are destroyed | None on Windows | **Defer; confirm last**, and only with a technician approval and a user-facing warning |
| network | release/renew + `netsh winsock reset` | human | **high**: can cut the device off, not reversible | n/a | **Do not confirm** (no effect: never executed by the platform) |
| sfc | `sfc /scannow` | human | low but 10–20 min; needs timeout/progress review | n/a | **Do not confirm** |
| slow | delete the user's TEMP | human | medium, not reversible; user context | n/a | **Do not confirm** |
| explorer | `Stop-Process explorer` | human | low; needs the signed-in user's session (the agent runs as SYSTEM) | n/a | **Do not confirm** |
Reply with one line, e.g.: `dns: approved; audio: defer; update: defer; printer: defer; others: no` — I will record it and apply it.

## C. One owner session (items 1, 2, optionally the signed-copy probe)
1. Snapshot the VM. 2. Elevated Windows PowerShell 5.1, Node 22 installed, repo checked out.
3. `.\tools\win-vm-test\Run-Owner-Session.ps1 -Repo C:\velodesk-site -Work C:\vdtest -SnapshotTaken`  (optional: `-SignedAgentPath` of a copy signed by `Sign-VeloDesk.ps1`).
4. Send `C:\vdtest\evidence\SUMMARY.txt`. Domain/EDR: run the same script on your pilot machine that has them. Nothing is installed or exempted; throwaway keys are deleted.
