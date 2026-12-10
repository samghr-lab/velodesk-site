# S5 — Windows 11 test plan (Device Agent, installer, scheduler-facing behaviour)

Purpose: close the gaps listed in `S5-device-agent-status.md` §C with EVIDENCE from a real Windows 11 machine. Nothing here has been run. Record every result in `S5-windows11-results-<date>.md` (template at the end); a step counts as passed only with the captured evidence named in the step.

## 0. Rules and scope
- Use a **disposable Windows 11 VM with a clean snapshot** (revert between phases). Record `winver` build, edition, `$PSVersionTable`, Defender/EDR state, `Get-ExecutionPolicy -List`.
- Use **throwaway TEST keys only**, generated on the VM for this test (e.g. with `node -e` + `newDeviceKey()` from `lib/integrity/signed-result.mjs`), never production keys; delete them after.
- `OWNER_CONFIRMED` stays empty: no real repair is executed in phases 1–6. Real repair steps (phase 7) are allowed only on the VM and only with the owner's written confirmation of that specific fix (`dns` first).
- Two accounts: a local **Administrator** and a **standard user** (non-admin) for the negative tests.
- Never disable Defender/TLS validation to make a test pass; if a step fails because of EDR/Defender, record it as a failure with the detection name.

## 1. Phase 1 — the existing test suite against the REAL host (Windows PowerShell 5.1)
Run in an elevated or normal prompt in the repo checkout (Node 22):
`set VELODESK_PS_EXE=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` then `node --test tests/s5-agent-interop.test.mjs tests/s5-installer.test.mjs tests/s5-agent-http.test.mjs`
- **Pass:** 0 failed, 0 skipped (23 tests: I1–I11, N1–N9, H5–H7). **Fail:** any failure/skip. Capture the TAP output.
- Interpretation: proves the pure logic (signatures P-256/P1363, policy, update/rollback with `File.Replace`, lock, token wipe, HTTP caps, ACL/path/version rules) on .NET Framework + PS 5.1. Does NOT prove icacls/Task Scheduler/SYSTEM/CNG.
- Also run `node --test` for the whole suite; expected: only the known baseline M5-04 failing.

## 2. Phase 2 — policy and signing prerequisites (decide what is possible on the pilot machine)
| ID | Step | Pass | Fail |
|---|---|---|---|
| W2-1 | `Get-ExecutionPolicy -List` | no `MachinePolicy`/`UserPolicy` set to AllSigned/Restricted (or note it) | a GPO policy overrides `-ExecutionPolicy RemoteSigned` → agent cannot run unsigned |
| W2-2 | `powershell -NoProfile -Command '$ExecutionContext.SessionState.LanguageMode'` and, with the agent file in place, `-File ...\VeloDesk-DeviceAgent.ps1 -Mode self-test` | `FullLanguage`, self-test exit 0 | `ConstrainedLanguage` / blocked (App Control/AppLocker) → signing + policy approval needed (see Authenticode decision) |
| W2-3 | Windows Security / EDR event log after copying the agent and running it | no detection | detection/quarantine (record name) |

## 3. Phase 3 — installer (elevated), no platform needed
Prepare: a test config `agent.json` (https URL of a non-existent host, test deviceId, **test** public keys) + SHA-256 of agent and config.
| ID | Step | Pass (evidence) | Fail |
|---|---|---|---|
| W3-1 | `Install-VeloDeskDeviceAgent.ps1 -Action plan` | JSON plan; dirs under Program Files/ProgramData | refuses or wrong paths |
| W3-2 | Non-elevated `-Action install ...` | prints `refused: run from an elevated session`, nothing written (`dir` shows no new folders) | anything written |
| W3-3 | `-InstallDir C:\Tools\VeloDesk` and `-InstallDir C:\Users\<u>\x` | `refused: ...` both | accepted |
| W3-4 | install with wrong `-ExpectedSha256`, then wrong `-ExpectedConfigSha256` | refused; no files, no tasks | files or tasks created |
| W3-5 | correct install | `installed`; `icacls <installdir>` and `<datadir>` show ONLY `SYSTEM:(OI)(CI)(F)` and `BUILTIN\Administrators:(OI)(CI)(F)`, no inherited ACEs; `(Get-Acl).Owner` = Administrators; `Get-ScheduledTask 'VeloDesk Device Agent*'` shows 2 tasks, principal `SYSTEM`, RunLevel Highest, repetition 1 min with explicit duration, `MultipleInstances=IgnoreNew`, ExecutionTimeLimit 10 min | any extra principal, wrong owner, missing/extra task |
| W3-6 | as the **standard user**: write/rename/delete a file in install and data dirs; rename the install dir; create a junction at the parent | all denied | any succeeds |
| W3-7 | pre-existing dir with a foreign owner/extra ACE/junction inside, then install | ACL repaired and verified, or install fails with rollback; never `installed` with a bad ACL | `installed` with leftover access |
| W3-8 | re-run install with an OLDER agent version, and with a version below `version-floor.txt` | `refused: downgrade_refused` / `below_version_floor` | installed |
| W3-9 | failed upgrade (config with an invalid key so self-test fails) over a working install | `install failed`, previous agent+config restored (hash equal to before), **previous tasks still registered**, `.install-backup` removed | previous install broken or tasks removed |
| W3-10 | `-Action uninstall` (without `-RemoveData`) | tasks gone; data dir and any device key kept; `-RemoveData` removes dirs | leftovers / old Endpoint Agent touched |
| W3-11 | wait 3–5 minutes after install | `agent.log` shows run-once cycles about once a minute; Task history shows no overlapping instances; platform unreachable is logged, no crash loop | missing runs, overlapping runs |
| W3-12 | start a second `-Mode run-once` while one holds the lock (hold with `Enter-VdLock` in another console) | second prints `busy`, exit 0 | two instances run |

## 4. Phase 4 — enrolment token and key (needs the test platform, see §9)
| ID | Step | Pass | Fail |
|---|---|---|---|
| W4-1 | install with `-PromptForToken` (hidden prompt); while the enrol task runs, capture `Get-CimInstance Win32_Process` command lines and `Get-ScheduledTask 'VeloDesk Device Agent Enroll' | % Actions` | the token string appears in NO command line, task definition, event log (4688 with command line auditing on), or `agent.log` | token visible anywhere |
| W4-2 | after install | `enroll.token` does not exist; `Get-ChildItem <datadir> -Force` has no token remnants; the Enroll task is gone | file or task left |
| W4-3 | make the wipe impossible (hold `enroll.token` open exclusively from another process during the enrol task) | install does NOT report `installed` silently: enrolment fails and the output carries the token-file warning (or the file is removed afterwards); record exactly what happens | silent success with the token left behind |
| W4-4 | key location: as SYSTEM (`psexec -s` or the enrol task) list CNG keys (`certutil -csp "Microsoft Software Key Storage Provider" -key`) | key `VeloDesk-Device-P256` in SYSTEM's store; the same key is used by the run-once task (signed request accepted by the platform) | key created under the admin account, or task cannot sign |
| W4-5 | `-Tpm` on a VM WITH vTPM / on hardware | key under "Microsoft Platform Crypto Provider"; the platform record shows `keyStorage=tpm`, `keyStorageAttested=false` | enrol fails silently with software fallback |

## 5. Phase 5 — TLS and HTTP bounds (real .NET Framework stack)
| ID | Step | Pass | Fail |
|---|---|---|---|
| W5-1 | point the agent at an https server with a SELF-SIGNED cert not in the machine store | agent refuses (`unreachable`), no data sent | agent connects (certificate validation bypassed) |
| W5-2 | same server, cert (test CA) installed in `LocalMachine\Root` | connects, signed requests accepted | refused |
| W5-3 | server returning: 66 KB body, endless chunked body, `Content-Encoding: gzip`, 302 redirect, slow-drip (>60 s) | each yields a non-OK result within the deadline; agent memory stays flat (Task Manager/`Get-Process` WS < 150 MB); no redirect followed | memory grows, hang, redirect followed |

## 6. Phase 6 — update and rollback on the real file system (run with the installed agent)
Build test releases signed with the TEST release key (versions N+1 good, N+2 healthy-self-test-fails, N+3 syntax error, N+4 hash mismatch, N+0 older).
| ID | Step | Pass | Fail |
|---|---|---|---|
| W6-1 | publish N+1 and run the `VeloDesk Device Agent Update` task | `update: installed`; script hash = manifest; `.prev` = old; `version-floor.txt` = N+1; `update-pending-health.txt` cleared after the next completed cycle | other result |
| W6-2 | N+2 (new file's self-test exits non-zero) | `health_check_failed_rolled_back`; script hash = N+1 hash; floor = N+2 (never retried) | wrong file left |
| W6-3 | N+3, N+4, N+0, unsigned manifest, wrong kid | refused, script untouched, floor not raised for refusals before the swap | script changed |
| W6-4 | N+5 whose run-once crashes at start but self-test passes | after 3 starts the next start restores `.prev` (`health_gate: rolled_back` in `agent.log`) | agent stays broken |
| W6-5 | while an update swap runs, start run-once repeatedly | run-once prints `busy` or runs the complete old/new file; never a partial file | parse error / partial script |
| W6-6 | AV/EDR holds the file open during swap (simulate with an open handle) | `swap_failed`, old agent intact | corrupted/missing agent |

## 7. Phase 7 — repair execution on the VM (only with the owner's per-fix confirmation)
`dns` only first; the test platform's `OWNER_CONFIRMED` for the fix set in the harness, not in the repository.
| ID | Step | Pass | Fail |
|---|---|---|---|
| W7-1 | automatic dns with company opt-in | signed order claimed; admin check, restore point attempted, `ipconfig /flushdns` run; DNS resolution measured before/after; signed v4 result accepted; report closed ONLY if verified | closed without verification |
| W7-2 | order for `network`/`sfc`/`slow`/`explorer` signed by the platform | Agent refuses locally (policy), result says refused, nothing executed | executed |
| W7-3 | replay the same order; tamper `fixId`; wrong device; expired | all refused (`run_already_seen`, `bad_signature`, ...) | executed twice |
| W7-4 | run as non-admin | refuses (admin required), honest non-success result, nothing executed | claims success |
| W7-5 | stop the service/kill the agent mid-run | next start reports the run as failed/unknown; never "success" | success claimed |

## 8. Authenticode decision (see status doc §E)
- **Not required for the first pilot** on a lab VM where W2-1/W2-2 pass (policy allows `RemoteSigned` from the command line, FullLanguage): trust rests on the pinned-key signed release + owner SHA-256, not on Authenticode.
- **Required before any managed-device pilot and before production** if W2-1 or W2-2 fail (AllSigned GPO, WDAC/App Control script enforcement → unsigned scripts blocked or Constrained Language, where the Agent's .NET crypto calls cannot run). Also needed for EDR reputation.
- If signed: the manifest `sha256`/`size` must be computed on the SIGNED file; re-run W6-1; W2-2 again with the signed file.

## 9. Prerequisites (BUILT 2026-12-08, see §12; this list is kept for history)
1. A **TLS test platform** for phases 4–7: an https server exposing `createDeviceApi` with a seeded company/device/approval, test keys, and a way to publish test releases. Not written. (Phases 1, 2, 3 (except W3-11 content), 6 via the local driver, and W5 against a plain Node server can run now.)
2. A small script to generate throwaway TEST keys + config + hashes on the VM (the tests already contain the code to do it in Node; a CLI wrapper is not written).
3. Result template below.

## Result template
`| ID | date | build | result (PASS/FAIL/BLOCKED) | evidence file | notes |`

## 10. Runner for phases 1–3 (prepared; NOT yet run on Windows)
On the VM (clean snapshot, Node 22, repo checkout, Windows PowerShell 5.1), generate the test material **on the VM** (`inputs.json` holds the VM's own paths):
```
node tools\win-vm-test\make-test-config.mjs C:\vdtest\cfg
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\win-vm-test\Run-Phase123.ps1 -Inputs C:\vdtest\cfg\inputs.json -Evidence C:\vdtest\ev-nonelevated      # from a NON-elevated prompt: runs W1, W2, W3-2
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\win-vm-test\Run-Phase123.ps1 -Inputs C:\vdtest\cfg\inputs.json -Evidence C:\vdtest\ev -StandardUser (Get-Credential) -WaitMinutes 4   # ELEVATED: W3-1, 3..12
```
Revert the snapshot between the two runs. Send back the two evidence folders (`results.md`, `results.json`, TAP, icacls/task dumps). A `FAIL` with `runner_error` may be a bug in the runner (it was only parse-checked on Linux): read the evidence before attributing it to the agent. W3-6 needs a second, standard local account; W3-11 needs the 4-minute wait.
The generated `TEST-ONLY-private-keys.json` holds throwaway test keys: delete the folder after the test.

## 11. Results of phases 1–3 on GitHub-hosted Windows runners (2026-12-07)

Workflow `s5-windows` (commit after `328452e`, run 47932361321): **17/17 steps PASS on both `windows-2025` (Windows Server 2025 x64) and `windows-11-arm` (Windows 11 ARM64)**: W1-1 (Node tests against Windows PowerShell 5.1), W2-1..3, W3-1..12 (including standard-user write/rename/delete denial, junction refusal with rollback, pre-existing Users:Modify repaired, downgrade/below-floor refusal, failed upgrade keeps agent+config+tasks, uninstall, lock busy, 4 minutes of scheduled cycles with no crash loop).

Real defects found by the runners and fixed (no test was weakened to pass them):
1. `.install-backup` (created after the ACL pass) inherited its ACL and failed the tree assertion → only the root must be protected; children inherit from the locked root.
2. `icacls /inheritance:r /T` before granting left pre-existing files with an **empty DACL** (even Administrators denied: re-install, uninstall and `Remove-Item` failed) → grant on the root first, remove inheritance on the root only, then `icacls /reset` every existing child (also drops stale explicit ACEs such as Users:Modify); uninstall takes ownership/reset first.
3. Runner bug: `@(a)+(b)` of two empty results produced a one-element null array (false ACL failure) — fixed in the runner.
4. Send-VdHttp on .NET Framework: an HTTP error response whose body exceeds the cap is **aborted fail-closed (status 0 / `network`)** instead of reported as `500/too_large` (evidence H8: ≤65536 B → 500 with text; ≥65537 B → 0/network). It is never read in full, so the bound holds; tests H5/H8 now state this explicitly. Over-cap streams are aborted and cleanup never throws.

Limits of this evidence: hosted runners, not an owner VM; no snapshot, no TPM, no Defender/AV policy of a managed fleet; elevated runner account; no TLS (phases 4–7 not run); `windows-2025` is Server, `windows-11-arm` is the only Windows 11 build. This does **not** make S5 production-ready.


## 12. Phases 4–7 on a hosted Windows runner with the TLS test platform (2026-12-08)

Built: `tools/win-vm-test/test-platform.mjs` (HTTPS server running the REAL `createDeviceApi`; throwaway CA/server/self-signed certificates from `New-TestPki.ps1`; in-memory company; throwaway TEST keys from `make-test-config.mjs`; control port with a random secret; hostile-response modes; only `dns` confirmed **inside this harness**, repository `OWNER_CONFIRMED` unchanged), `Run-Phase4567.ps1`, workflow `s5-windows-p4567.yml`, Linux test `S5-P1`. Safety: refuses to start without `VELODESK_TEST_PLATFORM=1`, loopback only, refuses a key directory that is not the TEST-ONLY one, nothing persisted, no production key or customer data. Runs: windows-2025 (Server 2025 x64) and, in the runs before the CI policy check caught it, also windows-11-arm (Windows 11 ARM64): last full run 47993192289, 15/15 executed steps PASS on both; the workflows are now `windows-2025` only (owner CI policy).

| ID | Result | Evidence (this host only) |
|---|---|---|
| W5-1 | PASS | self-signed cert not in any store: agent refuses, exit 1, API requests = 0 (tcp=1; the TLS session never reached the API). The enrol token file is consumed before the network by design |
| W5-2 | PASS | test CA in `LocalMachine\Root`: enrolment over TLS works, deviceId returned |
| W5-3 | PASS | 66 KB body, endless chunked stream, `Content-Encoding: gzip`, 302 (canary hit count 0), slow-drip: none installed anything; each finished (drip 63.5 s = the 60 s deadline); peak working set 122–129 MB for every mode, i.e. flat (the PowerShell baseline is ~122 MB, threshold 150 MB) |
| W4-3 | PASS (with a residual) | token file held open exclusively: install FAILED loudly with the token-file warning (no silent success). **The token file remained on disk** (ACL: SYSTEM/Administrators only; single-use, expiring token) until the harness removed it |
| W4-1 | PASS | 5,368 sampled process command lines (every 120 ms), task XML, all files of both directories, installer output, Security/PowerShell event logs: token found nowhere. The sampler first caught THE HARNESS putting the token on its own launcher command line; the harness now passes it through an environment variable. Process-creation auditing (4688) was NOT enabled on the runner, so the event-log leg is weak |
| W4-2 | PASS | no `enroll.token`, no Enroll task, device enrolled |
| W4-4 | PASS | key `VeloDesk-Device-P256` in the SYSTEM account's Software KSP store, absent from the admin store; the SYSTEM run-once task obtained an authenticated 200 claim |
| W4-5 | BLOCKED | no TPM/vTPM on the runner (`Get-Tpm` present=False): `-Tpm`, Platform Crypto Provider and `keyStorage=tpm` NOT tested |
| W6-1 | PASS | v2 installed: hash = manifest, `.prev` = old file, floor = 2, health marker present until a completed platform round trip, then cleared |
| W6-2 | PASS | self-test-failing v3: `health_check_failed_rolled_back`, file unchanged, floor = 3 |
| W6-3 | PASS | `syntax_error`, `hash_mismatch` (tampered download), `bad_signature` (tampered manifest): script untouched, floor not raised by refusals |
| W6-4 | PASS | v7 that crashes inside the cycle: installed, then rolled back by the crash-loop gate (`health gate: rolled_back`). **Finding:** a crash BEFORE the gate (top-level code, or before `Invoke-VdCycle`) is NOT rolled back: the first harness version of this step crashed at the first statement of the run-once branch and 8 consecutive runs stayed broken. The gate lives in the same script it protects |
| W6-5 | PASS (weak) | 24 run-once calls during a swap: only `busy` / `claim_failed` / gate outputs, the file always parseable. The admin-run calls cannot authenticate (SYSTEM key), they count as starts without health proof, and the gate rolled back to the previous file; the interleaving of a real swap with a healthy run-once was therefore NOT exercised thoroughly |
| W6-6 | PASS | handle held open during the swap: `swap_failed`, old file intact |
| W7-1 | PASS (as defined) / dns fix NOT proven | signed automatic dns order claimed by the SYSTEM task, executed once, signed result accepted; the agent's status was `inconclusive` and the platform verdict `escalate` (NOT closed): the runner could not verify the repair, so "closed only if verified" held, but a DNS repair that VERIFIED as success was not demonstrated |
| W7-3 | PASS | replayed order → `run_already_seen`; tampered fixId → `bad_signature`; run-start count unchanged. Wrong-device and expired orders were NOT run end-to-end (covered by Linux/PS driver tests only) |
| W7-2, W7-4, W7-5 | NOT_RUN | the platform never signs human-category fixes and the harness does not confirm them (agent policy is covered by tests I1–I11 on PowerShell 5.1); non-admin run needs a standard-user device key; a kill mid-run cannot be timed with a sub-second dns flush |

Real defects/gaps this found: (1) allow-list entry is single-use (harness issue, fixed by a fresh platform); (2) crash-before-gate is unprotected (open risk R-12 in the status doc); (3) token file remains after a failed wipe (open risk R-13); (4) the harness itself leaked the token on a command line (harness fixed). Not covered anywhere on Windows: TPM, Authenticode/AllSigned/WDAC hosts, EDR/AV interference on a managed fleet, real DNS fault repair with verification, domain-joined devices, Windows 11 x64 client.

## 13. Hardening run (R-12, R-13, R-19) and missing evidence — hosted `windows-2025`, 2026-12-09

Commit `175fb76` on `ci/windows-first-run`; workflow `s5-windows-p4567` (job log), runner `tools/win-vm-test/Run-Hardening.ps1` (second step of the job), old runner `Run-Phase4567.ps1` re-run unchanged in its checks (only the config no longer pins a placeholder `deviceId`, see R-19) → **FAIL=0** for both. Throwaway keys/PKI only, in-memory platform, hosted runner: NOT an owner VM, no TPM, no snapshot, not domain-joined. CI success is not a security certificate.

Classification: **Passed / Failed / Blocked / Not Tested**. Earlier runs of this segment failed for real reasons that were fixed in code or in a wrong harness expectation (no test was relaxed to pass): `MoveFileEx` got an empty string instead of NULL (delete-at-reboot was never registered; fixed in the installer), the old runner pinned a placeholder device id that R-19 now (correctly) refuses, a reinstall with the shipped v1 package is refused by the downgrade floor (kept; recovery needs a package ≥ floor), my R-13 expectation ignored that the Agent refuses to use a token it cannot wipe.

| ID | Class | Evidence (hosted windows-2025) |
|---|---|---|
| H-R19 | Passed | ONE install, config without `deviceId`: `device-id.txt` = platform id; SYSTEM task authenticated claim 200 as that id; both tasks run the Launcher; no write ACL for Users; **4688 auditing proven live by a positive canary** (20 events) and the token is in none |
| H-R19b | Passed | config pinning another id → `device id refused: device_id_mismatch`; malformed state → `bad_device_state`; 0 requests sent in both |
| H-R12a | Passed | v2 installed through the Launcher-run update task; marker cleared by a healthy cycle |
| H-R12b | Passed | crash in the run-once path: Launcher restored v2 after 4 task runs, no manual reinstall (`launcher: rolled_back (crash_loop)`), floor raised |
| H-R12c | Passed | crash BEFORE the Agent health gate (first statements, run-once only, self-test passes): restored by the Launcher, no new `health gate` line from the Agent |
| H-R12d | Passed | unparsable agent file + `.prev`: restored at next start, authenticated claim afterwards |
| H-R12e | Passed | no `.prev`: fails closed (`no_previous`, task rc=1, 0 platform requests); the shipped v1 package is REFUSED by the floor; installer with a package ≥ floor recovers without a token |
| H-R13a | Passed | token file locked 100 s: Agent refuses to use it (enrolled=0 — the token never left the machine), install fails loudly (exit 1), `PendingFileRenameOperations` registered (then restored), remnant revoked, then refused |
| H-R13b | Passed | token file locked ~3 s: Agent still refuses (no retry by design), installer cleanup wipes after release, install fails, nothing enrolled |
| H-R13c | Passed | unused token revoked (`revokeEnrollmentToken`) → enrolment refused |
| W6-5b | Passed | 163 samples of the agent file during a real swap, all parseable, old and new both seen, 14 healthy SYSTEM claims, no rollback, marker cleared |
| W7-1b | Passed | control: flush ran, DNS stayed broken (independent 0/3 → 0/3) → agent status `failed`, platform `escalate`, NOT success |
| **W7-1c** | **Blocked (finding)** | the stale-negative-cache fault exists for applications (`getaddrinfo` 0/3) but the Agent's own measurement `Resolve-DnsName -DnsOnly` sees 3/3 from the server, so the Agent cannot see this fault or prove its repair (it answers `inconclusive`). **A verified-success DNS repair is NOT demonstrated.** Changing the shared measurement is an owner decision (it touches the shared core used by the endpoint scenarios) |
| W7-2 | Passed | signed orders for network/sfc/slow/explorer (approved) and audio (as automatic): `request refused by local policy: fix_not_runnable_here`; run-start count unchanged |
| W7-3b | Passed | other device → `wrong_device`; expired → `expired` |
| W7-4 | Passed | agent as a standard local user with its own enrolled key: signed result status `blocked`, outcome `escalate`; a DNS-cache canary survived (no flush) |
| W7-5 | Passed (limited) | agent killed after `run start`: no `run end`, 0 settled records, never success. The Agent itself logs nothing at the next start; the order stays unsettled until the platform reconcile closes it (reconcile tested only locally, M5-xx/S5 tests, not on this harness) |
| W8-1 | Passed | machine policy AllSigned (registry GPO scope): the unsigned Launcher/Agent do not run, 0 requests, service resumes when the policy is removed. Needs Authenticode before such a machine is supported |
| W8-2 | Passed (emulation) | in-process ConstrainedLanguage: no work done, 0 authenticated claims, **the run-once HANGS until killed** (60 s) — bounded only by the task's ExecutionTimeLimit; not a WDAC test |
| W4-5 | Blocked | no TPM/vTPM on the runner. Owner script prepared: `tools/win-vm-test/Test-Tpm-Owner.ps1` (never run) |
| W8-3 | Not Tested | WDAC, EDR, domain-joined/GPO from a domain: no environment |
| 4688 | Passed (limited) | auditing enabled by the harness with a positive canary, then restored; proves the token is absent from process-creation events **on this host only** (no real EDR/SIEM) |

## 14. Candidate DNS measurement, isolated (2026-12-09) — see `docs/design/S5-dns-measurement-proposal.md`

Workflow `s5-windows-dns-measure` (hosted `windows-2025`, real Windows DNS client, loopback fake DNS, no Agent/platform), run 48376506512: **D-1…D-8 all Passed** (healthy, stale negative entry seen by getaddrinfo but not by the old path, repair proven by 3 fresh-process probes + server-side re-query evidence, flush control, NXDOMAIN, outage, slow DNS, unroutable server, unstable). A first run FAILED D-2/D-3/D-3b because my assumption was wrong: the negative entry lives only ≈ 4 s on this host, not minutes; the steps were redesigned to measure inside that window (the criteria were not relaxed: success still needs a fault observed before and ≥ 2 names in EVERY repeat after). Not applied to the Agent; W7-1c in §13 stays **Blocked** until the owner approves the proposal. Linux: `S5-DM1..DM4`. Regression: `node --test tests/*.test.mjs` → 1042 tests, 1038 pass, 1 fail = M5-04 (unchanged baseline), 3 skipped.

## 15. DNS measurement merged into the shared core — results (2026-12-10)
- Scenarios S50–S55 (stale negative cache success; app path still failing → failed; self-healing → inconclusive; app path unavailable → inconclusive; unstable after-runs → failed; old-path-only fault → success): local PASS.
- Hosted `windows-2025`, `s5-windows-p4567`: W7-1b PASS (NXDOMAIN kept → failed, not success); W7-1d PASS (default settings, self-healing fault → inconclusive, `observed_recovery=True repair_verified=False`); W7-1c PASS (negative-cache lifetime extended by policy; independent before 0/3 → flush → independent after 3/3; `repair_verified=True`, persistence 5 probes/20 s). `windows11-validation` and `s5-windows`: success.
- Harness fix: W7-5 had failed with `rate_limited` because the order service limits automatic orders to 3 per device/fix/day; the TEST platform now raises it (`opts`), production default unchanged.
- Not covered: VPN, split-DNS, DoH, IPv6, real device, real resolver outages. CI success is not a security certificate.

## 16. Authenticode of the Device Agent family on hosted Windows (2026-12-10)
`s5-windows-authenticode` (throwaway root+leaf, root with Code Signing EKU, trusted only inside the run and removed): AS-1 signing exit 0; AS-2 sources byte-identical; AS-3 four copies Valid; AS-4 signed agent executes under `-ExecutionPolicy AllSigned`; AS-5 unsigned refused; AS-6 one-character tamper refused (HashMismatch); AS-7 publisher not in TrustedPublisher refused non-interactively; AS-8 signed launcher not blocked. Finding while building it: `New-SelfSignedCertificate` gives a root a default Server/Client-Auth EKU, which makes the chain "not valid for the requested usage" (status UnknownError) for code signing. Limits: not a real CA chain, no timestamp, no EDR/WDAC.
## 17. Owner scripts (not run, no claim)
`Test-Tpm-Owner.ps1` (W4-5) and `Test-Policy-Owner.ps1` (W8-3) are prepared. Results stay Blocked / Not Tested until the owner runs them.
