# S5 — Proposal: DNS measurement through the application resolver path (NOT APPLIED)

Status: **candidate only.** The shared core (`agent/endpoint/VeloDesk-EndpointAgent.ps1`), the device agent, the old Agent (`public/fix/VeloDesk-Agent.ps1`), Decision Trees v10, `/demo`, the eight frozen repairs and result-v3 are byte-identical to the baseline (test `S5-DM4` pins their hashes). Applying this needs the owner's approval of the change below.

## 1. Problem (evidence: `s5-windows-p4567` W7-1c)
`Get-VdDnsCount` (core line 260) uses `Resolve-DnsName -Type A -DnsOnly`, a direct query. A stale NEGATIVE entry in the Windows DNS client makes applications (`getaddrinfo`) fail while that query still succeeds. The Agent therefore sees "no fault" (`inconclusive`) and can never prove a flush repaired this class of fault.

## 2. Candidate (this work): `tools/dns-measure/VdDnsAppProbe.ps1`
- `Get-VdDnsAppProbe`: resolves the same three names through `System.Net.Dns.GetHostAddressesAsync` (getaddrinfo = what applications use), concurrently, with a hard deadline; each result is classified `ok | nxdomain | nodata | unreachable_or_servfail | timeout | network | error`.
- `Get-VdDnsAppVerdict Before After[]`: `success` only if (a) a DNS fault was observed before (< 2 names resolved AND at least one DNS-attributable class) and (b) EVERY one of ≥ 2 later measurements resolves ≥ 2 names. Otherwise: all after-runs failing → `failed`; mixed → `inconclusive (unstable_after_repair)`; no fault → `inconclusive (no_fault_observed)`; fewer than 2 after-runs, or a non-DNS failure before → `inconclusive`.
- Read-only (only resolves names). The old measurement is kept untouched and is run next to it in every test.

## 3. Evidence (hosted `windows-2025`, real Windows DNS client, loopback fake DNS server; workflow `s5-windows-dns-measure`, run 48376506512, 9/9 PASS)
| Case | Result |
|---|---|
| D-1 healthy | new 3/3, old 3/3 → verdict `inconclusive/no_fault_observed` (never success) |
| D-2 stale negative entry, server healthy again | **new 0/3 (cache hit, 1–2 ms) vs old 3/3**: the new path sees the fault, the old does not |
| D-3 repair | before 0/3 → after 3/3, 3/3, 3/3 in **three fresh processes**; the fake server received 3 NEW queries after `ipconfig /flushdns` (independent proof of re-query); verdict `success` |
| D-3b control | no flush: 0/3 immediately; flush: 3/3 at once. **The negative entry expires on its own after ≈ 4 s on this host**, so the flush only matters inside that short window |
| D-4 NXDOMAIN not fixable by flush | 0/3 before and in all 3 repeats after → `failed` |
| D-5 DNS outage (nothing listening) | classified `nxdomain` (Windows reports host-not-found for it: `getaddrinfo` cannot tell an outage from NXDOMAIN) → `failed`; after the server returns, 3 fresh probes ok → `success` |
| D-6 slow DNS (> deadline) | `timeout` → `failed`; late answers do not count |
| D-7 unroutable DNS server | `timeout` → `failed` |
| D-8 healthy / failing / healthy | `inconclusive (unstable_after_repair)` |
Linux logic tests: `S5-DM1..DM4` (classification, verdict matrix incl. network-only failure and single after-measurement, real resolver smoke test, isolation hashes).

## 4. Limits stated honestly
- The default negative entry lifetime is only seconds here; a long-lived stale negative cache needs a changed client policy and was **not** tested. For most real faults the flush gains little; the value of the new measurement is that it never reports success without app-path evidence.
- `getaddrinfo` does not separate NXDOMAIN from server outage (both `nxdomain`); the verdict does not depend on that distinction.
- Hosted runner, fake server, one OS build; no real ISP/captive-portal/VPN/split-DNS/DoH behaviour; IPv6-only networks untested.
- The measurement says the NAMES RESOLVE after the repair; it does not prove the repair CAUSED it (D-3b shows time alone also heals within seconds, so after a repair a short wait must not be mistaken for causality — the Agent should keep reporting both before/after and never claim more than the measurement).

## 5. Proposed change to the shared core (requires approval)
1. Add `Get-VdDnsAppProbe` / `Get-VdDnsAppVerdict` to `agent/endpoint/VeloDesk-EndpointAgent.ps1` as NEW functions; keep `Get-VdDnsCount` unchanged.
2. In the `dns` measurement (`$vb.dns` before, core ≈ 357–358, and after-fix at ≈ 389/392), record BOTH counts; the `dns_resolve` verification gets a second entry `dns_resolve_app` (new field in the verification list: result-v3/Result Schema compatibility must be checked by the owner before this is shipped — adding an entry may need a schema decision; I did not touch it).
3. Outcome rule: `resolved` only if the OLD check passes AND the app-path verdict is `success`; if they disagree → `inconclusive`/`failed` as the verdict says, never `resolved`.
4. `node tools/build-device-agent.mjs` regenerates the device agent core (the device agent shares the function block; `agent/device/VeloDesk-DeviceAgent.ps1` changes).
## 6. Impact on the shared core and tests (to be re-run after approval)
- `tests/endpoint-scenarios.test.mjs` and `agent/endpoint/tests/Run-AgentScenario.ps1` mock `Resolve-DnsName` and `Get-Command`; they need an equivalent mock of `System.Net.Dns` (scenario S47 asserts "nothing measured after interruption": it must also hold for the new probe).
- `Run-Win11Validation.ps1` (line ≈ 364) extracts `Get-VdDnsCount` by AST for a probe: extend, do not replace.
- `agent/device` interop/launcher tests, `s5-agent-interop`, `s5-hardening`, `S5-N8` (static ordering) re-run; pinned hashes in `S5-DM4` are updated ONLY in the approved change.
- Windows: re-run `s5-windows-p4567` (W7-1/W7-1b/W7-1c) and `windows11-validation`.
- Cost: +3 concurrent name resolutions per measurement, deadline 8 s instead of the existing per-name behaviour; one extra measurement at the start of a `dns` run.
## 7. Rollback
The change is additive: remove the two new functions and the `dns_resolve_app` entry, rebuild the device agent, and the previous behaviour returns. The old measurement is never removed.

## 8. STATUS: APPLIED with owner conditions (2026-12-10)
Approved by the owner on 2026-12-09 20:09 as a *conditional* merge. Conditions and how they were met:
1. `Get-VdDnsCount` is unchanged; new functions `Get-VdAppResolveSet`, `Get-VdDnsAppCount`, `Get-VdDnsPair`, `Get-VdDnsPersistence`, `Get-VdDnsAfter`, `Get-VdDnsGate` were added (shared core, then `node tools/build-device-agent.mjs`).
2. Both measurements are kept: contract value = MIN(old path, app path). If the app path cannot be measured, the old value is used and the run can never reach `repair_verified`.
3. Endpoint scenarios simulate `System.Net.Dns` (4th harness substitution `Mock-AppResolveSet`, scenarios S50–S55, tests SC-DNS-1..5); the old AST probe is extended, not replaced.
4. `s5-windows-p4567` (W7-1b, W7-1c, new W7-1d), `windows11-validation`, `s5-windows` re-run.
5. Recovery after waiting is not treated as proof that the flush caused it.
6. Two separate facts are logged: `observed_recovery` (fault seen before; all after-runs resolve) and `repair_verified` (observed_recovery AND app path measured AND fault persisted over 5 probes ≥ 20 s before the repair). A `success` without `repair_verified` is downgraded to `inconclusive` (the server accepts a worse-than-evidence status; it never accepts a rosier one).
7. Result Schema: NOT changed. No `dns_resolve_app` entry, result-v3/v4 untouched; the evidence is only a console line (endpoint) / `dns_evidence:` log line (device agent).

### Limits (must stay documented)
- Negative cache: the default Windows entry lives ≈ 4 s, so on default settings a stale-negative-cache fault heals by itself and the agent reports `inconclusive` (W7-1d). Only when the lifetime is extended (policy / registry, Dnscache restart) does a persistent fault exist; W7-1c used that setup. Measured on a hosted runner with a fake DNS server only.
- Temporal association, not causality: nothing proves the flush caused the recovery.
- `getaddrinfo` cannot separate NXDOMAIN from a DNS outage.
- VPN, split-DNS (NRPT), DoH: not tested; results may differ (name-specific resolvers, encrypted transport bypassing the local fault).
- IPv6: not tested (the probe asks the application path for whatever families the system returns).
- `network` mode unchanged. A `dns` run now takes ≈ +20 s (persistence dwell, only when a fault is seen) and ≈ +4 s (after-runs).
- Guard tests changed with approval: S5-DM4 core hash pin; S5-I7 "endpoint agent unmodified via git diff" replaced by a byte pin of the approved agent plus an unchanged-old-Agent check.
