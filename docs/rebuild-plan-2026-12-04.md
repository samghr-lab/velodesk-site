# VeloHood Business — rebuild plan (2026-12-04)

Why: the working container was replaced; everything after `9c05fbf` that was never pushed is gone (platform, HTTP, store, backup, UI, P0 fixes, audit snapshot). The audit report (`AUDIT-REPORT-AR.md`, delivered in chat) is the only record. Base: `ci/windows-first-run` @ `9c05fbf`.

## Phase 0 facts (measured now)
- Branch `ci/windows-first-run`, HEAD `9c05fbf`, clean tree. `main` = `e782b65` (untouched).
- Baseline suite on `9c05fbf`: 917 tests, 837 pass, 1 fail, 79 skipped. The failure is M5-04 (needs the separate Service Desk backend repo; environment, not code). Skips: no `pwsh`, no browser.
- `npm i` and `npm i --package-lock-only` fail (registry unreachable from this sandbox, with and without proxy settings). No `node_modules`. No `package-lock.json`. A lockfile cannot be generated here and its integrity hashes must not be written by hand.

## What exists (reusable as is)
| Area | Files | Notes |
|---|---|---|
| Repair Library (frozen) | `lib/fix/*` (catalog, result-v3/v4, verify, evidence…) | 8 fixes, Result Schema /4 — untouched |
| Business core | `lib/business/{policy,fix-registry,lifecycle,ticket,agent-permit-contract,offboarding,attestation,servicedesk-*}.mjs` | Policy Engine, approvals, permit contract |
| AI Gateway | `lib/business/{ai-gateway,ai-triage}.mjs` + `tests/ai-gateway.test.mjs` | untrusted-AI design, per-case lease, needs injected CAS store |
| Authority | `lib/authority/*` (persons, matrix, authority, run-start, audit-chain, companies, watcher) | roles, four-eyes, run start, hash-chained audit |
| Identity | `lib/identity/{device,oidc}.mjs` | device enrol/keys; OIDC client (RS256 verify) |
| Integrity | `lib/integrity/*` | signed results, manifest signing |
| Store | `lib/store/cas-store.mjs` | memory + Blobs CAS adapter |
| Limits | `lib/limits/approval-window.mjs` | |
| Personal Fix / Coach | untouched | out of scope |

## What is missing (must be rebuilt)
`lib/business/redact.mjs`; `oidc.authenticationFromClaims` (MFA from `amr`); `persons.findByEntra`; `lib/platform/*` (platform, http, ratelimit, tickets-local, tickets-sd, monitor, compose); `lib/store/{encrypted-store,backup}.mjs`; `netlify/functions/{_ai-provider,business-api}.js`; `public/support/*`; edition-boundary/agent-separation test updates; the P0 fixes; all related tests; Phase-4 follow-up docs.

## Open blockers (not solvable by me)
1. npm registry unreachable here ⇒ no lockfile, cannot run `@netlify/blobs` code, no `npm audit`.
2. Agent has no polling client / heartbeat sender and re-signing is forbidden ⇒ automatic device pickup cannot work on a real Agent.
3. Service Desk backend not in repo (no update/close endpoint, no machine identity) ⇒ ticket closing is VeloHood-native only.
4. Real Entra, Netlify Blobs, AI provider, Windows: unverifiable here.
5. External AI provider privacy policy/DPA is an owner decision.

## Phases (each: tests first-class, commit, push after green; no real company data; nothing declared complete before its tests pass)
| # | Phase | Delivers | Depends on |
|---|---|---|---|
| R1 | Identity & session | `persons.findByEntra` (read-only), `authenticationFromClaims`, session codec, CSRF/Origin, login/callback/logout/me, **BIZ-001 fixed by design** (a refused login writes nothing; repeated logins refused), security headers, per-IP/subject limiter with **BIZ-006** client-key fallback; tested through the full HTTP handler | Authority, OIDC |
| R2 | Tenant isolation & device ownership | company context from verified identity only; `devbind` (lead-only bind/unbind, audited, tombstones); **BIZ-002**: report/approval refused for devices not bound to the requester; cross-company tests | R1 |
| R3 | Durable storage & recovery | encrypted store (AES-256-GCM, AAD=key, rotation), backup/verify/restore, store-based rate limiter | store |
| R4 | Platform core | redaction; report → AI → policy → approval (fresh-MFA step-up) → dispatch; per-person durable report limits **BIZ-003**; confirm/status; local tickets | R1–R3, Gateway |
| R5 | Device-facing API | signed pickup/result/heartbeat, replay/tamper/disconnect/failure tests, monitoring rules | R4 |
| R6 | Tickets & escalation | Service Desk port with durable outbox; escalation handoff | R4 |
| R7 | Privacy & AI provider | export/erase/retention; provider adapter (disabled until owner approves privacy policy) | R4 |
| R8 | Employee/technician UI & deployment wiring | `/support`, Netlify wrapper, fail-closed config, CSP | R1–R7 |
| R9 | Assurance | full-cycle + attack tests, Security & Compliance Gap Assessment, ops/backup runbook, capacity harness, launch-blockers list | all |

Each phase ends with: files changed, tests before/after, remaining failures, split of *proven* vs *simulated* vs *assumed*.
