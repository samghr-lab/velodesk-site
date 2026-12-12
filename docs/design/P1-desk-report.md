# Package 1 (Sprint 0+1) — M5-04 diagnosis, dev server, internal L1/L2 desk

Status: code + local tests only. Nothing run on Windows, nothing deployed, not merged to main. Frozen items untouched
(Decision Trees v10, /demo, eight repairs, result-v3, old Agent, OWNER_CONFIRMED, ticket v2, servicedesk-adapter interface).

## M5-04
`tests/mandatory-cases.test.mjs` runs the sibling Python repo `../velodesk-servicedesk-backend` (or `VELODESK_SD_BACKEND`).
It is absent here, so the test fails with "Service Desk backend not found". It tests that repo's `recover_interrupted`, not this repo.
Not modified, not skipped. Owner action: supply the backend path/repo.

## Added
- lib/store/file-store.mjs — CAS store on files (dev/test, single process, pid lock).
- lib/business/l1l2.mjs — state machine (L1: NEW→DIAGNOSING→AUTO_REMEDIATING→VERIFYING→RESOLVED_AUTO; L2: ESCALATED_L2→PENDING_APPROVAL→IN_PROGRESS_L2→RESOLVED_L2→CLOSED).
- lib/business/escalation.mjs — rules, Circuit Breaker (2 consecutive failures/24h per device), L2 Handoff Bundle (no commands).
- lib/platform/native-desk.mjs, native-transport.mjs — desk behind the unchanged `servicedesk-adapter`; /api/runs → 501.
- lib/platform/desk-http.mjs, http-server.mjs, dev-server.mjs — `npm run dev:server` (loopback, `VD_DEV_TOKEN` ≥16 chars, only /api/desk mounted).
- tests/p1-desk.test.mjs (20 tests).
- Modified: package.json (script), .gitignore (.dev-data/), tests/agent-separation.test.mjs (classification pins only: l1l2 = shared, escalation = agent track).

## Owner decisions before Package 2
| # | Decision |
|---|---|
| 1 | Provide the Service Desk backend repo for M5-04 |
| 2 | May RESOLVED_AUTO close without employee confirmation? (now: no) |
| 3 | How automatic repairs get cleared: OWNER_CONFIRMED is empty → everything escalates; `requirementFor` never yields not_required for Agent fixes |
| 4 | Breaker thresholds (2 failures / 24 h) |
| 5 | Real auth for the desk API; device/auth APIs not mounted (needs production OIDC/keys) |
| 6 | Native /api/runs has no executor (501) |
| 7 | Approve the two pin updates in agent-separation.test.mjs |
