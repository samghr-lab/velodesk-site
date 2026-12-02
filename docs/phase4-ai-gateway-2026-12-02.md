# Phase 4 — AI Gateway (2026-12-02)

Code: `lib/business/ai-triage.mjs`, `lib/business/ai-gateway.mjs` (Agent track). Tests: `tests/ai-gateway.test.mjs` (AG-01..16). Evidence level: **[simulated]** — in-memory fake authority and an injected `ai` function. No real model, no real authority, no Windows run.

## Where it sits (existing code, unchanged)
Repair Library `lib/fix/catalog.mjs` (8 fixes, untouched) -> registry `lib/business/fix-registry.mjs` (owner gate) -> Policy Engine `policy.mjs` (`requirement`) -> approvals/permits `agent-permit-contract.mjs` -> lifecycle `lifecycle.mjs` -> signed result `run-start.acceptResult` / `result-v4.unifyResult`.
Both modules are classified in the Agent track of `tests/agent-separation.test.mjs` (they import no Service Desk module); the edition-boundary rule (Business code only under `lib/business/`) is kept. It uses only the default (real-registry) exports; the `*For` variants are injected by tests only.

## The 9 steps
1 intake (`propose`, validated ids, idempotent by requestId) · 2 AI triage (`analyze`, JSON-only, picks a fixId from `IDS` or nothing) · 3 evidence gate (`sufficient`, one read-only `collectEvidence` retry) · 4 Library match (fixId in `IDS`, command read from the catalog, never from the AI) · 5 Policy Engine (`requirement`, `actionStep proposed->pending_approval`) · 6 approval request bound to company+ticket+device+fix+reviewed command (`requestFixApproval`; expiry and role checks in the issuer) · 7 dispatch (`issueRunPermit` spends the approval; the Agent order holds fixId/runId/device/ticket only) · 8 result (`acceptResult` verifies the signature; the server-derived `unifiedStatus` decides) · 9 ticket events through an injected `ticket` port; closing needs a VERIFY status; AI never resolves, the employee confirms.

## Safety rules -> enforcement
- No arbitrary AI command: any exec-like key or unexpected field makes the answer unusable (escalate); the order carries no command text (AG-03, AG-01, AG-07).
- No bypass of Library/Policy: fixId must be in `IDS`; production default registry refuses every fix today (`ownerConfirmed:false`) so everything escalates (AG-02).
- Approval bound and expiring; changed action => new approval (`amend`, command re-checked at dispatch); single use; requester cannot self-approve (AG-08..10).
- Insufficient evidence => no fix: confirmed quote required, medium risk needs high confidence, `risk:high` needs scan/agent evidence (AG-04..06).
- Unsure => human: `needsHuman`, missing info, AI failure, port failure, no result in time all escalate with a structured handoff (AG-14, AG-13).
- No success claim without an authenticated, proven result for this run/device (AG-11); AI cannot resolve (AG-12).

## Mutation check
22 manual mutants of the gateway/triage guards: 21 caught; 1 survivor is equivalent (`requirement` mode check is repeated by `actionStep proposed->pending_approval`, defence in depth).

## Not done / owner decisions
- No real AI provider adapter (needs network code and a key decision; `diagnose.js` pattern could be reused). No durable case store, no support UI, no real authority (Phase B), no Service Desk ticket-update call (the SD has no event endpoint; `ticket` port only).
- While every fix is `ownerConfirmed:false` the gateway cannot propose anything in production; the owner must confirm/review/classify fixes (and `network` currently has no sensitivity classification).
- `beginRun` (run-start) also spends the approval at the authority; the gateway spends it via `issueRunPermit`. Using both on one run depends on the real authority treating a same-runId spend as a replay. Unverified.
