# S5 — Device Agent: status and gaps (honest list)

Implemented + locally tested (Node, memory store, fake clock; pwsh 7 on LINUX for Agent logic): approve -> orders.enqueue, outcome -> core.applyOutcome, reconcile (hook failure, delayed/missing results, interrupted enqueue), one order per report and per device+fix, installer plan/ACL/Task plan.

NOT verified on Windows (never executed there): CNG/TPM key creation, restore point, service guard, admin check, NTFS script swap during update, icacls ACLs, Register-ScheduledTask, running as SYSTEM, enrolment as SYSTEM, TLS to a real endpoint.

keyStorage is SELF-DECLARED by the Agent. No TPM attestation is verified; records carry keyStorageAttested=false and no decision may depend on it (test S5-K2).

Owner actions: OWNER_CONFIRMED stays empty (nothing runs); generate and pin the platform exec key and release key (none exist); Authenticode-sign the agent (unsigned today); decide the enrolment-token handling (it is a command-line argument of a short-lived SYSTEM task); schedule `core.reconcile` per company (no scheduler exists yet).
Platform gaps: AI gateway case state is in memory; the gateway case stays "approved"/"escalated" (it is not told about execution outcomes); no staged rollout; no external audit checkpoint (S6).
