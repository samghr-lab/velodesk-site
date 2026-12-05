# ADR S0 — foundational decisions (2026-12-05)
Status: **working defaults chosen by the engineer so that work can start; each marked OWNER-PENDING must be confirmed or changed by the owner.** Nothing here is a compliance claim (Option B: technical controls aligned to ISO/IEC 27001:2022 Annex A / 27002:2022, no certification, no ISMS).

| # | Decision | Default taken now | Status |
|---|---|---|---|
| D1 | Entra model | **One multi-tenant app registration; a company is reached only through an owner-signed binding `entraTenantId → companyId`** (`lib/identity/tenant-binding.mjs`). The issuer is derived from the bound tenant id; a `tid` that is not bound is refused. | OWNER-PENDING (alternative: one app per company) |
| D2 | Roles | `employee`, `technician`, `lead` (= Company Admin). Platform Owner = the owner signing key, outside the app. **Auto-provisioning can only ever create `employee`**, and is OFF by default per company. Elevation is a lead's act (`setRole`). Entra groups → role mapping is NOT built in S1 (it would let a directory change grant privilege). | engineer default |
| D3 | Repair policy | **No fix is auto-confirmed.** All eight stay unconfirmed (AI cannot dispatch any) until the owner signs a per-fix decision. `standing` approvals remain off. | OWNER-PENDING |
| D4 | AI provider | **Disabled per company by default**; no real provider is wired; redaction is mandatory before any future provider. | OWNER-PENDING (provider + privacy terms) |
| D5 | Endpoint Agent | The signed Agent is NOT touched and NOT re-signed. Until the owner approves a new signed Agent, the device channel is the existing manual (paste) path, documented as transitional. | OWNER-PENDING |
| D6 | Service Desk | VeloHood-native tickets first; external Service Desk behind a port, with a machine identity, later. | engineer default |
| D7 | Lockfile | Cannot be generated here (npm registry unreachable). Owner to run `npm install --package-lock-only` and push. | OWNER-PENDING |
| D8 | Branching | All work on `ci/windows-first-run`; no merge to `main`; no deploy. Each stage: tests → commit → push. Reference tags `base/9c05fbf-pre-rebuild` and `base/main-e782b65`. | decided |

Evidence rule: every control is described by four separate levels — Implemented, Integrated, Theoretically sound, Production-verified. Today Production-verified is empty.
