/* S5: which repairs may run how. Three categories (owner decision 2026-12-05):
     automatic  - safe, reversible, owner-confirmed fix AND the company opted in -> runs without a technician
     approved   - needs approval from a technician/lead of the SAME company with fresh MFA (S4), bound to company+ticket+device+fixId+runId
     human      - never executed by the platform: handed to a technician (sensitive, long-running, or needs a signed-in user's session)
   The SYSTEM table can only be tightened by a company, never loosened: a company may opt automatic_eligible fixes IN, nothing else. A fix runs at all only if the OWNER confirmed it
   (OWNER_CONFIRMED holds only `dns` at this commit: every other fix stays unexecutable until the owner confirms it, D3). The AI never chooses a category; this table does. */
import { IDS } from "../fix/catalog.mjs";
export const SYSTEM_CLASS = Object.freeze({
  dns: "automatic_eligible",   // ipconfig /flushdns: low, reversible (the owner's example of a safe automatic repair)
  audio: "approved", update: "approved", printer: "approved", // restart services / clear the spool: low-medium, admin
  network: "human",            // release/renew + winsock reset: high risk, can cut the device off
  sfc: "human",                // 10-20 min, needs a timeout/progress review (registry: needs_owner_review)
  slow: "human", explorer: "human", // run in the signed-in user's context; the service agent runs as SYSTEM and does not do these
});
export const OWNER_CONFIRMED = Object.freeze({ dns: true }); // owner order P3a (2026-12-13): dns ONLY; record in docs/owner-decisions/fix-confirmations.json
export const AUTO_ELIGIBLE = Object.freeze(IDS.filter((f) => SYSTEM_CLASS[f] === "automatic_eligible"));
export function classify({ fixId, confirmed = OWNER_CONFIRMED, companyAuto = [] } = {}) {
  const sys = Object.prototype.hasOwnProperty.call(SYSTEM_CLASS, fixId) && IDS.includes(fixId) ? SYSTEM_CLASS[fixId] : null;
  if (!sys) return { category: "human", reason: "unknown_fix" };
  if (!Object.prototype.hasOwnProperty.call(confirmed, fixId) || confirmed[fixId] !== true) return { category: "human", reason: "fix_not_confirmed" };
  if (sys === "human") return { category: "human", reason: "sensitive_or_unsupported" };
  if (sys === "automatic_eligible" && Array.isArray(companyAuto) && companyAuto.includes(fixId)) return { category: "automatic", reason: "policy_opt_in" };
  return { category: "approved", reason: sys === "automatic_eligible" ? "company_not_opted_in" : "needs_approval" };
}
