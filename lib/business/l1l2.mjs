/* Internal Service Desk levels (pure code, no I/O). Two small state machines in one ticket lifecycle:
     L1 (automatic, first line): NEW -> DIAGNOSING -> AUTO_REMEDIATING -> VERIFYING -> RESOLVED_AUTO
     L2 (a person): ESCALATED_L2 -> PENDING_APPROVAL -> IN_PROGRESS_L2 -> RESOLVED_L2 -> CLOSED
   Any L1 state before RESOLVED_AUTO can escalate to ESCALATED_L2. Nothing else crosses from L2 back to L1.
   Safety rules kept from lifecycle.mjs: the automatic line can NEVER close its own work. RESOLVED_AUTO needs a server-derived verification of "verified" AND the employee's confirmation.
   The employee's confirmation is never skipped: if it does not come within the (configurable) wait, the ticket moves to the SEPARATE terminal state CLOSED_TIMEOUT, which is not a resolution and is never counted as one.
   Human steps (IN_PROGRESS_L2 onward) are refused to the AI and to the system actor. Fail closed: unknown state/actor/transition -> { ok:false }. Never throws. */
export const L1_STATES = Object.freeze(["NEW", "DIAGNOSING", "AUTO_REMEDIATING", "VERIFYING", "RESOLVED_AUTO", "CLOSED_TIMEOUT", "RESOLVED_GUIDED"]);
export const L2_STATES = Object.freeze(["ESCALATED_L2", "PENDING_APPROVAL", "IN_PROGRESS_L2", "RESOLVED_L2", "CLOSED"]);
export const STATES = Object.freeze([...L1_STATES, ...L2_STATES]);
export const TRANSITIONS = Object.freeze({
  NEW: ["DIAGNOSING", "ESCALATED_L2"],
  DIAGNOSING: ["AUTO_REMEDIATING", "ESCALATED_L2", "RESOLVED_GUIDED"],
  AUTO_REMEDIATING: ["VERIFYING", "ESCALATED_L2"],
  VERIFYING: ["RESOLVED_AUTO", "ESCALATED_L2", "CLOSED_TIMEOUT"],   // CLOSED_TIMEOUT: the employee never confirmed within the configurable wait; NOT a resolution
  RESOLVED_AUTO: [],
  CLOSED_TIMEOUT: [],
  RESOLVED_GUIDED: [],   // P3b: the employee followed the guided steps and says it is fixed; only the employee can say so
  ESCALATED_L2: ["PENDING_APPROVAL", "IN_PROGRESS_L2"],
  PENDING_APPROVAL: ["IN_PROGRESS_L2", "ESCALATED_L2"],   // approved -> work; denied/expired -> back to the L2 queue without a proposal
  IN_PROGRESS_L2: ["RESOLVED_L2"],
  RESOLVED_L2: ["CLOSED"],
  CLOSED: [],
});
export const ACTORS = Object.freeze(["system", "ai", "employee", "l2_engineer", "it_approver"]);
const HUMAN_ONLY = new Set(["IN_PROGRESS_L2", "RESOLVED_L2", "CLOSED"]);
export const levelOf = (s) => (L1_STATES.includes(s) ? "L1" : L2_STATES.includes(s) ? "L2" : null);
const fail = (error, detail) => ({ ok: false, error, detail: detail || null });
/* ctx: { actor, at?, verification? ("verified" | other), confirmedByEmployee?, reasons? (required when escalating), approvedBy? (it_approver id), requesterId? } */
export function step(from, to, ctx) {
  ctx = ctx !== null && typeof ctx === "object" ? ctx : {};
  if (!STATES.includes(from) || !STATES.includes(to)) return fail("unknown_state");
  if (!ACTORS.includes(ctx.actor)) return fail("unknown_actor");
  if (!TRANSITIONS[from].includes(to)) return fail("invalid_transition", from + " -> " + to);
  if (HUMAN_ONLY.has(to) && !["l2_engineer", "it_approver"].includes(ctx.actor)) return fail("human_required");
  if (to === "RESOLVED_AUTO") {
    if (ctx.verification !== "verified") return fail("verification_required");
    if (!(ctx.actor === "employee" && ctx.confirmedByEmployee === true)) return fail("employee_confirmation_required");
  }
  if (to === "RESOLVED_GUIDED" && !(ctx.actor === "employee" && ctx.confirmedByEmployee === true)) return fail("employee_confirmation_required");
  if (to === "CLOSED_TIMEOUT" && !(ctx.actor === "system" && ctx.timedOut === true)) return fail("timeout_only_by_system_after_wait");   // never a way to "resolve" without the employee
  if (to === "ESCALATED_L2" && from !== "PENDING_APPROVAL" && !(Array.isArray(ctx.reasons) && ctx.reasons.length > 0)) return fail("escalation_reason_required");
  if (to === "PENDING_APPROVAL" && !["system", "l2_engineer"].includes(ctx.actor)) return fail("actor_cannot_request_approval");
  if (from === "PENDING_APPROVAL" && to === "IN_PROGRESS_L2") {
    if (ctx.actor !== "it_approver") return fail("only_it_can_decide");
    if (typeof ctx.approvedBy !== "string" || !ctx.approvedBy) return fail("approver_identity_required");
    if (ctx.requesterId && ctx.approvedBy === ctx.requesterId) return fail("requester_cannot_approve");   // never approve your own request
  }
  if (from === "PENDING_APPROVAL" && to === "ESCALATED_L2" && !["it_approver", "system"].includes(ctx.actor)) return fail("only_it_can_decide");
  return { ok: true, state: to, level: levelOf(to), event: { schema: "velodesk-desk-event/1", from, to, actor: ctx.actor, at: new Date(ctx.at || Date.now()).toISOString(), ...(to === "ESCALATED_L2" && ctx.reasons ? { reasons: ctx.reasons.slice(0, 8) } : {}) } };
}
