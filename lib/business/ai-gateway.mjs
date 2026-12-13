/* Phase 4 — AI Gateway. Connects an UNTRUSTED AI classifier to the EXISTING repair stack and adds no execution power of its own:
     propose    : intake -> AI triage (triage.mjs) -> evidence gate (+ one read-only evidence collection) -> Repair Library fixId -> Policy Engine (requirement)
                  -> approval REQUEST bound to company + ticket + device + fix + reviewed command (agent-permit-contract) -> case "pending_approval"
     refresh    : read the human decision (validated by the issuer) -> approved | denied | expired
     dispatch   : issue ONE run permit (spends the approval at the authority) -> hand the Agent an order that carries only fixId/runId/device/ticket (never a command)
     receiveResult : the signed result is verified by an injected acceptResult (run-start.acceptResult in production), the SERVER-derived unified status decides; success
                  is claimed only when authenticated AND proven; the AI never marks anything solved: the employee confirms (lifecycle FIRST_LINE rule)
   Anything unclear, unsafe, unproven or unavailable ESCALATES to a human technician with a structured handoff. In-memory only: no storage, no network, no UI (ports are injected).
   Production default is the REAL registry: while every local-agent fix is ownerConfirmed:false, every proposal escalates (fix_not_cleared). */
import crypto from "node:crypto";
import { byId } from "../fix/catalog.mjs";
import { isObj } from "../fix/util.mjs";
import { isRequestId, isRunId } from "./ids.mjs";
import { requirement as realRequirement, DEFAULT_POLICY, isTicketId, isDeviceRef } from "./policy.mjs";
import { actionStep as realActionStep, firstLineStep } from "./lifecycle.mjs";
import { analyze, sufficient } from "./ai-triage.mjs";
/* P3a: the hybrid (rules first, AI only when needed) adapter and router live in their own module and are exposed here. */
export { AI_MODES, createAiAdapter, createHybridRouter } from "./ai-hybrid.mjs";

const sha = (x) => crypto.createHash("sha256").update(JSON.stringify(x)).digest("hex");
const str = (x, n = 200) => typeof x === "string" && x.trim() !== "" && x.length <= n;
export const GATEWAY_CASE_SCHEMA = "velodesk-ai-gateway-case/1";
export const MAX_RUN_MS = 30 * 60 * 1000;

export function createAiGateway({ ai, companyId, issuer, policy = DEFAULT_POLICY, deps = {}, ports = {}, now = () => Date.now() } = {}) {
  if (typeof ai !== "function") throw new Error("an ai(prompt) function is required");
  if (!isObj(issuer) || typeof issuer.requestFixApproval !== "function" || typeof issuer.readApproval !== "function" || typeof issuer.issueRunPermit !== "function") throw new Error("an AgentPermitIssuer is required");
  if (typeof companyId !== "string" || companyId === "") throw new Error("companyId is required");
  const requirement = deps.requirement || realRequirement, actionStep = deps.actionStep || realActionStep;
  const cases = new Map(), byKey = new Map();
  const iso = () => new Date(now()).toISOString();
  const note = async (c, kind, extra = {}) => { /* best effort: a failing ticket/audit port never changes a decision */
    const ev = { schema: "velodesk-ai-gateway-event/1", kind, caseId: c.caseId, ticketId: c.ticketId, deviceRef: c.deviceRef, fixId: c.fixId, at: iso(), ...extra };
    c.history.push({ kind, at: ev.at, ...(extra.reason ? { reason: extra.reason } : {}) });
    for (const p of ["audit", "ticket"]) if (typeof ports[p] === "function") { try { await ports[p](ev); } catch { c.sinkErrors = (c.sinkErrors || 0) + 1; } }
  };
  const view = (c) => ({ caseId: c.caseId, ticketId: c.ticketId, deviceRef: c.deviceRef, fixId: c.fixId, action: c.action, firstLine: c.firstLine, approvalId: c.approvalId || null, runId: c.runId || null, ...(c.outcome ? { outcome: c.outcome } : {}), reason: c.reason || null, history: c.history.map((h) => ({ ...h })) });
  const ctxOf = (c, over = {}) => ({ actor: "system", fixId: c.fixId, policy, companyId, ticketId: c.ticketId, deviceRef: c.deviceRef, requesterRef: c.requesterRef, now: now(), ...over });
  const fl = (c, to, actor = "ai", extra = {}) => { const r = firstLineStep(c.firstLine, to, { actor, at: now(), ...extra }); if (r.ok) c.firstLine = r.state; return r; };

  async function escalate(c, reason, handoff = {}) {
    if (c.action !== null && ["proposed", "pending_approval", "approved"].includes(c.action)) { const r = actionStep(c.action, "cancelled", ctxOf(c)); if (r.ok) c.action = r.state; else c.action = "cancelled"; }
    if (c.firstLine !== "escalated" && c.firstLine !== "resolved_by_ai") fl(c, "escalated", "system");
    c.outcome = "escalated"; c.reason = reason;
    await note(c, "escalated", { reason, handoff: { suggestedFixId: c.fixId, analysis: c.analysis || null, ...handoff, note: "AI suggestion only: a technician decides" } });
    return { ok: true, outcome: "escalated", reason, ...view(c) };
  }
  const get = (caseId) => (typeof caseId === "string" && cases.has(caseId) ? cases.get(caseId) : null);
  const unknown = () => ({ ok: false, error: "unknown_case" });

  return {
    async propose({ ticketId, deviceRef, requesterRef, requestId, text, answers = [] } = {}) {
      if (!isTicketId(ticketId)) return { ok: false, error: "invalid_ticket_id" };
      if (!isDeviceRef(deviceRef)) return { ok: false, error: "device_required" };
      if (!str(requesterRef, 80)) return { ok: false, error: "requester_required" };
      if (!isRequestId(requestId)) return { ok: false, error: "invalid_request_id" };
      if (!str(text, 4000)) return { ok: false, error: "description_required" };
      const key = sha({ companyId, ticketId, deviceRef, requesterRef, requestId });
      if (byKey.has(key)) return { ok: true, duplicate: true, ...view(byKey.get(key)) };
      const c = { schema: GATEWAY_CASE_SCHEMA, caseId: "gc_" + key.slice(0, 32), ticketId, deviceRef, requesterRef, requestId, fixId: null, command: null, action: null, firstLine: "draft", history: [], createdAt: now() };
      cases.set(c.caseId, c); byKey.set(key, c);
      fl(c, "ai_proposed", "ai");
      const given = { text, answers: (Array.isArray(answers) ? answers : []).filter((x) => typeof x === "string"), scanLines: [] };
      let a = await analyze(ai, given), g = sufficient(a);
      if (!g.ok && typeof ports.collectEvidence === "function" && a.reasons.every((r) => r !== "ai_output_contains_command" && r !== "ai_unavailable")) {
        /* step 3: gather the missing evidence ONCE through a read-only collector, then ask again */
        let lines = []; try { const r = await ports.collectEvidence({ ticketId, deviceRef }); lines = (Array.isArray(r) ? r : []).filter((x) => typeof x === "string").slice(0, 40); } catch { /* no evidence */ }
        if (lines.length) { await note(c, "evidence_collected", { count: lines.length }); a = await analyze(ai, { ...given, scanLines: lines }); g = sufficient(a); }
      }
      c.analysis = { fixId: a.fixId, confidence: a.confidence, confirmed: a.confirmed, missing: a.missing, evidence: a.evidence, reasons: a.reasons };
      if (a.fixId) { c.fixId = a.fixId; c.command = byId[a.fixId].cmd; }
      if (!g.ok) return escalate(c, g.reason);
      const req = requirement(a.fixId, policy);
      if (req.mode !== "require_it_approval") return escalate(c, "fix_not_cleared:" + (req.code || req.mode), { detail: req.reason });
      c.action = "proposed";
      const st = actionStep("proposed", "pending_approval", ctxOf(c));
      if (!st.ok) return escalate(c, st.error + (st.detail ? ":" + st.detail : ""));
      const ap = await issuer.requestFixApproval({ ticketId, fixId: a.fixId, deviceRef, requesterRef, requestId });
      if (!ap.ok) return escalate(c, "approval_request_failed:" + ap.error);
      c.action = st.state; c.approvalId = ap.approvalId;
      await note(c, "approval_requested", { approvalId: ap.approvalId, requiredRoles: req.requiredRoles });
      return { ok: true, outcome: "approval_requested", ...view(c) };
    },

    /* Reads the human decision. Never approves anything itself. */
    async refresh(caseId) {
      const c = get(caseId); if (!c) return unknown();
      if (c.action !== "pending_approval") return { ok: true, ...view(c) };
      const got = await issuer.readApproval(c.approvalId, { ticketId: c.ticketId, deviceRef: c.deviceRef });
      if (!got.ok) return got.error === "authority_unavailable" ? { ok: false, error: got.error, retryable: true } : escalate(c, "approval_unreadable:" + got.error);
      const ap = got.approval;
      if (ap.fixId !== c.fixId || ap.command !== c.command) return escalate(c, "approval_for_other_action");
      if (ap.state === "pending") return { ok: true, outcome: "waiting_for_approval", ...view(c) };
      if (ap.state === "denied") { const r = actionStep("pending_approval", "denied", ctxOf(c, { actor: "it_approver" })); if (r.ok) c.action = r.state; return escalate(c, "approval_denied"); }
      const r = actionStep("pending_approval", "approved", ctxOf(c, { actor: "it_approver", approval: ap }));
      if (!r.ok) return escalate(c, "approval_invalid:" + (r.detail || r.error));
      c.action = r.state; await note(c, "approved", { approvalId: c.approvalId });
      return { ok: true, outcome: "approved", ...view(c) };
    },

    /* The caller supplies NO fix, command or device: only the case and a run id. */
    async dispatch(caseId, { runId } = {}) {
      const c = get(caseId); if (!c) return unknown();
      if (c.action !== "approved") return { ok: false, error: "not_approved", action: c.action };
      if (!isRunId(runId)) return { ok: false, error: "invalid_run_id" };
      if (byId[c.fixId].cmd !== c.command) return escalate(c, "action_changed_needs_new_approval"); /* the reviewed command is no longer the approved one */
      const p = await issuer.issueRunPermit({ approvalId: c.approvalId, ticketId: c.ticketId, deviceRef: c.deviceRef, runId, requesterRef: c.requesterRef, now: now() });
      if (!p.ok) return p.error === "authority_unavailable" ? { ok: false, error: p.error, retryable: true } : escalate(c, "permit_refused:" + p.error + (p.reason ? ":" + p.reason : ""));
      const r = actionStep("approved", "run_reported", ctxOf(c, { permit: p.permit }));
      if (!r.ok) return escalate(c, "run_not_allowed:" + (r.detail || r.error));
      c.action = r.state; c.runId = runId; c.dispatchedAt = now();
      const order = Object.freeze({ schema: "velodesk-agent-order/1", fixId: c.fixId, runId, ticketId: c.ticketId, deviceRef: c.deviceRef, approvalId: c.approvalId });
      await note(c, "dispatched", { runId });
      if (typeof ports.dispatch === "function") { try { await ports.dispatch(order); } catch { return escalate(c, "dispatch_failed"); } }
      return { ok: true, outcome: "dispatched", order, ...view(c) };
    },

    /* success is claimed ONLY from an authenticated, server-derived, proven result for THIS run, device and fix. */
    async receiveResult(caseId, raw) {
      const c = get(caseId); if (!c) return unknown();
      if (c.action !== "run_reported") return { ok: false, error: "no_run_in_progress", action: c.action };
      if (typeof ports.acceptResult !== "function") return escalate(c, "result_verifier_missing");
      let v; try { v = await ports.acceptResult(companyId, raw, { runId: c.runId, fixId: c.fixId }); } catch { return { ok: false, error: "verifier_unavailable", retryable: true }; }
      if (!isObj(v) || v.ok !== true || !isObj(v.result)) return escalate(c, "result_rejected:" + (isObj(v) && typeof v.reason === "string" ? v.reason.slice(0, 60) : "unverified"));
      const u = v.result;
      if (u.authenticated !== true || !isObj(raw) || raw.deviceId !== c.deviceRef || raw.runId !== c.runId) return escalate(c, "result_not_for_this_run");
      const proven = u.unifiedStatus === "success" && u.proven === true;
      const verification = proven ? "verified" : u.unifiedStatus === "partial" ? "partial" : u.unifiedStatus === "failed" ? "not_verified" : "cannot_verify";
      const closed = actionStep("run_reported", "closed", ctxOf(c, { verification })); if (closed.ok) c.action = closed.state;
      c.result = { unifiedStatus: u.unifiedStatus, proven: u.proven, blockedBy: u.blockedBy || null, reasons: u.reasons, verification };
      if (!proven) return escalate(c, "repair_not_proven:" + u.unifiedStatus, { result: c.result });
      fl(c, "awaiting_confirmation", "ai"); c.outcome = "verified_awaiting_employee_confirmation";
      await note(c, "repair_verified", { verification, result: c.result, wording: "measured fixed; waiting for the employee to confirm" });
      return { ok: true, outcome: c.outcome, ...view(c) };
    },

    /* Only the employee who asked can resolve; the AI never can (lifecycle). */
    async employeeConfirms(caseId, { employeeRef, fixed } = {}) {
      const c = get(caseId); if (!c) return unknown();
      if (c.firstLine !== "awaiting_confirmation") return { ok: false, error: "nothing_to_confirm" };
      if (employeeRef !== c.requesterRef) return { ok: false, error: "not_the_requester" };
      if (fixed !== true) return escalate(c, "employee_says_not_fixed");
      const r = fl(c, "resolved_by_ai", "employee", { confirmedByEmployee: true }); if (!r.ok) return { ok: false, error: r.error };
      c.outcome = "resolved_by_employee_confirmation"; await note(c, "resolved", { by: "employee" });
      return { ok: true, outcome: c.outcome, ...view(c) };
    },

    /* Any change to the approved action invalidates the approval: a NEW propose (and a new approval) is required. */
    async amend(caseId, changes = {}) {
      const c = get(caseId); if (!c) return unknown();
      const same = ["fixId", "deviceRef", "ticketId"].every((k) => changes[k] === undefined || changes[k] === c[k]) && changes.command === undefined;
      if (same) return { ok: true, unchanged: true, ...view(c) };
      if (c.action === "run_reported" || c.action === "closed") return { ok: false, error: "already_running_or_done" };
      await escalate(c, "action_changed_needs_new_approval");
      return { ok: false, error: "new_approval_required", ...view(c) };
    },

    /* A dispatched run with no result in time is never "assumed fine". */
    async sweep() {
      const out = [];
      for (const c of cases.values()) if (c.action === "run_reported" && c.outcome !== "escalated" && now() - c.dispatchedAt > MAX_RUN_MS) out.push((await escalate(c, "no_result_in_time")).caseId);
      return out;
    },
    get: (id) => { const c = get(id); return c ? view(c) : null; },
  };
}
