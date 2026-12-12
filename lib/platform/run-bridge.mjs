/* /api/runs bridge: connects a native desk ticket to the execution orders (orders.mjs -> exec-request.mjs signed request -> device) WITHOUT ever carrying a command:
   the order names only a fixId. Two doors, both re-checked by orders.enqueue itself (execution-policy.classify + approval authority + limits + strict audit):
     automatic  the ticket is in AUTO_REMEDIATING (the desk decided "auto" with the AUTO_L1 gate open) and fixId equals the ticket's triage fix
     approved   the ticket is IN_PROGRESS_L2 after an IT approval, fixId equals the ticket's proposedFix, and an Agent approvalId is supplied (the authority validates it)
   Anything else is refused with a fixed code. Idempotent per ticket+fix (the reportId is derived, so a retry gets the same run). Mission-id requests of the Service Desk adapter are NOT bridged:
   Service Desk missions run inside the Service Desk (registry rule: no fix moves between engines). */
import crypto from "node:crypto";
export function createRunBridge({ orders, deskFor, audit = () => {}, now = () => Date.now() } = {}) {
  if (!orders || typeof orders.enqueue !== "function" || typeof deskFor !== "function") throw new Error("orders and deskFor are required");
  const no = (reason, extra = {}) => ({ ok: false, reason, ...extra });
  const reportIdFor = (tenantId, ticketId, fixId) => "rp_" + crypto.createHash("sha256").update(`${tenantId}|${ticketId}|${fixId}`).digest("hex").slice(0, 32);
  return {
    async requestRun({ tenantId, ticketId, fixId, approvalId = null, requesterRef } = {}) {
      if (typeof tenantId !== "string" || !Number.isInteger(ticketId) || typeof fixId !== "string") return no("bad_request");
      let desk; try { desk = deskFor(tenantId); } catch { return no("forbidden"); }
      const g = await desk.get(ticketId); if (!g.ok) return no("not_found");
      const rec = g.record; if (!rec.deviceId) return no("no_device");
      const auto = rec.state === "AUTO_REMEDIATING" && rec.triage && rec.triage.fixId === fixId, human = rec.state === "IN_PROGRESS_L2" && rec.proposedFix === fixId;
      if (!auto && !human) return no("ticket_not_ready");
      if (human && typeof approvalId !== "string") return no("approval_required");
      if (auto && approvalId !== null) return no("bad_request");
      const q = await orders.enqueue({ tenantId, ticketNo: rec.id, deviceId: rec.deviceId, fixId, requesterRef: requesterRef || rec.requester?.email || "desk", approvalId: human ? approvalId : null, reportId: reportIdFor(tenantId, rec.id, fixId) });
      try { audit({ type: "run_bridge", ts: now(), tenantId, ticketId, fixId, ok: q.ok === true, reason: q.reason || null, category: q.category || null }); } catch { /* never changes a decision */ }
      if (!q.ok) return no(q.reason || "refused", q.why ? { why: q.why } : {});
      if (!q.duplicate && typeof desk.noteRun === "function") await desk.noteRun(ticketId, { runId: q.runId, fixId, category: q.category });
      return { ok: true, runId: q.runId, category: q.category, duplicate: q.duplicate === true };
    },
    /* orders `onSettled` hook: translate the authenticated, verified result into the desk's outcome. Success counts ONLY when the server's own verdict says proven. */
    async onSettled(r) {
      if (!r || typeof r.tenantId !== "string" || !Number.isInteger(r.ticketNo)) return { ok: false };
      let desk; try { desk = deskFor(r.tenantId); } catch { return { ok: false }; }
      const outcome = r.status === "success" ? (r.proven === true ? "success" : "not_verified") : r.status === "inconclusive" ? "inconclusive" : "failed";
      return desk.recordOutcome(r.ticketNo, { outcome, verification: outcome === "success" ? "verified" : "not_verified" });
    },
  };
}
