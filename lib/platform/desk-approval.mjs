/* L2 approval from the desk (owner order P3b): POST /api/desk/tickets/{id}/approve. A lead (it_approver) approves or denies the ticket's proposedFix; on approval the request becomes an
   Agent approval (authority.mjs: four eyes, matrices, named approvers) and an execution order through the existing run bridge. It can make nothing runnable that the registry has not
   cleared: an unconfirmed fix is never a proposedFix, and the authority refuses it again (fix_not_cleared). */
import { byId } from "../fix/catalog.mjs";

export function createDeskApprovals({ authority, bridge, ownership, deskFor, audit = () => {}, now = () => Date.now() } = {}) {
  if (!authority || !bridge || !ownership || typeof deskFor !== "function") throw new Error("authority, bridge, ownership and deskFor are required");
  const no = (reason, status = 409) => ({ ok: false, reason, status });
  return {
    async decide({ tenantId, ticketId, approverPersonId, approve }) {
      const desk = deskFor(tenantId), g = await desk.get(ticketId); if (!g.ok) return no("not_found", 404);
      const rec = g.record, requester = rec.requester?.personId, fixId = rec.proposedFix;
      if (!["ESCALATED_L2", "PENDING_APPROVAL"].includes(rec.state)) return no("ticket_not_ready");
      if (!fixId) return no("no_approvable_fix");
      if (!rec.deviceId || typeof requester !== "string") return no("no_device_or_requester");
      if (approverPersonId === requester || approverPersonId === rec.openedBy) return no("self_approval", 403);
      if ((await ownership.ownerOf(tenantId, rec.deviceId)) !== requester) return no("device_not_owned_by_requester");
      const toPending = async () => (rec.state === "PENDING_APPROVAL" ? { ok: true } : desk.requestApproval(ticketId, { actor: "l2_engineer" }));
      if (approve !== true) {
        const p = await toPending(); if (!p.ok) return no(p.error);
        const d = await desk.decideApproval(ticketId, { approve: false, actor: "it_approver", approvedBy: approverPersonId, requesterId: requester });
        return d.ok ? { ok: true, approved: false, state: d.state } : no(d.error);
      }
      const asked = await authority.requestAgentApproval(tenantId, { ticketId, fixId, command: byId[fixId]?.cmd, deviceRef: rec.deviceId, requesterRef: requester, idempotencyKey: "desk-" + ticketId + "-" + fixId });
      if (asked.error) return no(asked.error);
      let ap = await authority.readAgentApproval(tenantId, asked.approvalId);
      if (ap.state === "pending") {
        const d = await authority.decide(tenantId, asked.approvalId, { approverPersonId, decision: "approve" });
        if (!d.ok) return no(d.reason, ["self_approval", "role_not_sufficient", "not_a_named_approver"].includes(d.reason) ? 403 : 409);
      } else if (ap.state !== "approved") return no("approval_" + ap.state);
      const p = await toPending(); if (!p.ok) return no(p.error);
      const d = await desk.decideApproval(ticketId, { approve: true, actor: "it_approver", approvedBy: approverPersonId, requesterId: requester }); if (!d.ok) return no(d.error);
      const run = await bridge.requestRun({ tenantId, ticketId, fixId, approvalId: asked.approvalId, requesterRef: requester });
      try { audit({ type: "desk_approval", ts: now(), tenantId, ticketId, fixId, approver: approverPersonId, run: run.ok ? run.runId : run.reason }); } catch { /* never changes a decision */ }
      return { ok: true, approved: true, state: d.state, approvalId: asked.approvalId, run: run.ok ? { queued: true, runId: run.runId } : { queued: false, reason: run.reason } };
    },
  };
}
/* the address a technician's own machine opens; digits only, never a password */
export const teamviewerUrl = (id) => (/^[0-9]{6,12}$/.test(String(id || "")) ? "teamviewer10://control?device=" + id : null);
