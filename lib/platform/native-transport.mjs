/* A NATIVE transport for lib/business/servicedesk-adapter.mjs: lets createServiceDeskClient run against the internal desk (native-desk.mjs) instead of the external Service Desk,
   without changing the adapter or ticket v2. It speaks only the four allowed calls and answers in the shapes servicedesk-model.mjs parses.
     POST /api/tickets   -> creates a native L1 ticket (state NEW)        GET /api/tickets -> the tenant's tickets
     POST /api/runs      -> with a run bridge ({ticket_id, fix_id, approval_id?}): enqueues a signed execution ORDER through run-bridge.mjs (orders / exec-request / execution-policy); a Service Desk mission_id is
                            answered 501 mission_not_native (missions run inside the Service Desk, never here); without a bridge: 501 not_implemented
     GET  /api/runs/{id} -> 404
   Status mapping for the adapter's two values: Resolved = RESOLVED_AUTO | RESOLVED_GUIDED | RESOLVED_L2 | CLOSED, everything else Open. Priority is a conservative placeholder (P3; Security -> P2): real priority
   comes from the company priority map, which this transport does not guess. */
import { isAllowedCall, SD_CATEGORIES } from "../business/servicedesk-model.mjs";
const RESOLVED = new Set(["RESOLVED_AUTO", "RESOLVED_GUIDED", "RESOLVED_L2", "CLOSED"]); // CLOSED_TIMEOUT is deliberately NOT here: closed without the employee's confirmation is never reported as resolved
const toSd = (r) => ({ id: r.id, priority: r.category === "Security" ? "P2" : "P3", status: RESOLVED.has(r.state) ? "Resolved" : "Open", category: SD_CATEGORIES.includes(r.category) ? r.category : "Other",
  name: r.requester && r.requester.name ? String(r.requester.name).slice(0, 100) : "", email: r.requester && r.requester.email ? String(r.requester.email).slice(0, 254) : "", asset: r.deviceRef || "",
  description: String(r.summary || "").slice(0, 2000), channel: String(r.channel || "Self-service").slice(0, 30), created_at: String(r.createdAt || "").slice(0, 30) });
export function createNativeTransport(desk, { tenantSlug, bridge = null, tenantId = null } = {}) {
  if (!desk || typeof desk.openRaw !== "function" || typeof desk.list !== "function") throw new Error("a native desk is required");
  if (typeof tenantSlug !== "string" || !tenantSlug) throw new Error("tenantSlug required");
  return {
    tenantSlug,
    async request(method, path, body) {
      if (!isAllowedCall(method, path)) return { status: 404, body: { detail: "not_found" } };
      if (method === "POST" && path === "/api/tickets") {
        const b = body && typeof body === "object" ? body : {};
        const r = await desk.openRaw({ description: b.description, category: b.category, asset: b.asset, requester: b.requester_name ? { name: b.requester_name, email: b.requester_email } : null, channel: b.channel });
        if (!r.ok) return { status: 422, body: { detail: r.error } };
        const g = await desk.get(r.ticketId); return { status: 201, body: { ticket: toSd(g.record) } };
      }
      if (method === "GET" && path === "/api/tickets") return { status: 200, body: { tickets: (await desk.list()).map(toSd) } };
      if (method === "POST" && path === "/api/runs") {
        const b = body && typeof body === "object" ? body : {};
        if (!bridge || typeof tenantId !== "string") return { status: 501, body: { detail: "not_implemented" } };
        if (b.mission_id !== undefined) return { status: 501, body: { detail: "mission_not_native" } };
        const r = await bridge.requestRun({ tenantId, ticketId: b.ticket_id, fixId: b.fix_id, approvalId: typeof b.approval_id === "string" ? b.approval_id : null });
        return r.ok ? { status: 202, body: { run: { id: r.runId, category: r.category, status: "queued" } } } : { status: r.reason === "not_found" ? 404 : 409, body: { detail: r.reason } };
      }
      return { status: 404, body: { detail: "not_found" } };
    },
  };
}
