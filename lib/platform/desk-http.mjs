/* HTTP surface of the internal desk (L1/L2). Pure handler ({method,path,headers,body(string),ip} -> {status,headers,body}), like device-http.mjs.
   Authentication is INJECTED: authorize(req) -> { ok, tenantId, actor } (actor one of l1l2.ACTORS). This module never invents an identity; the local dev server uses a bearer token on loopback only.
   Routes (all JSON): POST /api/desk/tickets | GET /api/desk/tickets | GET /api/desk/tickets/{id} | POST /api/desk/tickets/{id}/{diagnose|remediate|outcome|confirm|reject|escalate|request-approval|decide|take|resolve|close}
   Every refusal is a fixed code; unknown routes 404; bodies are capped by the server adapter and re-parsed here. */
import { teamviewerUrl } from "./desk-approval.mjs";
const HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" };
const json = (status, body) => ({ status, headers: HEADERS, body: JSON.stringify(body) });
const ACTIONS = new Set(["diagnose", "remediate", "outcome", "confirm", "reject", "escalate", "request-approval", "decide", "take", "resolve", "close", "run", "remote-session", "approve"]);
const L2_ACTIONS = new Set(["request-approval", "decide", "take", "resolve", "close", "remote-session", "approve"]);
export function createDeskApi({ deskFor, authorize, bridge = null, approvals = null } = {}) {   // approvals (desk-approval.mjs) enables POST .../{id}/approve   // bridge (run-bridge.mjs) enables POST .../{id}/run; without it that route answers 501 not_configured
  if (typeof deskFor !== "function" || typeof authorize !== "function") throw new Error("deskFor and authorize required");
  return async function handle(req = {}) {
    const { method = "GET", path = "", body = "" } = req, route = String(path).split("?")[0].replace(/\/+$/, "");
    const m = /^\/api\/desk\/tickets(?:\/([1-9][0-9]{0,12})(?:\/([a-z-]+))?)?$/.exec(route); if (!m) return json(404, { error: "not_found" });
    let a; try { a = await authorize(req); } catch { a = { ok: false }; }
    if (!a || a.ok !== true || typeof a.tenantId !== "string") return json(401, { error: "unauthorized" });
    let desk; try { desk = deskFor(a.tenantId); } catch { return json(403, { error: "forbidden" }); }
    let b = {}; if (method === "POST") { try { b = body ? JSON.parse(body) : {}; } catch { return json(400, { error: "bad_request" }); } if (!b || typeof b !== "object" || Array.isArray(b)) return json(400, { error: "bad_request" }); }
    const id = m[1] ? Number(m[1]) : null, action = m[2] || null;
    const out = (r) => (r && r.ok ? json(200, { ok: true, ticketId: r.ticketId ?? id, state: r.state, level: r.level, ...(r.decision ? { decision: r.decision } : {}) }) : json(r && r.error === "not_found" ? 404 : 409, { ok: false, error: (r && r.error) || "refused", detail: (r && r.detail) || null }));
    /* an employee session sees and answers only its own tickets; another person's ticket looks the same as none */
    const self = a.actor === "employee" && typeof a.personId === "string" ? a.personId : null;
    const mine = (t) => !self || t.requester?.personId === self || t.openedBy === self;
    try {
      if (self && id) { const g = await desk.get(id); if (!g.ok || !mine(g.record)) return json(404, { error: "not_found" }); }
      if (!id && !action) {
        if (method === "GET") return json(200, { tickets: (await desk.list()).filter(mine).map((t) => ({ id: t.id, state: t.state, level: t.level, category: t.category, deviceRef: t.deviceRef, updatedAt: t.updatedAt })) });
        if (method === "POST") { const own = self ? { requester: { personId: self }, deviceId: undefined } : {}; // an employee cannot open a ticket in another name or on a device of their choice
          const r = b.ticket ? await desk.open({ ticket: b.ticket, deviceRef: b.deviceRef, deviceId: self ? undefined : b.deviceId, teamviewerClientId: b.teamviewerClientId }) : await desk.openRaw({ ...b, ...own, openedBy: a.personId }); return r.ok ? json(201, { ok: true, ticketId: r.ticketId, state: r.state, level: r.level }) : json(422, { ok: false, error: r.error, detail: r.detail || null }); }
        return json(405, { error: "method_not_allowed" });
      }
      if (id && !action) { if (method !== "GET") return json(405, { error: "method_not_allowed" }); const g = await desk.get(id); return g.ok ? json(200, { record: g.record }) : json(404, { error: "not_found" }); }
      if (method !== "POST" || !ACTIONS.has(action)) return json(method === "POST" ? 404 : 405, { error: method === "POST" ? "not_found" : "method_not_allowed" });
      if (self && !["confirm", "reject", "escalate"].includes(action)) return json(403, { error: "forbidden" }); // diagnosis, remediation and outcomes are never the employee's to report
      const L2 = L2_ACTIONS.has(action);
      if (L2 && !["l2_engineer", "it_approver"].includes(a.actor)) return json(403, { error: "human_required" });
      if (action === "run") {   // the safe /api/runs bridge: only the system line or a human of L2 may request it; the AI and the employee may not
        if (!["system", "l2_engineer", "it_approver"].includes(a.actor)) return json(403, { error: "forbidden" });
        if (!bridge) return json(501, { error: "not_configured" });
        const r = await bridge.requestRun({ tenantId: a.tenantId, ticketId: id, fixId: b.fixId, approvalId: typeof b.approvalId === "string" ? b.approvalId : null, requesterRef: a.personId });
        return r.ok ? json(202, { ok: true, runId: r.runId, category: r.category, duplicate: r.duplicate }) : json(r.reason === "not_found" ? 404 : r.reason === "forbidden" ? 403 : 409, { ok: false, error: r.reason });
      }
      if (action === "remote-session") {
        const r = await desk.recordRemoteSession(id, { actor: a.actor, personId: a.personId, sessionRef: b.sessionRef, purpose: b.purpose, startedAt: b.startedAt, endedAt: b.endedAt });
        if (!r.ok) return out(r);
        const g = await desk.get(id); return json(200, { ok: true, ticketId: id, connectUrl: teamviewerUrl(g.record.teamviewerClientId) });
      }
      if (action === "approve") {
        if (a.actor !== "it_approver" || typeof a.personId !== "string") return json(403, { error: "only_it_can_decide" });
        if (!approvals) return json(501, { error: "not_configured" });
        if (typeof b.approve !== "boolean") return json(400, { error: "bad_request" });
        const { ok, status, reason, ...r } = await approvals.decide({ tenantId: a.tenantId, ticketId: id, approverPersonId: a.personId, approve: b.approve });
        return ok ? json(200, { ok: true, ticketId: id, ...r }) : json(status, { ok: false, error: reason });
      }
      if (action === "diagnose") return out(await desk.diagnose(id, { triage: b.triage, diagnostics: b.diagnostics }));
      if (action === "remediate") return out(await desk.startRemediation(id));
      if (action === "outcome") return out(await desk.recordOutcome(id, { outcome: b.outcome, verification: b.verification }));
      if (action === "confirm") { if (a.actor !== "employee") return json(403, { error: "employee_confirmation_required" }); return out(await desk.confirmResolved(id, { confirmedByEmployee: b.confirmedByEmployee === true })); }
      if (action === "reject") { if (a.actor !== "employee") return json(403, { error: "employee_only" }); return out(await desk.rejectResolution(id)); }
      if (action === "escalate") return out(await desk.escalate(id, Array.isArray(b.reasons) ? b.reasons : ["needs_triage"], a.actor));
      if (action === "request-approval") return out(await desk.requestApproval(id, { actor: a.actor === "it_approver" ? "l2_engineer" : a.actor }));
      if (action === "decide") { if (a.actor !== "it_approver") return json(403, { error: "only_it_can_decide" }); return out(await desk.decideApproval(id, { approve: b.approve === true, approvedBy: a.personId, actor: a.actor, requesterId: b.requesterId })); }
      if (action === "take") return out(await desk.takeL2(id, { actor: a.actor }));
      if (action === "resolve") return out(await desk.resolveL2(id, { actor: a.actor }));
      return out(await desk.close(id, { actor: a.actor }));
    } catch { return json(500, { error: "internal_error" }); }
  };
}
