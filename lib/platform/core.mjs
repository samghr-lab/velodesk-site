/* S4: the platform core. ONE entry per action, always from a VERIFIED session subject (tenantId/personId/role/mfa come from the server-side session + stored person record, never from the request body).
   submitReport:  trusted company context -> active person -> DEVICE permission (BIZ-002) -> idempotency -> durable usage limits (BIZ-003) -> strict audit -> durable record
                  -> AI only if the company enabled it (default OFF) -> AI budget -> MANDATORY redaction -> gateway.propose (AI -> policy -> approval request) -> record updated.
   approve:       technician/lead of the same company, fresh MFA (step-up), never the requester -> strict audit -> authority decision -> gateway.refresh -> dispatch (order carries fixId/runId only).
   Fail closed: when audit, limiter, redactor, store or the AI path is unavailable the request is refused or handed to a human; it is never let through unprotected.
   Not here (stated): the AI gateway keeps its cases IN MEMORY (state is lost on restart: persistence is not solved), the device channel (S5), UI/HTTP routes (S8), real Service Desk tickets (VeloHood-native numbering only). */
import crypto from "node:crypto";
import { scopedStore } from "../store/tenant-store.mjs";
import { redact } from "../business/redact.mjs";
import { isRequestId, newRunId, newReportId } from "../business/ids.mjs";

export const DEFAULT_LIMITS = Object.freeze({ personPerHour: 10, personPerDay: 30, tenantPerDay: 500, aiTenantPerDay: 200, aiGlobalPerDay: 5000 });
const H = 3600_000, D = 24 * H, STEP_UP_MAX_MS = 15 * 60_000, MAX_TEXT = 4000, MAX_ANS = 10, MAX_ANS_LEN = 500;
const sha = (x) => crypto.createHash("sha256").update(String(x)).digest("hex");
export function createPlatformCore({ store, persons, ownership, devices, limiter, gatewayFor, decideApproval, auditStrict, orders = null, redactor = redact, audit = () => {}, now = () => Date.now(), limits = DEFAULT_LIMITS, stepUpMaxAgeMs = STEP_UP_MAX_MS } = {}) {
  for (const [k, v] of Object.entries({ store, persons, ownership, devices, limiter, gatewayFor, decideApproval, auditStrict })) if (!v) throw new Error(k + " required");
  const no = (error, extra = {}) => ({ ok: false, error, ...extra });
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* never changes a decision */ } };
  const strict = async (e) => { try { await auditStrict({ ts: now(), ...e }); return true; } catch { return false; } };
  const scoped = (t) => { try { return scopedStore(store, t); } catch { return null; } };
  async function enqueueApproved(tenantId, s, r, fixId) {
    const q = await orders.enqueue({ tenantId, ticketNo: r.ticketNo, deviceId: r.deviceId, fixId, requesterRef: r.personId, approvalId: r.approvalId, reportId: r.reportId });
    const patch = q.ok ? { status: "queued", reason: null, runId: q.runId, category: "approved", outcome: "queued" } : { status: "needs_technician", reason: "execution_" + String(q.reason || "refused").slice(0, 40), outcome: "not_queued" };
    const v = await cas(s, "reports/" + r.reportId, (x) => (x.status === "awaiting_approval" ? { ...x, ...patch } : false)); const cur = v || (await s.get("reports/" + r.reportId))?.value || r;
    return { ok: true, status: q.ok ? "queued" : "needs_technician", ...publicView(cur) };
  }
  const subjectOk = (s) => s && typeof s.tenantId === "string" && typeof s.personId === "string";
  async function cas(s, key, fn) { for (let i = 0; i < 20; i++) { const e = await s.get(key); if (!e) return null; const nv = fn(e.value); if (await s.putIfMatch(key, nv, e.etag)) return nv; } return null; }
  async function nextTicketNo(s) { for (let i = 0; i < 40; i++) { const e = await s.get("tickets/seq"), n = (e ? e.value.n : 0) + 1; if (e ? await s.putIfMatch("tickets/seq", { n }, e.etag) : await s.putIfNew("tickets/seq", { n })) return n; } return null; }
  const publicView = (r) => ({ reportId: r.reportId, ticketNo: r.ticketNo, status: r.status, reason: r.reason || null, deviceId: r.deviceId, createdAt: r.createdAt, aiUsed: r.aiUsed === true, outcome: r.outcome || null, ...(r.runId ? { runId: r.runId } : {}), ...(r.category ? { category: r.category } : {}) });
  const staff = (p) => p && (p.role === "technician" || p.role === "lead");
  async function aiEnabled(s) { const e = await s.get("policy/ai"); return !!e && e.value.enabled === true; }
  const stepUpOk = (sub) => sub.mfa === true && Number.isFinite(sub.authTime) && sub.authTime <= now() + 60_000 && now() - sub.authTime <= stepUpMaxAgeMs;

  return {
    async setAiEnabled({ tenantId, actorPersonId, enabled }) { // AI is OFF for every company until its lead turns it on (and the owner has a provider agreement: owner action)
      const s = scoped(tenantId); if (!s || typeof enabled !== "boolean") return no("bad_request"); const a = await persons.getActive(actorPersonId, tenantId); if (!a || a.role !== "lead") return no("forbidden");
      if (!(await strict({ type: "ai_setting_changed", tenantId, actor: actorPersonId, enabled }))) return no("unavailable");
      for (let i = 0; i < 20; i++) { const e = await s.get("policy/ai"), v = { enabled, setBy: actorPersonId, setAt: now() }; if (e ? await s.putIfMatch("policy/ai", v, e.etag) : await s.putIfNew("policy/ai", v)) return { ok: true, enabled }; } return no("unavailable");
    },

    async submitReport({ subject, deviceId, text, answers = [], requestId } = {}) {
      if (!subjectOk(subject)) return no("forbidden"); const tenantId = subject.tenantId, s = scoped(tenantId); if (!s) return no("forbidden");
      if (!isRequestId(requestId) || typeof text !== "string" || !text.trim() || text.length > MAX_TEXT || !Array.isArray(answers) || answers.length > MAX_ANS || answers.some((a) => typeof a !== "string" || a.length > MAX_ANS_LEN)) return no("bad_request");
      let person, authz; try { person = await persons.getActive(subject.personId, tenantId); authz = person ? await ownership.authorizeDevice({ subject, deviceId }) : null; } catch { return no("unavailable"); }
      if (!person || !authz || !authz.ok) return no("forbidden");
      const reqKey = "req/" + sha(person.personId + "|" + requestId);
      try {
        const dup = await s.get(reqKey); if (dup) { const r = await s.get("reports/" + dup.value.reportId); return r ? { ok: true, duplicate: true, ...publicView(r.value) } : no("unavailable"); }
        // durable usage limits: BEFORE any work or cost. A limiter fault refuses (fail closed).
        for (const [scope, key, max, windowMs] of [["rep-person-h", person.personId, limits.personPerHour, H], ["rep-person-d", person.personId, limits.personPerDay, D], ["rep-tenant-d", tenantId, limits.tenantPerDay, D]]) {
          const r = await limiter.hit(scope, tenantId + "|" + key, { max, windowMs }); if (!r.ok) { ev("report_rate_limited", { tenantId, personId: person.personId, scope }); return no("rate_limited", { retryAfterMs: r.retryAfterMs }); }
        }
        if (!(await strict({ type: "report_submitted", tenantId, personId: person.personId, deviceId }))) return no("unavailable");
        const ticketNo = await nextTicketNo(s); if (!ticketNo) return no("unavailable");
        const reportId = newReportId(), rec = { reportId, ticketNo, personId: person.personId, deviceId, requestId, createdAt: now(), status: "received", text, answers, aiUsed: false };
        if (!(await s.putIfNew("reports/" + reportId, rec))) return no("unavailable");
        if (!(await s.putIfNew(reqKey, { reportId }))) { const d2 = await s.get(reqKey); const r2 = d2 && (await s.get("reports/" + d2.value.reportId)); if (r2) return { ok: true, duplicate: true, ...publicView(r2.value) }; }
        const finish = async (patch) => { const v = await cas(s, "reports/" + reportId, (x) => ({ ...x, ...patch })); return { ok: true, ...publicView(v || { ...rec, ...patch }) }; };
        const human = (reason) => finish({ status: "needs_technician", reason });
        // ---- AI path: every protection must hold, otherwise a human takes it ----
        if (!(await aiEnabled(s))) return human("ai_disabled");
        const ai1 = await limiter.hit("ai-tenant-d", tenantId, { max: limits.aiTenantPerDay, windowMs: D }); if (!ai1.ok) return human("ai_budget_exhausted");
        const ai2 = await limiter.hit("ai-global-d", "all", { max: limits.aiGlobalPerDay, windowMs: D }); if (!ai2.ok) return human("ai_budget_exhausted");
        let host = ""; try { const d = await devices.getActive(deviceId); host = d.ok ? d.device.hostname : ""; } catch { /* known terms are best effort; the pattern rules still run */ }
        const terms = [person.displayName, host, tenantId, ...(host ? host.split(/[-_.]/) : [])];
        let rt, ra; try { rt = redactor(text, { knownTerms: terms }); ra = answers.map((a) => redactor(a, { knownTerms: terms })); } catch { rt = { ok: false, reason: "redactor_error" }; ra = []; }
        if (!rt || rt.ok !== true || typeof rt.text !== "string" || ra.some((x) => !x || x.ok !== true || typeof x.text !== "string")) { ev("redaction_failed", { tenantId, reportId, reason: rt && rt.ok !== true ? rt.reason : "answer" }); return human("redaction_failed"); }
        const gw = (() => { try { return gatewayFor(tenantId); } catch { return null; } })(); if (!gw) return human("ai_unavailable");
        let p; try { p = await gw.propose({ ticketId: ticketNo, deviceRef: deviceId, requesterRef: person.personId, requestId, text: rt.text, answers: ra.map((x) => x.text) }); } catch { return human("gateway_error"); }
        if (!p || p.ok !== true) return human("gateway_" + String((p && p.error) || "refused").slice(0, 40));
        /* automatic category: the AI only SUGGESTED a fix; whether it may run unattended is decided by the system table + the owner's confirmation + the company's opt-in (orders.isAutomatic), never by the AI.
           Only a fix the gateway judged sufficiently evidenced but "not needing approval" qualifies; every other escalation stays with a human. */
        if (orders && p.outcome === "escalated" && typeof p.reason === "string" && p.reason.startsWith("fix_not_cleared:") && typeof p.fixId === "string" && (await orders.isAutomatic({ tenantId, fixId: p.fixId }))) {
          const q = await orders.enqueue({ tenantId, ticketNo, deviceId, fixId: p.fixId, requesterRef: person.personId, approvalId: null, reportId });
          if (q.ok) return finish({ aiUsed: true, gatewayCaseId: p.caseId, status: "queued", reason: null, outcome: "auto_queued", runId: q.runId, category: "automatic", redactionCounts: { text: rt.counts } });
          ev("auto_enqueue_refused", { tenantId, reportId, reason: q.reason });
        }
        const waiting = p.outcome === "approval_requested";
        return finish({ aiUsed: true, gatewayCaseId: p.caseId, approvalId: p.approvalId || null, status: waiting ? "awaiting_approval" : "needs_technician", reason: waiting ? null : p.reason || "escalated", outcome: p.outcome || null, redactionCounts: { text: rt.counts } });
      } catch { return no("unavailable"); }
    },

    /* the outcome of an order (from the device result, or from reconciliation) is applied to ITS report, once: only a report that is waiting on exactly this run can be closed */
    async applyOutcome(o) {
      if (!orders || !o || typeof o.tenantId !== "string" || typeof o.reportId !== "string" || typeof o.runId !== "string" || !["close", "escalate"].includes(o.outcome)) return no("bad_request"); const s = scoped(o.tenantId); if (!s) return no("forbidden");
      try {
        const e = await s.get("reports/" + o.reportId); if (!e) return no("not_found"); const r = e.value; if (r.runId !== o.runId) return no("run_mismatch"); // another run's result can never touch this report
        if (r.status === "queued") {
          if (!(await strict({ type: "report_outcome", tenantId: o.tenantId, reportId: o.reportId, runId: o.runId, outcome: o.outcome, status: o.status || null, proven: o.proven === true }))) return no("unavailable"); // no audit, no closing: reconciliation retries
          const close = o.outcome === "close" && o.proven === true && o.status === "success";
          const v = await cas(s, "reports/" + o.reportId, (x) => (x.status === "queued" && x.runId === o.runId ? { ...x, status: close ? "resolved" : "needs_technician", reason: close ? null : "execution_" + String(o.reason || o.status || "not_verified").replace(/[^A-Za-z0-9_:-]/g, "").slice(0, 40), outcome: close ? "resolved_verified" : "escalated_after_run", endedAt: now() } : false));
          if (!v) { const again = await s.get("reports/" + o.reportId); if (!again || again.value.runId !== o.runId || again.value.status === "queued") return no("unavailable"); } // lost a race to ANOTHER applier: the outcome is in place
        }
        const m = await orders.markApplied(o.tenantId, o.runId); return m.ok ? { ok: true } : no("unavailable");
      } catch { return no("unavailable"); }
    },
    /* run periodically per company (and after outages): 1) apply outcomes whose hook failed, expire orders nobody ran, 2) re-enqueue approved reports whose enqueue was interrupted. Idempotent. */
    async reconcile({ tenantId } = {}) {
      if (!orders) return no("not_configured"); const s = scoped(tenantId); if (!s) return no("forbidden"); const out = { applied: 0, requeued: 0, failed: 0 };
      try {
        const sw = await orders.sweep(tenantId); if (!sw.ok) out.failed++;
        for (const it of sw.items) { const r = await this.applyOutcome(it); if (r.ok) out.applied++; else out.failed++; }
        for (const e of await s.list("reports/")) {
          const r = e.value; if (!r || r.status !== "awaiting_approval" || !r.gatewayCaseId || !r.approvalId) continue;
          const gw = gatewayFor(tenantId); const rf = gw ? await gw.refresh(r.gatewayCaseId) : null; if (!rf || !rf.ok) { out.failed++; continue; }
          if (rf.outcome === "approved" || rf.action === "approved") { const q = await enqueueApproved(tenantId, s, r, rf.fixId); if (q.ok && q.status === "queued") out.requeued++; else if (!q.ok) out.failed++; }
        }
        return { ok: true, ...out };
      } catch { return no("unavailable"); }
    },

    async approve({ subject, reportId, decision } = {}) {
      if (!subjectOk(subject) || !["approve", "deny"].includes(decision) || typeof reportId !== "string") return no("bad_request"); const tenantId = subject.tenantId, s = scoped(tenantId); if (!s) return no("forbidden");
      let p; try { p = await persons.getActive(subject.personId, tenantId); } catch { return no("unavailable"); } if (!staff(p)) return no("forbidden"); // the role comes from the stored record
      if (!stepUpOk(subject)) { ev("approval_step_up_required", { tenantId, personId: p.personId }); return no("step_up_required"); }
      try {
        const e = await s.get("reports/" + reportId); if (!e) return no("not_found"); const r = e.value;
        if (r.personId === p.personId) return no("forbidden", { why: "requester_cannot_approve_own_request" });
        if (r.status !== "awaiting_approval" || !r.gatewayCaseId || !r.approvalId) return no("not_awaiting_approval");
        if (!(await strict({ type: "approval_decision", tenantId, reportId, approvalId: r.approvalId, approver: p.personId, decision }))) return no("unavailable");
        const d = await decideApproval({ tenantId, approvalId: r.approvalId, approverPersonId: p.personId, decision: decision === "approve" ? "approved" : "denied" }); if (!d || d.ok !== true) return no("decision_refused", { reason: d && d.reason ? String(d.reason).slice(0, 60) : "refused" });
        const gw = gatewayFor(tenantId); if (!gw) return no("unavailable"); const rf = await gw.refresh(r.gatewayCaseId);
        if (!rf.ok) return no("unavailable", { retryable: rf.retryable === true });
        if (rf.outcome !== "approved" && !(orders && rf.action === "approved")) { const v = await cas(s, "reports/" + reportId, (x) => ({ ...x, status: "needs_technician", reason: rf.reason || rf.outcome || "not_approved", outcome: rf.outcome || null })); return { ok: true, ...publicView(v || r) }; }
        if (orders) return enqueueApproved(tenantId, s, r, rf.fixId); // execution goes through the order service (signed request, device claim); the gateway's own dispatch is not used on this path
        const runId = newRunId(), dp = await gw.dispatch(r.gatewayCaseId, { runId });
        const v = await cas(s, "reports/" + reportId, (x) => ({ ...x, status: dp.ok && dp.outcome === "dispatched" ? "dispatched" : "needs_technician", reason: dp.ok && dp.outcome === "dispatched" ? null : dp.reason || dp.error || "dispatch_failed", runId: dp.ok ? runId : null, outcome: dp.outcome || null }));
        return { ok: true, ...publicView(v || r) };
      } catch { return no("unavailable"); }
    },

    /* employee: only their own report; technician/lead: any report of the SAME company (the scoped store cannot see another company's) */
    async getReport({ subject, reportId } = {}) {
      if (!subjectOk(subject) || typeof reportId !== "string" || !/^rp_[0-9a-f]{32}$/.test(reportId)) return no("not_found"); const s = scoped(subject.tenantId); if (!s) return no("not_found");
      try { const p = await persons.getActive(subject.personId, subject.tenantId); if (!p) return no("forbidden"); const e = await s.get("reports/" + reportId); if (!e) return no("not_found");
        if (!staff(p) && e.value.personId !== p.personId) return no("not_found"); /* the same answer as "does not exist": no oracle */ return { ok: true, ...publicView(e.value) }; } catch { return no("unavailable"); }
    },
  };
}
