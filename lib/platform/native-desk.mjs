/* Native internal Service Desk (L1/L2 ticket engine) on top of a tenant-scoped CAS store. Pure orchestration of l1l2.mjs (state machine) and escalation.mjs (rules, circuit breaker, handoff).
   It executes nothing: it only records state. Repairs are reported to it (recordOutcome) by whoever ran them (the Device Agent path with server-derived status).
   Tickets from a velodesk-ticket/2 object are validated with validateTicket and kept unchanged inside the record; ticket v2 itself is not modified. All writes use compare-and-set with a small retry. */
import { scopedStore } from "../store/tenant-store.mjs";
import { validateTicket, ticketVersion } from "../business/ticket.mjs";
import { isDeviceRef } from "../business/policy.mjs";
import { step, levelOf } from "../business/l1l2.mjs";
import { decideRemediation, breakerState, buildHandoff, validateHandoff, BREAKER_DEFAULTS } from "../business/escalation.mjs";
import { clip } from "../fix/util.mjs";

const REC = "velodesk-desk-ticket/1";
const OUTCOMES = ["success", "failed", "not_verified", "inconclusive"];
export function createNativeDesk({ store, tenantId, now = () => Date.now(), policy, classify, breaker = BREAKER_DEFAULTS } = {}) {
  const s = scopedStore(store, tenantId);
  const key = (id) => "desk/t/" + String(id).padStart(9, "0");
  const dkey = (d) => "desk/d/" + d;
  const nextId = async () => { for (let i = 0; i < 20; i++) { const c = await s.get("desk/seq"); if (!c) { if (await s.putIfNew("desk/seq", { n: 1 })) return 1; continue; } if (await s.putIfMatch("desk/seq", { n: c.value.n + 1 }, c.etag)) return c.value.n + 1; } throw new Error("seq_contention"); };
  const getRec = async (id) => { if (!Number.isInteger(id) || id < 1) return null; const e = await s.get(key(id)); return e ? { rec: e.value, etag: e.etag } : null; };
  const history = async (deviceRef) => { const e = deviceRef ? await s.get(dkey(deviceRef)) : null; return e ? e.value.items : []; };
  const pushHistory = async (deviceRef, item) => { if (!deviceRef) return; for (let i = 0; i < 20; i++) { const c = await s.get(dkey(deviceRef)); const items = [...(c ? c.value.items : []), item].slice(-50); if (c ? await s.putIfMatch(dkey(deviceRef), { items }, c.etag) : await s.putIfNew(dkey(deviceRef), { items })) return; } throw new Error("history_contention"); };
  /* apply one state change atomically: guard (l1l2.step) -> mutate -> CAS write */
  const advance = async (id, to, ctx, mutate) => {
    for (let i = 0; i < 10; i++) {
      const g = await getRec(id); if (!g) return { ok: false, error: "not_found" };
      const r = step(g.rec.state, to, { ...ctx, at: ctx && ctx.at ? ctx.at : now() }); if (!r.ok) return r;
      const rec = structuredClone(g.rec); rec.state = to; rec.level = r.level; rec.updatedAt = new Date(now()).toISOString(); rec.events.push(r.event); if (mutate) mutate(rec);
      if (await s.putIfMatch(key(id), rec, g.etag)) return { ok: true, ticketId: id, state: to, level: rec.level, record: rec };
    }
    return { ok: false, error: "contention" };
  };
  const hist = async (rec) => history(rec.deviceRef);
  const deviceState = async (rec) => { const h = await history(rec.deviceRef); const b = breakerState(h, { now: now(), ...breaker }); const last = h[h.length - 1]; return { deviceRef: rec.deviceRef || "", lastOutcome: last ? last.outcome : "", consecutiveFailures: b.failures, circuitOpen: b.open }; };
  const escalate = async (id, reasons, actor = "system", extra = {}) => {
    const g = await getRec(id); if (!g) return { ok: false, error: "not_found" };
    const ds = await deviceState(g.rec);
    const handoff = buildHandoff({ ticketId: id, summary: g.rec.summary, diagnostics: g.rec.diagnostics, deviceState: ds, proposedFix: extra.proposedFix || null, suggestedFix: extra.suggestedFix || null, reasons, attempts: g.rec.attempts, at: now() });
    const bad = validateHandoff(handoff); if (bad.length) return { ok: false, error: "invalid_handoff", detail: bad };
    return advance(id, "ESCALATED_L2", { actor, reasons }, (rec) => { rec.handoff = handoff; rec.proposedFix = handoff.proposedFix; });
  };
  return {
    /* velodesk-ticket/2 in, a native record out (state NEW). Never accepts a v1 ticket or an invalid one. */
    async open({ ticket, deviceRef } = {}) {
      if (ticketVersion(ticket) !== 2) return { ok: false, error: "ticket_v2_required" };
      const errs = validateTicket(ticket); if (errs.length) return { ok: false, error: "invalid_ticket", detail: errs };
      if (ticket.workspace.companyId !== tenantId) return { ok: false, error: "company_mismatch" };
      if (deviceRef !== undefined && deviceRef !== null && !isDeviceRef(deviceRef)) return { ok: false, error: "invalid_device_ref" };
      return create({ source: "ticket_v2", ticket, summary: ticket.reportedByEmployee ? ticket.reportedByEmployee.description : "", category: ticket.category, deviceRef: deviceRef || null });
    },
    /* the shape the Service Desk adapter uses on the wire (POST /api/tickets): a description, optional asset/category/requester */
    async openRaw({ description, category, asset, requester, channel } = {}) {
      if (typeof description !== "string" || description.trim().length < 5) return { ok: false, error: "description_too_short" };
      if (asset !== undefined && asset !== null && asset !== "" && !isDeviceRef(asset)) return { ok: false, error: "invalid_asset" };
      return create({ source: "raw", ticket: null, summary: description, category: category || "Other", deviceRef: asset || null, requester: requester || null, channel: channel || "Self-service" });
    },
    async get(id) { const g = await getRec(id); return g ? { ok: true, record: g.rec } : { ok: false, error: "not_found" }; },
    async list() { return (await s.list("desk/t/")).map((e) => e.value).sort((a, b) => a.id - b.id); },
    /* NEW -> DIAGNOSING; stores the diagnostics (read-only evidence) and decides: auto line may continue, or the ticket escalates with a handoff */
    async diagnose(id, { triage, diagnostics } = {}) {
      const a = await advance(id, "DIAGNOSING", { actor: "system" }, (rec) => { rec.diagnostics = (Array.isArray(diagnostics) ? diagnostics : []).slice(0, 20).map((d) => clip(String(d), 300)); rec.triage = { status: triage && triage.status ? clip(String(triage.status), 30) : null, fixId: triage && typeof triage.fixId === "string" ? clip(triage.fixId, 40) : null }; });
      if (!a.ok) return a;
      const d = decideRemediation({ triage, history: await hist(a.record), policy, classify, now: now(), breaker });
      if (d.action === "escalate") { const e = await escalate(id, d.reasons, "system", { proposedFix: d.proposedFix, suggestedFix: d.suggestedFix }); return e.ok ? { ...e, decision: d } : e; }
      return { ok: true, ticketId: id, state: "DIAGNOSING", level: "L1", decision: d };
    },
    /* DIAGNOSING -> AUTO_REMEDIATING. The decision is taken AGAIN here (policy and breaker may have changed since the diagnosis). */
    async startRemediation(id) {
      const g = await getRec(id); if (!g) return { ok: false, error: "not_found" };
      const d = decideRemediation({ triage: g.rec.triage, history: await hist(g.rec), policy, classify, now: now(), breaker });
      if (d.action === "escalate") { const e = await escalate(id, d.reasons, "system", { proposedFix: d.proposedFix, suggestedFix: d.suggestedFix }); return e.ok ? { ...e, decision: d } : e; }
      return advance(id, "AUTO_REMEDIATING", { actor: "system" }, (rec) => { rec.attempts.push({ fixId: rec.triage.fixId, outcome: "started", at: new Date(now()).toISOString() }); });
    },
    /* AUTO_REMEDIATING -> VERIFYING when the repair was verified; otherwise the failure is counted for the device and the ticket escalates */
    async recordOutcome(id, { outcome, verification } = {}) {
      const g = await getRec(id); if (!g) return { ok: false, error: "not_found" };
      if (!OUTCOMES.includes(outcome)) return { ok: false, error: "invalid_outcome" };
      const fixId = g.rec.triage && g.rec.triage.fixId;
      await pushHistory(g.rec.deviceRef, { at: now(), fixId, outcome });
      if (outcome === "success" && verification === "verified") return advance(id, "VERIFYING", { actor: "system" }, (rec) => { rec.verification = "verified"; rec.attempts.push({ fixId, outcome: "success", at: new Date(now()).toISOString() }); });
      const reason = outcome === "failed" ? "repair_failed" : outcome === "success" ? "repair_not_verified" : outcome === "not_verified" ? "repair_not_verified" : "repair_inconclusive";
      const rg = await getRec(id); rg.rec.attempts.push({ fixId, outcome, at: new Date(now()).toISOString() });
      await s.putIfMatch(key(id), rg.rec, rg.etag);
      return escalate(id, [reason], "system", { suggestedFix: fixId });
    },
    /* VERIFYING -> RESOLVED_AUTO only with the employee's own confirmation (the automatic line can never close its own work) */
    async confirmResolved(id, { confirmedByEmployee } = {}) { return advance(id, "RESOLVED_AUTO", { actor: "employee", verification: (await getRec(id))?.rec.verification, confirmedByEmployee }, null); },
    async rejectResolution(id) { return escalate(id, ["employee_rejected"], "system"); },
    escalate,
    /* ---- L2 (people) ---- */
    async requestApproval(id, { actor = "system" } = {}) {
      const g = await getRec(id); if (!g) return { ok: false, error: "not_found" };
      if (!g.rec.proposedFix) return { ok: false, error: "no_approvable_fix" };
      return advance(id, "PENDING_APPROVAL", { actor });
    },
    async decideApproval(id, { approve, approvedBy, actor = "it_approver", requesterId } = {}) {
      return approve === true ? advance(id, "IN_PROGRESS_L2", { actor, approvedBy, requesterId }) : advance(id, "ESCALATED_L2", { actor, reasons: ["approval_denied"] }, (rec) => { rec.proposedFix = null; });
    },
    async takeL2(id, { actor = "l2_engineer" } = {}) { return advance(id, "IN_PROGRESS_L2", { actor }); },
    async resolveL2(id, { actor = "l2_engineer" } = {}) { const r = await advance(id, "RESOLVED_L2", { actor }); if (r.ok) await pushHistory(r.record.deviceRef, { at: now(), fixId: null, outcome: "reset" }); return r; },   // a person fixed it: the breaker for that device closes
    async close(id, { actor = "l2_engineer" } = {}) { return advance(id, "CLOSED", { actor }); },
    async deviceBreaker(deviceRef) { return breakerState(await history(deviceRef), { now: now(), ...breaker }); },
  };
  async function create(f) {
    const id = await nextId(), at = new Date(now()).toISOString();
    const rec = { schema: REC, id, tenantId, source: f.source, state: "NEW", level: "L1", ticket: f.ticket, summary: clip(String(f.summary || ""), 1000), category: f.category, deviceRef: f.deviceRef, requester: f.requester || null, channel: f.channel || null,
      diagnostics: [], triage: null, attempts: [], verification: null, proposedFix: null, handoff: null, events: [], createdAt: at, updatedAt: at };
    if (!(await s.putIfNew(key(id), rec))) return { ok: false, error: "conflict" };
    return { ok: true, ticketId: id, state: "NEW", level: "L1" };
  }
}
export { levelOf };
