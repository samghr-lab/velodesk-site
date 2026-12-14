/* S5: execution orders. Report/approval side -> `enqueue` (classification, approval binding, limits, strict audit). Device side -> `claim` (opens the run + one-time challenge at the actual start,
   hands out a SIGNED execution request) and `submitResult` (signature + nonce + single settlement through run-start, then close-or-escalate from the server's own verdict).
   State machine of an order: queued -> claimed -> settled | expired | cancelled | failed_to_start (all terminal states are final; nothing moves backwards).
   The platform never sends a command; the AI never picks a category; the Agent re-checks everything it is told. */
import { scopedStore } from "../store/tenant-store.mjs";
import { newRunId } from "../business/ids.mjs";
import { IDS } from "../fix/catalog.mjs";
import { fixAllowedForClass } from "../identity/device.mjs";
import { classify, AUTO_ELIGIBLE, OWNER_CONFIRMED } from "./execution-policy.mjs";
import { signExecRequest, MAX_EXEC_LIFETIME_MS } from "./exec-request.mjs";
const DAY = 86_400_000, TERMINAL = new Set(["settled", "expired", "cancelled", "failed_to_start"]);
export const ORDER_DEFAULTS = Object.freeze({ orderTtlMs: 30 * 60_000, deliveryMs: 10 * 60_000, autoPerDeviceFixPerDay: 3, resultGraceMs: 15 * 60_000 });
export function createOrderService({ store, devices, runStart, authority, signer, auditStrict, audit = () => {}, limiter, persons, now = () => Date.now(), confirmed = OWNER_CONFIRMED, opts = ORDER_DEFAULTS, autoGate } = {}) {   // autoGate({ tenantId, fixId, deviceId }) -> { open }: MANDATORY (owner order P3b). An AUTOMATIC order needs the AUTO_L1 four-pillar gate (card, proof, owner confirmation, company mode) at enqueue AND again at delivery; closed -> no automatic run
  for (const [k, v] of Object.entries({ store, devices, runStart, authority, signer, auditStrict, limiter, persons })) if (!v) throw new Error(k + " required");
  if (typeof autoGate !== "function") throw new Error("autoGate required: an order service without the AUTO_L1 gate is refused");
  if (!signer.kid || !signer.privateKeyPem) throw new Error("signer { kid, privateKeyPem } required");
  const o = { ...ORDER_DEFAULTS, ...opts }, no = (reason, extra = {}) => ({ ok: false, reason, ...extra });
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* never changes a decision */ } };
  const strict = async (type, d) => { try { await auditStrict({ type, ts: now(), ...d }); return true; } catch { return false; } };
  const gateOpen = async (ctx) => { let g; try { g = await autoGate(ctx); } catch { g = null; } return { open: !!g && g.open === true, missing: g && g.missing ? g.missing : ["gate_unavailable"] }; };
  const scoped = (t) => { try { return scopedStore(store, t); } catch { return null; } };
  async function cas(s, key, fn) { for (let i = 0; i < 12; i++) { const e = await s.get(key); if (!e) return null; const nv = fn(e.value); if (nv === false) return null; if (await s.putIfMatch(key, nv, e.etag)) return nv; } return null; }
  /* one LIVE order per device+fix: the lock record names the holder; a holder that is terminal, expired or never materialised is taken over with CAS */
  async function lock(s, deviceId, fixId, runId) {
    const k = "ordlock/" + deviceId + "/" + fixId;
    for (let i = 0; i < 12; i++) {
      const e = await s.get(k); if (!e) { if (await s.putIfNew(k, { runId, at: now() })) return true; continue; }
      if (e.value.runId === runId) return true; // resuming an enqueue that was interrupted: the lock is already ours
      const h = await s.get("ord/" + e.value.runId); if (h ? !TERMINAL.has(h.value.state) && now() < h.value.expiresAt : now() - e.value.at < 60_000) return false; // a holder that has no record YET is still being created (60 s grace)
      if (await s.putIfMatch(k, { runId, at: now() }, e.etag)) return true;
    }
    return false;
  }
  const svc = {
    /* ---- company policy: which automatic_eligible fixes this company allows to run unattended (lead only; can only ever opt IN to eligible fixes) ---- */
    async setAutoFixes({ tenantId, actorPersonId, fixes }) {
      const s = scoped(tenantId); if (!s || !Array.isArray(fixes) || fixes.length > 20 || fixes.some((f) => !AUTO_ELIGIBLE.includes(f))) return no("bad_request");
      const a = await persons.getActive(actorPersonId, tenantId); if (!a || a.role !== "lead") return no("forbidden");
      if (!(await strict("auto_fixes_changed", { tenantId, actor: actorPersonId, fixes: [...new Set(fixes)].sort() }))) return no("unavailable");
      for (let i = 0; i < 12; i++) { const e = await s.get("policy/auto"), v = { fixes: [...new Set(fixes)].sort(), setBy: actorPersonId, setAt: now() }; if (e ? await s.putIfMatch("policy/auto", v, e.etag) : await s.putIfNew("policy/auto", v)) return { ok: true, fixes: v.fixes }; } return no("unavailable");
    },
    async getAutoFixes(tenantId) { const s = scoped(tenantId); if (!s) return []; const e = await s.get("policy/auto"); return e && Array.isArray(e.value.fixes) ? e.value.fixes.filter((f) => AUTO_ELIGIBLE.includes(f)) : []; },

    async enqueue({ tenantId, ticketNo, deviceId, fixId, requesterRef, approvalId = null, reportId = null }) {
      const s = scoped(tenantId); if (!s || !Number.isInteger(ticketNo) || ticketNo < 1 || !IDS.includes(fixId)) return no("bad_request");
      try {
        const d = await devices.getActive(deviceId); if (!d.ok || d.device.tenantId !== tenantId) return no("device_not_in_company"); // one answer: no oracle on other companies' devices
        if (!fixAllowedForClass(d.device.class, fixId)) return no("fix_not_allowed_for_class");
        let cls = classify({ fixId, confirmed, companyAuto: await svc.getAutoFixes(tenantId) });
        if (cls.category === "automatic") { const g = await gateOpen({ tenantId, fixId, deviceId }); if (!g.open) { cls = { category: "approved", reason: "auto_gate_closed" }; ev("order_auto_gate_closed", { tenantId, ticketNo, deviceId, fixId, missing: g.missing }); } }
        if (cls.category === "human") { ev("order_refused", { tenantId, ticketNo, deviceId, fixId, reason: cls.reason }); return no("human_required", { why: cls.reason }); }
        let expiresAt = now() + o.orderTtlMs;
        if (cls.category === "approved") {
          const ap = typeof approvalId === "string" ? await authority.readAgentApproval(tenantId, approvalId) : { error: "not_found" };
          if (!ap || ap.error || ap.state !== "approved" || ap.fixId !== fixId || ap.deviceRef !== deviceId || ap.ticketId !== ticketNo || ap.requesterRef !== requesterRef) { ev("order_refused", { tenantId, ticketNo, deviceId, fixId, reason: "approval_not_valid" }); return no("approval_required"); }
          const exp = Date.parse(ap.expiresAt); if (!Number.isFinite(exp) || exp <= now()) return no("approval_expired"); expiresAt = Math.min(expiresAt, exp);
        } else if (approvalId !== null) return no("bad_request"); // an automatic order carries no approval: nothing to forge, nothing to confuse
        let runId = newRunId(), ownsRep = false;
        if (reportId !== null) { // idempotency: ONE order per report, ever. A retry (crash, timeout, double click, reconciliation) gets the same run back, never a second repair.
          if (typeof reportId !== "string" || !/^rp_[0-9a-f]{32}$/.test(reportId)) return no("bad_request");
          if (await s.putIfNew("ordrep/" + reportId, { runId, at: now() })) ownsRep = true;
          else { const rep = await s.get("ordrep/" + reportId); if (!rep) return no("unavailable"); runId = rep.value.runId; const ex = await s.get("ord/" + runId); if (ex) return { ok: true, runId, category: ex.value.category, duplicate: true }; } // else: an interrupted creation is resumed under the same run id
        }
        if (!(await lock(s, deviceId, fixId, runId))) { if (ownsRep) { const rp = await s.get("ordrep/" + reportId); if (rp && rp.value.runId === runId) await s.deleteIfMatch("ordrep/" + reportId, rp.etag); } return no("already_queued"); } // atomic: one live order per device+fix, whatever the parallelism
        let created = false;
        try {
          if (cls.category === "automatic") { const r = await limiter.hit("auto-run", tenantId + "|" + deviceId + "|" + fixId, { max: o.autoPerDeviceFixPerDay, windowMs: DAY }); if (!r.ok) { ev("order_refused", { tenantId, ticketNo, deviceId, fixId, reason: "auto_rate_limited" }); return no("rate_limited"); } }
          if (!(await strict("order_enqueued", { tenantId, ticketNo, deviceId, fixId, runId, category: cls.category, approvalId: cls.category === "approved" ? approvalId : null, requester: requesterRef }))) return no("unavailable");
          const rec = { runId, tenantId, deviceId, fixId, ticketNo, reportId, category: cls.category, approvalId: cls.category === "approved" ? approvalId : null, requesterRef, state: "queued", deliveries: 0, createdAt: now(), expiresAt };
          if (!(await s.putIfNew("ord/" + runId, rec)) || !(await s.putIfNew("ordq/" + deviceId + "/" + runId, { runId }))) return no("unavailable");
          created = true;
        } finally { if (!created) { const e = await s.get("ordlock/" + deviceId + "/" + fixId); if (e && e.value.runId === runId) await s.deleteIfMatch("ordlock/" + deviceId + "/" + fixId, e.etag); } } // ordrep stays on purpose: the retry resumes the SAME run id
        return { ok: true, runId, category: cls.category };
      } catch { return no("unavailable"); }
    },

    async cancel({ tenantId, runId, actorPersonId, reason = "cancelled" }) {
      const s = scoped(tenantId); if (!s) return no("bad_request"); const a = await persons.getActive(actorPersonId, tenantId); if (!a || (a.role !== "technician" && a.role !== "lead")) return no("forbidden");
      if (!(await strict("order_cancelled", { tenantId, runId, actor: actorPersonId, reason: String(reason).slice(0, 60) }))) return no("unavailable");
      const v = await cas(s, "ord/" + runId, (x) => (TERMINAL.has(x.state) ? false : { ...x, state: "cancelled", endedAt: now() })); return v ? { ok: true } : no("not_cancellable");
    },

    /* device side. `device` is the record returned by device-auth.verify (so tenant and id are the authenticated ones). */
    async claim({ device }) {
      const s = scoped(device.tenantId); if (!s) return no("unavailable");
      try {
        const list = []; for (const e of await s.list("ordq/" + device.deviceId + "/")) { const x = await s.get("ord/" + e.value.runId); if (x && !TERMINAL.has(x.value.state)) list.push(x.value); }
        list.sort((a, b) => a.createdAt - b.createdAt);
        for (const ord of list) {
          if (now() >= ord.expiresAt) { await cas(s, "ord/" + ord.runId, (x) => (TERMINAL.has(x.state) ? false : { ...x, state: "expired", endedAt: now() })); ev("order_expired", { tenantId: ord.tenantId, runId: ord.runId, fixId: ord.fixId }); continue; }
          if (ord.state === "claimed" && now() < ord.deliveredUntil) return { ok: true, order: null, busy: true }; // already handed out and still valid: never a second challenge while the first can still be used
          if (ord.category === "automatic") { // re-checked at the moment of delivery: a matrix, card or opt-in withdrawn after enqueue stops the run
            const still = classify({ fixId: ord.fixId, confirmed, companyAuto: await svc.getAutoFixes(ord.tenantId) }).category === "automatic" && (await gateOpen({ tenantId: ord.tenantId, fixId: ord.fixId, deviceId: ord.deviceId })).open;
            if (!still) { await cas(s, "ord/" + ord.runId, (x) => (TERMINAL.has(x.state) ? false : { ...x, state: "failed_to_start", why: "auto_gate_closed", endedAt: now() })); ev("order_failed_to_start", { tenantId: ord.tenantId, runId: ord.runId, fixId: ord.fixId, reason: "auto_gate_closed" }); continue; }
          }
          const win = Math.min(ord.expiresAt, now() + o.deliveryMs);
          const b = ord.category === "approved"
            ? await runStart.beginRun(ord.tenantId, { approvalId: ord.approvalId, runId: ord.runId, deviceId: ord.deviceId, fixId: ord.fixId, ticketId: ord.ticketNo, requesterRef: ord.requesterRef })
            : await runStart.beginAutoRun(ord.tenantId, { policyRef: "auto-" + ord.fixId, runId: ord.runId, deviceId: ord.deviceId, fixId: ord.fixId, windowEndsAt: ord.expiresAt });
          if (!b.ok) { if (["audit_unavailable", "contention"].includes(b.reason)) return no("unavailable"); await cas(s, "ord/" + ord.runId, (x) => (TERMINAL.has(x.state) ? false : { ...x, state: "failed_to_start", why: String(b.reason).slice(0, 60), endedAt: now() })); ev("order_failed_to_start", { tenantId: ord.tenantId, runId: ord.runId, fixId: ord.fixId, reason: b.reason }); continue; }
          const notAfter = Math.min(Date.parse(b.expiresAt), b.windowEndsAt, win, now() + MAX_EXEC_LIFETIME_MS); if (!(notAfter > now())) continue;
          const req = signExecRequest({ kid: signer.kid, tenantId: ord.tenantId, deviceId: ord.deviceId, fixId: ord.fixId, runId: ord.runId, ticketNo: ord.ticketNo, category: ord.category, approvalId: ord.approvalId, nonce: b.nonce, issuedAt: now(), notAfter }, { privateKeyPem: signer.privateKeyPem });
          if (!(await strict("order_delivered", { tenantId: ord.tenantId, runId: ord.runId, deviceId: ord.deviceId, fixId: ord.fixId, category: ord.category, ticketNo: ord.ticketNo, reissue: b.reissue }))) return no("unavailable"); // no audit, no execution request leaves the platform
          await cas(s, "ord/" + ord.runId, (x) => (TERMINAL.has(x.state) ? false : { ...x, state: "claimed", deliveries: x.deliveries + 1, deliveredUntil: notAfter, claimedAt: x.claimedAt || now() }));
          return { ok: true, order: req };
        }
        return { ok: true, order: null };
      } catch { return no("unavailable"); }
    },

    async submitResult({ device, raw }) {
      const s = scoped(device.tenantId); if (!s || !raw || typeof raw !== "object" || typeof raw.runId !== "string") return no("bad_request");
      try {
        const e = await s.get("ord/" + raw.runId); if (!e || e.value.deviceId !== device.deviceId || raw.deviceId !== device.deviceId) return no("unknown_run"); // another device's / company's run looks like "no such run"
        const ord = e.value; if (ord.state !== "claimed") return no(ord.state === "settled" ? "run_settled" : "not_claimed"); if (now() >= ord.expiresAt + o.resultGraceMs) return no("result_too_late"); // sweep() escalates it; a late result is never trusted to close anything
        const r = await runStart.acceptResult(ord.tenantId, raw, { runId: ord.runId, fixId: ord.fixId }); if (!r.ok) { ev("result_refused", { tenantId: ord.tenantId, runId: ord.runId, reason: r.reason }); return no(r.reason); }
        if (r.tenantId !== ord.tenantId) return no("tenant_mismatch");
        const u = r.result, proven = u.proven === true, outcome = u.unifiedStatus === "success" && proven ? "close" : "escalate"; // closed ONLY on an authenticated, independently verified success
        await cas(s, "ord/" + ord.runId, (x) => (x.state === "claimed" ? { ...x, state: "settled", status: u.unifiedStatus, proven, outcome, endedAt: now() } : false));
        ev("order_settled", { tenantId: ord.tenantId, runId: ord.runId, fixId: ord.fixId, status: u.unifiedStatus, proven, outcome });
        return { ok: true, tenantId: ord.tenantId, runId: ord.runId, ticketNo: ord.ticketNo, reportId: ord.reportId, fixId: ord.fixId, status: u.unifiedStatus, proven, outcome, reasons: u.reasons };
      } catch { return no("unavailable"); }
    },
    /* The core calls this AFTER the report was updated. If anything fails in between, `sweep` hands the order out again: applying an outcome is idempotent. */
    async markApplied(tenantId, runId) { const s = scoped(tenantId); if (!s) return no("bad_request"); const v = await cas(s, "ord/" + runId, (x) => (TERMINAL.has(x.state) ? (x.applied === true ? x : { ...x, applied: true, appliedAt: now() }) : false)); return v ? { ok: true } : no("not_terminal"); },
    /* Reconciliation: (1) queued orders nobody picked up, and claimed orders whose result never came, are expired (never assumed fine);
       (2) every terminal order whose outcome has not been applied to its report is returned for (re)application. Idempotent; safe to run from any number of instances. */
    async sweep(tenantId) {
      const s = scoped(tenantId); if (!s) return { ok: false, items: [] }; const items = [];
      try {
        for (const e of await s.list("ord/")) {
          let x = e.value; if (!x || typeof x.runId !== "string") continue;
          const late = x.state === "queued" ? now() >= x.expiresAt : x.state === "claimed" ? now() >= x.expiresAt + o.resultGraceMs : false;
          if (late) { const why = x.state === "queued" ? "device_did_not_pick_up" : "no_result_in_time"; if (!(await strict("order_expired", { tenantId, runId: x.runId, fixId: x.fixId, why }))) continue; const v = await cas(s, "ord/" + x.runId, (y) => (y.state === "queued" || y.state === "claimed" ? { ...y, state: "expired", why, endedAt: now() } : false)); x = v || (await s.get("ord/" + x.runId))?.value || x; }
          if (!TERMINAL.has(x.state) || x.applied === true || !x.reportId) continue;
          items.push({ tenantId, runId: x.runId, reportId: x.reportId, ticketNo: x.ticketNo, fixId: x.fixId, outcome: x.state === "settled" ? x.outcome : "escalate", status: x.status || null, proven: x.proven === true, reason: x.state === "settled" ? null : x.why || x.state });
        }
        return { ok: true, items };
      } catch { return { ok: false, items }; }
    },
    /* "would this fix run unattended for this company?" -- the answer of the SYSTEM table + the owner's confirmation + the company's opt-in; the AI has no say */
    async isAutomatic({ tenantId, fixId }) { return classify({ fixId, confirmed, companyAuto: await svc.getAutoFixes(tenantId) }).category === "automatic"; },
    async get(tenantId, runId) { const s = scoped(tenantId); const e = s && (await s.get("ord/" + runId)); return e ? e.value : null; },
  };
  return svc;
}
