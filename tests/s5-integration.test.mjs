/* S5 integration: report -> approval -> order -> device claim -> signed result -> report outcome, plus reconciliation and idempotency.
   Evidence: [simulated] memory store + fake clock, REAL authority / approval / run-start / order / core code. The AI gateway is a STUB (its own behaviour is covered by the S4 and gateway tests);
   the device is Node crypto. NOT a real Agent, Windows machine or network. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { world, T } from "./helpers/attack-world.mjs";
import { createRunStart } from "../lib/authority/run-start.mjs";
import { createOrderService } from "../lib/platform/orders.mjs";
import { createLimiter } from "../lib/platform/ratelimit.mjs";
import { createPlatformCore } from "../lib/platform/core.mjs";
import { createOwnershipRegistry } from "../lib/identity/device-ownership.mjs";
import { newDeviceKey, signResult } from "../lib/integrity/signed-result.mjs";
import { SCHEMA_V4, DNS_NAMES } from "../lib/fix/result-v4.mjs";
import { IDS, byId } from "../lib/fix/catalog.mjs";
import { createReconcileScheduler } from "../lib/platform/reconcile-scheduler.mjs";
import { newRequestId } from "../lib/business/ids.mjs";

const ALL = Object.fromEntries(IDS.map((f) => [f, true])), EXEC = newDeviceKey(), MIN = 60_000;
async function setup({ confirmed = ALL, opts, gwMode = "approval" } = {}) {
  const w = await world(), flag = { ok: true }, st = { gw: gwMode, hook: true };
  const strict = async (e) => { if (!flag.ok) throw new Error("down"); return w.chain.append(e); };
  const runStart = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: strict, audit: w.chain.sink, now: w.now });
  const limiter = createLimiter({ store: w.store, now: w.now });
  const orders = createOrderService({ store: w.store, devices: w.devices, runStart, authority: w.authority, signer: { kid: "x1", privateKeyPem: EXEC.privateKeyPem }, auditStrict: strict, audit: w.chain.sink, limiter, persons: w.persons, now: w.now, autoGate: () => ({ open: true }) /* TEST ONLY: the gate is mandatory (P3b) and these tests exercise the order channel */, confirmed, ...(opts ? { opts } : {}) });
  const ownership = createOwnershipRegistry({ store: w.store, devices: w.devices, persons: w.persons, now: w.now, auditStrict: strict, audit: w.chain.sink });
  assert.equal((await ownership.bind({ tenantId: T, deviceId: w.deviceId, personId: w.P.emp, actorPersonId: w.P.lead1 })).ok, true);
  const cases = new Map(); let n = 0;
  const gw = { // STUB of the AI gateway: the AI "suggests" dns; approval handling is the REAL authority
    async propose({ ticketId, deviceRef, requesterRef }) {
      const caseId = "gc_" + ++n;
      if (st.gw === "auto") { cases.set(caseId, { fixId: "dns" }); return { ok: true, outcome: "escalated", reason: "fix_not_cleared:no_approval_required", caseId, fixId: "dns" }; }
      if (st.gw === "other") { cases.set(caseId, { fixId: "dns" }); return { ok: true, outcome: "escalated", reason: "insufficient_evidence", caseId, fixId: "dns" }; }
      const a = await w.authority.requestAgentApproval(T, { ticketId, fixId: "dns", command: byId.dns.cmd, deviceRef, requesterRef, idempotencyKey: "k" + caseId }); assert.ok(a.approvalId, JSON.stringify(a));
      cases.set(caseId, { fixId: "dns", approvalId: a.approvalId }); return { ok: true, outcome: "approval_requested", caseId, approvalId: a.approvalId, fixId: "dns" };
    },
    async refresh(caseId) { const c = cases.get(caseId), ap = await w.authority.readAgentApproval(T, c.approvalId); if (ap.state === "approved") { c.done = true; return { ok: true, outcome: c.done && c.seen ? undefined : "approved", action: "approved", fixId: "dns" }; } return { ok: true, outcome: ap.state === "denied" ? "escalated" : "waiting_for_approval", fixId: "dns" }; },
    async dispatch() { throw new Error("the legacy dispatch must not be used when orders are configured"); },
  };
  const decide = async ({ approvalId, approverPersonId, decision }) => { const r = await w.authority.decide(T, approvalId, { approverPersonId, decision: decision === "approved" ? "approve" : "deny" }); return r.ok ? { ok: true } : { ok: false, reason: r.reason || r.error }; };
  const core = createPlatformCore({ store: w.store, persons: w.persons, ownership, devices: w.devices, limiter, gatewayFor: () => gw, decideApproval: decide, auditStrict: strict, orders, audit: w.chain.sink, now: w.now });
  assert.equal((await core.setAiEnabled({ tenantId: T, actorPersonId: w.P.lead1, enabled: true })).ok, true);
  const sub = (personId, role) => ({ tenantId: T, personId, role, mfa: true, authTime: w.clock.t - MIN });
  const submit = (o = {}) => core.submitReport({ subject: sub(w.P.emp, "employee"), deviceId: w.deviceId, text: "my internet is not working, sites do not load but wifi is connected", requestId: newRequestId(), ...o });
  const approveBy = (reportId, who = w.P.tech1) => core.approve({ subject: sub(who, "technician"), reportId, decision: "approve" });
  const dev = async () => (await w.devices.getActive(w.deviceId)).device, iso = () => new Date(w.clock.t).toISOString();
  const v4 = (nonce, runId, o = {}) => signResult({ schema: SCHEMA_V4, mode: "dns", status: "success", adminRun: byId.dns.admin, command: byId.dns.cmd, changesApplied: true, steps: [{ tool: "ipconfig", exitCode: 0 }], restorePoint: { status: "not_attempted" }, services: [], verification: [{ check: "dns_resolve", before: 0, after: DNS_NAMES.length, total: DNS_NAMES.length }], after: [], runId, nonce, deviceId: w.deviceId, issuedAt: iso(), ...o }, w.dk.privateKeyPem);
  const run = async (o = {}) => { const c = await orders.claim({ device: await dev() }); assert.ok(c.order, JSON.stringify(c)); const r = await orders.submitResult({ device: await dev(), raw: v4(c.order.nonce, c.order.runId, o) }); return { c, r }; };
  const get = async (id) => (await core.getReport({ subject: sub(w.P.emp, "employee"), reportId: id }));
  const types = async (t) => { await w.chain.flush(); return (await w.chain.entries()).filter((e) => e.type === t); };
  return { v4, w, flag, st, orders, core, sub, submit, approveBy, run, get, dev, types, gw, cases };
}

test("S5-J1 approved path end to end: report -> approval -> approve ENQUEUES (not the legacy dispatch) -> device runs -> verified result closes the report; approval is spent once, at the device claim", async () => {
  const s = await setup(); const r = await s.submit(); assert.equal(r.status, "awaiting_approval", JSON.stringify(r));
  const a = await s.approveBy(r.reportId); assert.equal(a.ok, true, JSON.stringify(a)); assert.deepEqual([a.status, a.category], ["queued", "approved"]); assert.match(a.runId, /^rn_/);
  const ord = await s.orders.get(T, a.runId); assert.deepEqual([ord.state, ord.category, ord.reportId, ord.approvalId !== null], ["queued", "approved", r.reportId, true]);
  assert.equal((await s.types("permit_spent")).length, 0, "not spent at approval time: spent when the device really starts");
  const { c, r: res } = await s.run(); assert.equal(res.ok, true, JSON.stringify(res)); assert.equal(res.outcome, "close"); assert.equal(c.order.category, "approved");
  assert.equal((await s.types("permit_spent")).length, 1, "spent exactly once");
  assert.equal((await s.core.applyOutcome(res)).ok, true); const g = await s.get(r.reportId); assert.deepEqual([g.status, g.outcome, g.runId], ["resolved", "resolved_verified", a.runId]); assert.equal((await s.orders.get(T, a.runId)).applied, true);
  assert.equal((await s.core.applyOutcome(res)).ok, true, "applying twice is harmless"); assert.equal((await s.get(r.reportId)).status, "resolved");
  assert.equal((await s.types("report_outcome")).length, 1, "audited once");
});

test("S5-J2 automatic path: needs the owner's confirmation AND the company's opt-in; no approval is created; AI escalations for other reasons never become automatic", async () => {
  const s = await setup({ gwMode: "auto" });
  let r = await s.submit(); assert.equal(r.status, "needs_technician", "no company opt-in -> a human");
  assert.equal((await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] })).ok, true);
  r = await s.submit(); assert.deepEqual([r.status, r.category, r.outcome], ["queued", "automatic", "auto_queued"]); const ord = await s.orders.get(T, r.runId); assert.equal(ord.approvalId, null);
  const { c, r: res } = await s.run(); assert.equal(c.order.category, "automatic"); assert.equal(c.order.approvalId, null); assert.equal(res.outcome, "close"); await s.core.applyOutcome(res); assert.equal((await s.get(r.reportId)).status, "resolved");
  s.st.gw = "other"; r = await s.submit(); assert.equal(r.status, "needs_technician", "insufficient evidence is NOT 'not needing approval'"); assert.equal(await s.orders.get(T, undefined), null);
  const unconfirmed = await setup({ gwMode: "auto", confirmed: {} }); await unconfirmed.orders.setAutoFixes({ tenantId: T, actorPersonId: unconfirmed.w.P.lead1, fixes: ["dns"] });
  assert.equal((await unconfirmed.submit()).status, "needs_technician", "OWNER_CONFIRMED empty: nothing runs, even with a company opt-in");
});

test("S5-J3 OWNER_CONFIRMED empty (the production default): approval does not make anything run; the report goes to a technician and no order exists", async () => {
  const s = await setup({ confirmed: {} }); const r = await s.submit(); const a = await s.approveBy(r.reportId);
  assert.equal(a.status, "needs_technician"); assert.match(a.reason, /^execution_human_required/); assert.equal((await s.orders.sweep(T)).items.length, 0);
  assert.equal((await s.orders.claim({ device: await s.dev() })).order, null);
});

test("S5-J4 a failed or unproven run never closes the report: it goes to a technician with the honest reason", async () => {
  const s = await setup(); const r = await s.submit(); await s.approveBy(r.reportId);
  const { r: res } = await s.run({ verification: [{ check: "dns_resolve", before: 0, after: 0, total: DNS_NAMES.length }] }); assert.equal(res.ok, true); assert.equal(res.outcome, "escalate");
  await s.core.applyOutcome(res); const g = await s.get(r.reportId); assert.equal(g.status, "needs_technician"); assert.match(g.reason, /^execution_/); assert.notEqual(g.outcome, "resolved_verified");
});

test("S5-J5 hook failure: the result was accepted but applyOutcome never ran -> reconcile applies it exactly once", async () => {
  const s = await setup(); const r = await s.submit(); await s.approveBy(r.reportId); const { r: res } = await s.run(); assert.equal(res.outcome, "close");
  assert.equal((await s.get(r.reportId)).status, "queued", "hook failed: still queued, never silently 'resolved'");
  s.flag.ok = false; const down = await s.core.reconcile({ tenantId: T }); assert.equal(down.applied, 0); assert.ok(down.failed >= 1); assert.equal((await s.get(r.reportId)).status, "queued", "audit down: nothing is closed");
  s.flag.ok = true; const rc = await s.core.reconcile({ tenantId: T }); assert.equal(rc.applied, 1); assert.equal((await s.get(r.reportId)).status, "resolved");
  const rc2 = await s.core.reconcile({ tenantId: T }); assert.equal(rc2.applied, 0); assert.equal((await s.types("report_outcome")).length, 1);
});

test("S5-J6 delayed or missing results: a queued order nobody picked up and a claimed order with no result both end as an escalation (never 'assumed fine'); a late result closes nothing", async () => {
  const s = await setup(); const r1 = await s.submit(); const a1 = await s.approveBy(r1.reportId);
  s.w.clock.t += 31 * MIN; let rc = await s.core.reconcile({ tenantId: T }); assert.equal(rc.applied, 1); let g = await s.get(r1.reportId); assert.deepEqual([g.status, g.reason], ["needs_technician", "execution_device_did_not_pick_up"]); assert.equal((await s.orders.get(T, a1.runId)).state, "expired");
  const r2 = await s.submit(); await s.approveBy(r2.reportId); const c = await s.orders.claim({ device: await s.dev() }); assert.ok(c.order);
  s.w.clock.t += 20 * MIN; rc = await s.core.reconcile({ tenantId: T }); assert.equal(rc.applied, 0, "still inside the result grace window");
  s.w.clock.t += 30 * MIN; const late = await s.orders.submitResult({ device: await s.dev(), raw: s.v4(c.order.nonce, c.order.runId) }); assert.deepEqual([late.ok, late.reason], [false, "result_too_late"]);
  rc = await s.core.reconcile({ tenantId: T }); assert.equal(rc.applied, 1); g = await s.get(r2.reportId); assert.deepEqual([g.status, g.reason], ["needs_technician", "execution_no_result_in_time"]);
});

test("S5-J7 idempotency: double/parallel approval, replayed enqueue, replayed outcome and interrupted enqueue never produce a second repair", async () => {
  const s = await setup(); const r = await s.submit();
  const [x, y] = await Promise.all([s.approveBy(r.reportId), s.approveBy(r.reportId, s.w.P.tech2)]); assert.equal([x, y].filter((z) => z.ok && z.status === "queued").length, 1, JSON.stringify([x, y]));
  const rep = (await s.get(r.reportId)); assert.equal((await s.orders.sweep(T)).items.length, 0); const ord = await s.orders.get(T, rep.runId);
  const again = await s.orders.enqueue({ tenantId: T, ticketNo: ord.ticketNo, deviceId: ord.deviceId, fixId: ord.fixId, requesterRef: ord.requesterRef, approvalId: ord.approvalId, reportId: r.reportId }); assert.deepEqual([again.ok, again.duplicate, again.runId], [true, true, rep.runId]);
  assert.equal((await s.approveBy(r.reportId)).error, "not_awaiting_approval");
  // interrupted: the order was created but the report was never moved to 'queued' (crash between the two writes)
  const r2 = await s.submit(); const ap2 = (await s.cases.get("gc_2")).approvalId; assert.equal((await s.w.authority.decide(T, ap2, { approverPersonId: s.w.P.tech2, decision: "approve" })).ok, true);
  const orphan = await s.orders.enqueue({ tenantId: T, ticketNo: (await s.get(r2.reportId)).ticketNo, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp, approvalId: ap2, reportId: r2.reportId }); assert.equal(orphan.ok, false, "device+fix already has a live order (first report)");
  await s.run(); const rc = await s.core.reconcile({ tenantId: T }); assert.equal((await s.get(r.reportId)).status, "resolved"); assert.equal(rc.requeued, 1, "the interrupted report is re-queued by reconciliation"); const g2 = await s.get(r2.reportId); assert.equal(g2.status, "queued"); assert.equal((await s.orders.get(T, g2.runId)).reportId, r2.reportId);
  const rc2 = await s.core.reconcile({ tenantId: T }); assert.equal(rc2.requeued, 0); assert.equal((await s.run()).r.outcome, "close"); await s.core.reconcile({ tenantId: T }); assert.equal((await s.get(r2.reportId)).status, "resolved");
  assert.equal((await s.types("order_enqueued")).length, 2, "exactly one order per report");
});

test("S5-J8 binding: an outcome can only touch the report waiting on that exact run, in that company; garbage and unknown shapes are refused", async () => {
  const s = await setup(); const r = await s.submit(); const a = await s.approveBy(r.reportId); const { r: res } = await s.run();
  assert.equal((await s.core.applyOutcome({ ...res, runId: "rn_" + "0".repeat(32) })).error, "run_mismatch"); assert.equal((await s.core.applyOutcome({ ...res, tenantId: "globex-inc" })).error, "not_found");
  assert.equal((await s.core.applyOutcome({ ...res, outcome: "close-it" })).error, "bad_request"); assert.equal((await s.core.applyOutcome(null)).error, "bad_request"); assert.equal((await s.get(r.reportId)).status, "queued");
  const forged = { ...res, outcome: "close", proven: false, status: "failed" }; await s.core.applyOutcome(forged); assert.equal((await s.get(r.reportId)).status, "needs_technician", "close needs success AND proof, whatever the caller says");
  assert.equal((await s.core.applyOutcome({ ...res })).ok, true); assert.equal((await s.get(r.reportId)).status, "needs_technician", "a final report is never re-opened or re-closed"); void a;
});

test("S5-J9 only one live repair per device+fix: a second report for the same device waits for a human instead of queueing a duplicate", async () => {
  const s = await setup(); const r1 = await s.submit(), r2 = await s.submit(); const a1 = await s.approveBy(r1.reportId); assert.equal(a1.status, "queued");
  const a2 = await s.approveBy(r2.reportId, s.w.P.tech2); assert.equal(a2.status, "needs_technician"); assert.equal(a2.reason, "execution_already_queued");
});

test("S5-J10 scheduler + REAL core: a result whose hook failed is applied by the scheduled run (audited), a second run is a no-op, and another company is untouched", async () => {
  const s = await setup(); const r = await s.submit(); await s.approveBy(r.reportId); const { r: res } = await s.run(); assert.equal(res.outcome, "close"); assert.equal((await s.get(r.reportId)).status, "queued");
  const sch = createReconcileScheduler({ store: s.w.store, core: s.core, listTenants: async () => [T, "globex-inc"], auditStrict: async (e) => s.w.chain.append(e), audit: s.w.chain.sink, now: s.w.now });
  const out = await sch.runOnce(); assert.deepEqual(out.results.map((x) => [x.tenantId, x.status]), [[T, "ok"], ["globex-inc", "ok"]]); assert.equal((await s.get(r.reportId)).status, "resolved");
  assert.deepEqual((await s.types("reconcile_finished")).map((e) => [e.tenantId, e.data.applied]), [[T, 1], ["globex-inc", 0]]); assert.equal((await s.types("reconcile_started")).length, 2);
  await sch.runOnce(); assert.equal((await s.types("report_outcome")).length, 1, "applied exactly once");
});
