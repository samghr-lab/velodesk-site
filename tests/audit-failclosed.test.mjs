/* Owner decisions 2026-11-25 (D5.2 / D5.4 / D5.10): audit-first fail-closed for authority-GRANTING decisions, a record of every refused spend, and an explicit flag
   for manual approvals made under an expired matrix. Evidence level: [simulated] in-memory CAS store; real storage atomicity is a precondition (C1-C3). */
import test from "node:test"; import assert from "node:assert/strict";
import { world, req, spend, matrixFor, signMatrix, T, newRunId } from "./helpers/attack-world.mjs";
import { createPermitAuthority } from "../lib/authority/authority.mjs";
import { byId } from "../lib/fix/catalog.mjs";
const MIN = 60_000, HOUR = 60 * MIN;
const act = (w, m = matrixFor(w)) => w.matrices.activate(signMatrix(m, w.sk.privateKeyPem), T);
const rq = (w, who, fix, o = {}) => req(w, who, fix, { command: byId[fix].cmd, ...o });
const decide = (w, id, who, decision = "approve") => w.authority.decide(T, id, { approverPersonId: who, decision });
const down = (w) => { const real = w.chain.append; w.chain.append = async () => { throw new Error("audit store down"); }; return () => { w.chain.append = real; }; };
const types = async (w) => { await w.chain.flush(); return (await w.chain.entries()).map((e) => e.type); };
const entries = async (w, type) => { await w.chain.flush(); return (await w.chain.entries()).filter((e) => e.type === type); };

test("AFC-01 approve with the audit store down: NO approval, the request stays pending, and it works once the audit is back", async () => {
  const w = await world(); const r = await rq(w, w.P.tech1, "audio"); const up = down(w);
  const d = await decide(w, r.approvalId, w.P.lead1); assert.deepEqual([d.ok, d.reason], [false, "audit_unavailable"]);
  assert.equal((await w.authority.readAgentApproval(T, r.approvalId)).state, "pending"); up();
  assert.equal((await decide(w, r.approvalId, w.P.lead1)).ok, true);
});
test("AFC-02 spend with the audit store down: NO spend, the permit stays approved (not burnt), and can be spent when the audit is back", async () => {
  const w = await world(); const r = await rq(w, w.P.tech1, "audio"); await decide(w, r.approvalId, w.P.lead1); const run = newRunId(); const up = down(w);
  const s = await spend(w, r.approvalId, run, w.P.tech1); assert.deepEqual([s.spent, s.reason], [false, "audit_unavailable"]);
  assert.equal((await w.authority.readAgentApproval(T, r.approvalId)).state, "approved"); up();
  assert.equal((await spend(w, r.approvalId, run, w.P.tech1)).spent, true);
  assert.equal((await entries(w, "permit_spent")).length, 1);
});
test("AFC-03 a standing grant with the audit store down: the request stays PENDING (no standing approval without a trace)", async () => {
  const w = await world(); await act(w); const up = down(w); const r = await req(w, w.P.tech1, "dns");
  assert.equal((await w.authority.readAgentApproval(T, r.approvalId)).state, "pending"); up();
  const r2 = await req(w, w.P.tech1, "dns"); assert.equal((await w.authority.readAgentApproval(T, r2.approvalId)).state, "approved");
  assert.equal((await entries(w, "standing_authorized")).length, 1);
});
test("AFC-04 restrictive decisions are NOT blocked by an audit outage: deny and revoke still work (a permit can always be killed)", async () => {
  const w = await world(); const a = await rq(w, w.P.tech1, "audio"); const b = await rq(w, w.P.tech1, "audio"); await decide(w, b.approvalId, w.P.lead1); const up = down(w);
  assert.equal((await decide(w, a.approvalId, w.P.lead1, "deny")).ok, true);
  assert.equal((await w.authority.revoke(T, b.approvalId, { actorPersonId: w.P.admin })).ok, true); up();
});
test("AFC-05 audit comes BEFORE the effect: when the record is written the approval is still pending / still approved", async () => {
  const w = await world(); const seen = []; const real = w.chain.append;
  const r = await rq(w, w.P.tech1, "audio"); w.chain.append = async (e) => { seen.push([e.type, (await w.authority.readAgentApproval(T, r.approvalId)).state]); return real(e); };
  await decide(w, r.approvalId, w.P.lead1); await spend(w, r.approvalId, newRunId(), w.P.tech1);
  assert.deepEqual(seen.filter(([t]) => t === "approval_decision_intent" || t === "permit_spent"), [["approval_decision_intent", "pending"], ["permit_spent", "approved"]]);
});
test("AFC-06 an audited approval that loses a CAS race is declared superseded, never left as a claim of an effect that did not happen (deterministic: both audits land before either effect)", async () => {
  const w = await world(); const r = await rq(w, w.P.tech1, "audio"); const real = w.chain.append; let waiting = [], gate; const open = new Promise((res) => { gate = res; });
  w.chain.append = async (e) => { if (e.type === "approval_decision_intent") { waiting.push(1); if (waiting.length === 2) gate(); await open; } return real(e); };
  const [x, y] = await Promise.all([decide(w, r.approvalId, w.P.lead1), decide(w, r.approvalId, w.P.lead2)]); w.chain.append = real;
  assert.deepEqual([x.ok, y.ok].sort(), [false, true]);
  assert.equal((await entries(w, "approval_decision_intent")).length, 2); assert.equal((await entries(w, "approval_decided")).length, 1); assert.equal((await entries(w, "approval_decision_superseded")).length, 1);
});
test("AFC-06b the same for a spend: two runs race for one permit, both audits land first, exactly one spends, the loser is recorded as superseded", async () => {
  const w = await world(); const r = await rq(w, w.P.tech1, "audio"); await decide(w, r.approvalId, w.P.lead1); const real = w.chain.append; let n = 0, gate; const open = new Promise((res) => { gate = res; });
  w.chain.append = async (e) => { if (e.type === "permit_spent") { if (++n === 2) gate(); await open; } return real(e); };
  const [x, y] = await Promise.all([spend(w, r.approvalId, newRunId(), w.P.tech1), spend(w, r.approvalId, newRunId(), w.P.tech1)]); w.chain.append = real;
  assert.deepEqual([x.spent, y.spent].sort(), [false, true]); assert.equal((await entries(w, "permit_spent")).length, 2); assert.equal((await entries(w, "permit_spend_superseded")).length, 1);
});
test("AFC-07 every refused spend of a KNOWN approval is recorded with its reason; a replay is recorded and adds no second permit_spent; unknown ids are NOT recorded", async () => {
  const w = await world(); const r = await rq(w, w.P.tech1, "audio"); await decide(w, r.approvalId, w.P.lead1); const run1 = newRunId();
  assert.equal((await spend(w, r.approvalId, run1, w.P.tech1)).spent, true);
  const spent0 = (await entries(w, "permit_spent")).length;
  w.clock.t += 5 * MIN;
  const other = await spend(w, r.approvalId, newRunId(), w.P.tech1), asOther = await spend(w, r.approvalId, newRunId(), w.P.tech2), same = await spend(w, r.approvalId, run1, w.P.tech1);
  const badTicket = await w.authority.spendAgentApproval(T, { approvalId: r.approvalId, ticketId: 999, deviceRef: w.deviceId, runId: newRunId(), requesterRef: w.P.tech1 });
  const unknown = await w.authority.spendAgentApproval(T, { approvalId: "AP-" + "0".repeat(32), ticketId: 7, deviceRef: w.deviceId, runId: newRunId(), requesterRef: w.P.tech1 });
  assert.deepEqual([other.spent, other.reason, asOther.spent, same.spent, same.replay, badTicket.reason, unknown.reason], [false, "already_used", false, true, true, "ticket_mismatch", "not_found"]);
  const rej = (await entries(w, "permit_spend_rejected")).map((e) => e.data.reason);
  assert.deepEqual(rej.sort(), ["already_used", "already_used", "ticket_mismatch"]);
  assert.equal((await entries(w, "permit_spend_replay")).length, 1); assert.equal((await entries(w, "permit_spent")).length, spent0);
});
test("AFC-08 an EXPIRED approval and a not-approved one are recorded as rejected spends too", async () => {
  const w = await world(); const r = await rq(w, w.P.tech1, "audio"); assert.equal((await spend(w, r.approvalId, newRunId(), w.P.tech1)).reason, "not_approved");
  await decide(w, r.approvalId, w.P.lead1); w.clock.t += 25 * HOUR; assert.equal((await spend(w, r.approvalId, newRunId(), w.P.tech1)).reason, "expired");
  assert.deepEqual((await entries(w, "permit_spend_rejected")).map((e) => e.data.reason), ["not_approved", "expired"]);
});
test("AFC-09 D5.10: under an EXPIRED matrix a manual NORMAL approval still works and is FLAGGED in the audit (decision and spend); no flag under a valid matrix or no matrix", async () => {
  const w = await world(); await act(w, matrixFor(w, { notAfter: w.clock.t + HOUR }));
  const ok = await rq(w, w.P.tech1, "audio"); await decide(w, ok.approvalId, w.P.lead1); assert.equal((await entries(w, "approval_decided")).at(-1).data.underExpiredMatrix, undefined);
  w.clock.t += 2 * HOUR; assert.equal((await w.matrices.status(T)).state, "expired");
  const r = await rq(w, w.P.tech1, "audio", { idempotencyKey: "late" }); assert.equal((await decide(w, r.approvalId, w.P.lead1)).ok, true);
  const d = (await entries(w, "approval_decided")).at(-1); assert.equal(d.data.underExpiredMatrix, true); assert.equal(d.data.flag, "approved under expired matrix");
  assert.equal((await spend(w, r.approvalId, newRunId(), w.P.tech1)).spent, true); { const ps = (await entries(w, "permit_spent")).at(-1).data; assert.equal(ps.underExpiredMatrix, true); assert.equal(ps.flag, "approved under expired matrix"); }
  const none = await world(); const n = await rq(none, none.P.tech1, "audio"); await decide(none, n.approvalId, none.P.lead1); assert.equal((await none.matrices.status(T)).state, "none"); assert.equal((await entries(none, "approval_decided")).at(-1).data.flag, undefined);
});
test("AFC-10 D5.10 limit: a SENSITIVE fix still needs a named approver from a VALID matrix - an expired matrix names nobody, so it is still refused (no security control weakened)", async () => {
  const w = await world(); await act(w, matrixFor(w, { notAfter: w.clock.t + HOUR })); w.clock.t += 2 * HOUR;
  const r = await rq(w, w.P.tech1, "network"); const d = await decide(w, r.approvalId, w.P.lead1); assert.deepEqual([d.ok, d.reason], [false, "not_a_named_approver"]);
});
test("AFC-11 the authority refuses to start without an awaited strict audit (no silent fallback to best-effort)", async () => {
  const w = await world(); assert.throws(() => createPermitAuthority({ store: w.store, persons: w.persons, matrices: w.matrices, devices: w.devices, classify: (f) => ({ allowed: true }), now: w.now, audit: w.chain.sink }), /auditStrict/);
});
