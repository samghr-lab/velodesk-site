/* Owner decision 2026-11-25, D2.10 option C: the nonce is created at the ACTUAL START of execution, not at approval. [simulated]: in-memory CAS store, fake clock, Node crypto as the device. */
import test from "node:test";
import assert from "node:assert/strict";
import { world, T, req, resultFor, newRunId } from "./helpers/attack-world.mjs";
import { createRunStart, MAX_REISSUES, runKey } from "../lib/authority/run-start.mjs";
import { CHALLENGE_TTL_MS } from "../lib/integrity/signed-result.mjs";

const iso = (w) => new Date(w.clock.t).toISOString();
async function setup({ auditStrict, maxReissues } = {}) {
  const w = await world();
  const rs = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: auditStrict || ((e) => w.chain.append(e)), audit: w.chain.sink, now: w.now, maxReissues });
  const r = await req(w, w.P.tech1, "dns", { idempotencyKey: "rs-" + Math.random() });
  assert.equal((await w.authority.decide(T, r.approvalId, { approverPersonId: w.P.tech2, decision: "approve" })).ok, true);
  const runId = newRunId();
  const begin = (o = {}) => rs.beginRun(T, { approvalId: r.approvalId, runId, deviceId: w.deviceId, fixId: "dns", ticketId: 7, requesterRef: w.P.tech1, ...o });
  const accept = (nonce, o = {}) => rs.acceptResult(T, resultFor(w.dk, w.deviceId, runId, "dns", nonce, { issuedAt: iso(w), ...o }), { runId, fixId: "dns" });
  return { w, rs, r, runId, begin, accept };
}
const types = async (w, t) => { await w.chain.flush(); return (await w.chain.entries()).filter((e) => e.type === t); };

test("RS-01 the nonce does not exist at approval: it is created only when the run starts, and the approval can wait longer than the challenge TTL", async () => {
  const s = await setup();
  assert.equal((await types(s.w, "challenge_issued")).length, 0, "approval alone issues no challenge");
  s.w.clock.t += 3 * 3600_000; /* 3 h in the queue: far beyond the 15 min challenge TTL, inside the 24 h normal window */
  const b = await s.begin(); assert.equal(b.ok, true, JSON.stringify(b));
  assert.equal(new Date(b.expiresAt).getTime() - s.w.clock.t, CHALLENGE_TTL_MS, "the challenge is fresh and keeps the 15 min ceiling");
  assert.equal((await s.accept(b.nonce)).ok, true);
});
test("RS-02 starting after the approval window closed is refused (and nothing is issued)", async () => {
  const s = await setup(); s.w.clock.t += 25 * 3600_000;
  const b = await s.begin(); assert.equal(b.ok, false); assert.match(b.reason, /^permit_expired$|^window_closed$/);
  assert.equal((await types(s.w, "challenge_issued")).length, 0);
});
test("RS-03 a lost response is safe: the same run can ask again (re-issue) up to the limit, each re-issue is audited, then reissue_limit", async () => {
  const s = await setup(); const first = await s.begin(); assert.equal(first.ok, true); assert.equal(first.reissue, 0);
  const nonces = new Set([first.nonce]);
  for (let i = 1; i <= MAX_REISSUES; i++) { const b = await s.begin(); assert.equal(b.ok, true, "reissue " + i); assert.equal(b.reissue, i); nonces.add(b.nonce); }
  assert.equal(nonces.size, MAX_REISSUES + 1);
  const over = await s.begin(); assert.equal(over.ok, false); assert.equal(over.reason, "reissue_limit");
  assert.equal((await types(s.w, "challenge_reissued")).length, MAX_REISSUES);
  assert.equal((await types(s.w, "challenge_refused")).length, 1);
});
test("RS-04 the re-issue limit cannot be raised by the caller (only lowered)", async () => {
  const s = await setup({ maxReissues: 99 }); for (let i = 0; i <= MAX_REISSUES; i++) assert.equal((await s.begin()).ok, true);
  assert.equal((await s.begin()).reason, "reissue_limit");
  const s2 = await setup({ maxReissues: 1 }); assert.equal((await s2.begin()).ok, true); assert.equal((await s2.begin()).ok, true); assert.equal((await s2.begin()).reason, "reissue_limit");
});
test("RS-05 after the first valid result the run is SETTLED: a second open nonce is useless, a re-issue is refused, and the extra result is audited", async () => {
  const s = await setup(); const a = await s.begin(), b = await s.begin();
  assert.equal((await s.accept(a.nonce)).ok, true);
  const late = await s.accept(b.nonce); assert.equal(late.ok, false); assert.equal(late.reason, "run_settled");
  assert.equal((await s.begin()).reason, "run_settled");
  assert.equal((await types(s.w, "run_settled")).length, 1);
  assert.ok((await types(s.w, "result_rejected")).some((e) => e.data.reason === "run_settled"));
  assert.equal((await s.w.store.get(runKey(T, s.runId))).value.state, "settled");
});
test("RS-06 two valid results with two different nonces race: exactly one settles", async () => {
  const s = await setup(); const a = await s.begin(), b = await s.begin();
  const res = await Promise.all([s.accept(a.nonce), s.accept(b.nonce), s.accept(a.nonce), s.accept(b.nonce)]);
  assert.equal(res.filter((x) => x.ok).length, 1, JSON.stringify(res.map((x) => x.reason)));
  assert.equal((await types(s.w, "run_settled")).length, 1);
});
test("RS-07 the permit is still single-use: another runId cannot start from the same approval; a different approval/device/fix is refused", async () => {
  const s = await setup(); assert.equal((await s.begin()).ok, true);
  const other = await s.rs.beginRun(T, { approvalId: s.r.approvalId, runId: newRunId(), deviceId: s.w.deviceId, fixId: "dns", ticketId: 7, requesterRef: s.w.P.tech1 }); assert.equal(other.reason, "permit_already_used");
  assert.equal((await s.begin({ fixId: "audio" })).ok, false);
  assert.equal((await s.begin({ deviceId: "dv_" + "0".repeat(32) })).ok, false);
  assert.equal((await s.begin({ requesterRef: s.w.P.lead1 })).ok, false);
});
test("RS-08 fail-closed: no audit, no RE-issue (the first issue is guarded by the permit spend audit)", async () => {
  const w0 = await world(); assert.throws(() => createRunStart({ store: w0.store, authority: w0.authority, devices: w0.devices }), /auditStrict/);
  const w = await world(); const t = { down: false };
  const rs = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: async (e) => { if (t.down) throw new Error("audit down"); return w.chain.append(e); }, now: w.now });
  const r = await req(w, w.P.tech1, "dns", { idempotencyKey: "fc" }); await w.authority.decide(T, r.approvalId, { approverPersonId: w.P.tech2, decision: "approve" });
  const runId = newRunId(), a = { approvalId: r.approvalId, runId, deviceId: w.deviceId, fixId: "dns", ticketId: 7, requesterRef: w.P.tech1 };
  assert.equal((await rs.beginRun(T, a)).ok, true); t.down = true;
  assert.equal((await rs.beginRun(T, a)).reason, "audit_unavailable");
  const issued = (await w.store.list("chal/")).length; assert.equal(issued, 1, "no second challenge was created");
});
test("RS-09 fail-closed settle: if the audit is down the result is NOT accepted", async () => {
  const w = await world(); const t = { down: false };
  const rs = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: async (e) => { if (t.down) throw new Error("audit down"); return w.chain.append(e); }, now: w.now });
  const r = await req(w, w.P.tech1, "dns", { idempotencyKey: "fc2" }); await w.authority.decide(T, r.approvalId, { approverPersonId: w.P.tech2, decision: "approve" });
  const runId = newRunId(), b = await rs.beginRun(T, { approvalId: r.approvalId, runId, deviceId: w.deviceId, fixId: "dns", ticketId: 7, requesterRef: w.P.tech1 }); t.down = true;
  const res = await rs.acceptResult(T, resultFor(w.dk, w.deviceId, runId, "dns", b.nonce, { issuedAt: iso(w) }), { runId, fixId: "dns" });
  assert.equal(res.reason, "audit_unavailable"); assert.equal((await w.store.get(runKey(T, runId))).value.state, "open", "run not settled");
});
test("RS-10 a result for a run that never started, or for another device/fix, is refused", async () => {
  const s = await setup(); const b = await s.begin();
  assert.equal((await s.rs.acceptResult(T, resultFor(s.w.dk, s.w.deviceId, newRunId(), "dns", b.nonce, { issuedAt: iso(s.w) }), { runId: newRunId(), fixId: "dns" })).reason, "run_not_started");
  assert.equal((await s.rs.acceptResult(T, resultFor(s.w.dk, s.w.deviceId, s.runId, "dns", b.nonce, { issuedAt: iso(s.w) }), { runId: s.runId, fixId: "audio" })).reason, "run_mismatch");
});
test("RS-11 a revoked device cannot start or finish a run", async () => {
  const s = await setup(); const b = await s.begin(); await s.w.devices.revoke({ deviceId: s.w.deviceId, actor: "admin:ali" });
  assert.equal((await s.accept(b.nonce)).ok, false); assert.equal((await s.begin()).ok, false);
});
test("RS-12 a RE-issue after the approval window closed is refused even though the permit was already spent (the spend replay does not check the window)", async () => {
  const s = await setup(); assert.equal((await s.begin()).ok, true);
  s.w.clock.t += 25 * 3600_000; assert.equal((await s.begin()).reason, "window_closed");
});
test("RS-13 a settled run leaves the other open nonce UNBURNED (refused before verification), and run_settled is on the chain by the time acceptResult returns", async () => {
  const s = await setup(); const a = await s.begin(), b = await s.begin(); assert.equal((await s.accept(a.nonce)).ok, true);
  const chal = async () => (await s.w.store.list("chal/")).map((e) => e.value.state).sort();
  assert.deepEqual(await chal(), ["open", "used"]); assert.equal((await s.accept(b.nonce)).reason, "run_settled"); assert.deepEqual(await chal(), ["open", "used"], "the second nonce was not consumed");
  const s2 = await setup(); const c = await s2.begin(); await s2.accept(c.nonce);
  assert.equal((await s2.w.chain.entries()).filter((e) => e.type === "run_settled").length, 1, "awaited, not fire-and-forget");
});
test("RS-14 one runId cannot be driven by two different approvals", async () => {
  const s = await setup(); assert.equal((await s.begin()).ok, true);
  const r2 = await req(s.w, s.w.P.tech1, "dns", { idempotencyKey: "rs14b" }); await s.w.authority.decide(T, r2.approvalId, { approverPersonId: s.w.P.tech2, decision: "approve" });
  const x = await s.begin({ approvalId: r2.approvalId }); assert.equal(x.ok, false); assert.equal(x.reason, "run_mismatch");
});
test("RS-15 run_settled is AWAITED: with a slow audit sink it is already on the chain when acceptResult returns", async () => {
  const w = await world(); const slow = async (e) => { if (e.type === "run_settled") await new Promise((r) => setTimeout(r, 25)); return w.chain.append(e); };
  const rs = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: slow, now: w.now });
  const r = await req(w, w.P.tech1, "dns", { idempotencyKey: "rs15" }); await w.authority.decide(T, r.approvalId, { approverPersonId: w.P.tech2, decision: "approve" });
  const runId = newRunId(), b = await rs.beginRun(T, { approvalId: r.approvalId, runId, deviceId: w.deviceId, fixId: "dns", ticketId: 7, requesterRef: w.P.tech1 });
  assert.equal((await rs.acceptResult(T, resultFor(w.dk, w.deviceId, runId, "dns", b.nonce, { issuedAt: iso(w) }), { runId, fixId: "dns" })).ok, true);
  assert.equal((await w.chain.entries()).filter((e) => e.type === "run_settled").length, 1);
});
