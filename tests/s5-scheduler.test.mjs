/* S5: reconciliation scheduler. Evidence: [simulated] memory store, fake clock, fake/real core. Not a real cron, not a real multi-instance deployment. */
import test from "node:test"; import assert from "node:assert/strict";
import { createMemoryStore } from "../lib/store/cas-store.mjs"; import { createReconcileScheduler } from "../lib/platform/reconcile-scheduler.mjs";
const mk = (o = {}) => { const store = o.store || createMemoryStore(), clock = o.clock || { t: 1_800_000_000_000 }, log = [], calls = [], ev = [];
  const core = { reconcile: o.reconcile || (async ({ tenantId }) => { calls.push(tenantId); return { ok: true, applied: 1, requeued: 0, failed: 0 }; }) };
  const s = createReconcileScheduler({ store, core, listTenants: o.list || (async () => ["acme-corp", "globex-inc", "initech-co"]), auditStrict: o.audit || (async (e) => { log.push(e); }), audit: (e) => ev.push(e), now: () => clock.t, opts: o.opts, instanceId: o.id });
  return { s, store, clock, log, calls, ev }; };
const gate = () => { let open; const p = new Promise((r) => { open = r; }); return { p, open }; };

test("S5-R1 isolation: a failing company does not stop or touch the others; every run has a started+finished audit entry; failures back off and then retry", async () => {
  const w = mk({ reconcile: async ({ tenantId }) => { if (tenantId === "globex-inc") throw new Error("boom"); return { ok: true, applied: 2, requeued: 1, failed: 0 }; } });
  const r = await w.s.runOnce(); assert.deepEqual(r.results.map((x) => [x.tenantId, x.status]), [["acme-corp", "ok"], ["globex-inc", "failed"], ["initech-co", "ok"]]);
  assert.deepEqual(w.log.map((e) => e.type + ":" + e.tenantId), ["reconcile_started:acme-corp", "reconcile_finished:acme-corp", "reconcile_started:globex-inc", "reconcile_finished:globex-inc", "reconcile_started:initech-co", "reconcile_finished:initech-co"]);
  const bad = w.log.find((e) => e.type === "reconcile_finished" && e.tenantId === "globex-inc"); assert.deepEqual([bad.ok, bad.error], [false, "exception"]); const okf = w.log.find((e) => e.type === "reconcile_finished" && e.tenantId === "acme-corp"); assert.deepEqual([okf.applied, okf.requeued, okf.failedItems, okf.ok], [2, 1, 0, true]);
  assert.equal((await w.s.stateOf("globex-inc")).consecutiveFailures, 1); assert.equal((await w.s.stateOf("acme-corp")).consecutiveFailures, 0);
  assert.equal((await w.s.runOnce()).results.find((x) => x.tenantId === "globex-inc").status, "backoff", "no hammering of a failing company"); assert.equal((await w.s.runOnce()).results.find((x) => x.tenantId === "acme-corp").status, "ok", "healthy companies keep running");
  w.clock.t += 61_000; assert.equal((await w.s.runOnce()).results.find((x) => x.tenantId === "globex-inc").status, "failed"); assert.equal((await w.s.stateOf("globex-inc")).consecutiveFailures, 2);
  const s2 = await w.s.stateOf("globex-inc"); w.clock.t += 61_000; assert.equal((await w.s.runOnce()).results.find((x) => x.tenantId === "globex-inc").status, "backoff", "back-off doubles: 2 min after the 2nd failure"); assert.ok(s2.nextAt - w.clock.t + 61_000 >= 120_000 - 1);
});

test("S5-R2 no overlap: two scheduler instances on the same store never run the same company at once; a live lease blocks, an expired lease is taken over", async () => {
  const store = createMemoryStore(), clock = { t: 1_800_000_000_000 }, g = gate(), started = []; let n = 0;
  const slow = async ({ tenantId }) => { started.push(tenantId); n++; await g.p; return { ok: true, applied: 0, requeued: 0, failed: 0 }; };
  const A = mk({ store, clock, reconcile: slow, id: "A", list: async () => ["acme-corp"] }), B = mk({ store, clock, reconcile: slow, id: "B", list: async () => ["acme-corp"] });
  const pa = A.s.runOnce(); await new Promise((r) => setTimeout(r, 20)); const rb = await B.s.runOnce(); assert.equal(rb.results[0].status, "busy"); assert.equal(n, 1); g.open(); assert.equal((await pa).results[0].status, "ok");
  assert.equal(await store.get("sched/lease/acme-corp"), null, "lease released after the run");
  // crashed holder: lease in the future blocks, expired lease is taken over
  await store.putIfNew("sched/lease/acme-corp", { holder: "dead", runId: "rc_dead", until: clock.t + 60_000 }); const C = mk({ store, clock, list: async () => ["acme-corp"] }); assert.equal((await C.s.runOnce()).results[0].status, "busy");
  clock.t += 5 * 60_000 + 1; assert.equal((await C.s.runOnce()).results[0].status, "ok", "expired lease taken over"); assert.equal(C.calls.length, 1);
  // in-process re-entrancy
  const g2 = gate(), D = mk({ reconcile: async () => { await g2.p; return { ok: true, applied: 0, requeued: 0, failed: 0 }; }, list: async () => ["acme-corp"] }); const p1 = D.s.runOnce(); await new Promise((r) => setTimeout(r, 10)); assert.equal((await D.s.runOnce()).skipped, "already_running_in_process"); g2.open(); await p1;
});

test("S5-R3 fail closed: audit sink down -> the company is NOT reconciled; the finish-audit failure is recorded, not hidden; a hung reconcile times out and KEEPS its lease until it expires (no overlap with a run that cannot be cancelled)", async () => {
  const down = mk({ audit: async () => { throw new Error("down"); } }); const r = await down.s.runOnce(); assert.ok(r.results.every((x) => x.status === "audit_unavailable")); assert.equal(down.calls.length, 0); assert.equal(await down.store.get("sched/lease/acme-corp"), null);
  const flaky = mk({ audit: async (e) => { if (e.type === "reconcile_finished") throw new Error("down"); }, list: async () => ["acme-corp"] }); await flaky.s.runOnce(); assert.equal((await flaky.s.stateOf("acme-corp")).finishAudited, false); assert.ok(flaky.ev.some((e) => e.type === "reconcile_finish_not_audited"));
  const hung = mk({ reconcile: () => new Promise(() => {}), list: async () => ["acme-corp"], opts: { runTimeoutMs: 30 } }); const h = await hung.s.runOnce(); assert.equal(h.results[0].status, "failed"); assert.equal(hung.log.find((e) => e.type === "reconcile_finished").error, "timeout"); assert.ok(await hung.store.get("sched/lease/acme-corp"), "a hung reconcile may still be running: its lease is kept, not released");
  hung.clock.t += 120_000; assert.equal((await hung.s.runOnce()).results[0].status, "busy", "back-off is over but the lease still protects against the hung run"); hung.clock.t += 5 * 60_000; assert.equal((await hung.s.runOnce()).results[0].status, "failed", "after the lease expired it is retried (and times out again)");
});

test("S5-R4 input hardening: bad tenant ids are skipped (never passed to reconcile); a failing or non-array tenant list is reported, not thrown; core refusals count as failure", async () => {
  const w = mk({ list: async () => ["acme-corp", "../x", "", 5, "a b", "acme-corp"] }); const r = await w.s.runOnce(); assert.deepEqual(w.calls, ["acme-corp"], "once, valid only"); assert.equal(r.results.filter((x) => x.status === "skipped_bad_tenant").length, 4);
  assert.equal((await mk({ list: async () => { throw new Error("x"); } }).s.runOnce()).ok, false); assert.equal((await mk({ list: async () => "acme-corp" }).s.runOnce()).ok, false);
  const refused = mk({ reconcile: async () => ({ ok: false, error: "unavailable" }), list: async () => ["acme-corp"] }); assert.equal((await refused.s.runOnce()).results[0].status, "failed"); const partial = mk({ reconcile: async () => ({ ok: true, applied: 1, requeued: 0, failed: 2 }), list: async () => ["acme-corp"] }); assert.equal((await partial.s.runOnce()).results[0].status, "failed", "partial failure is not success");
});
