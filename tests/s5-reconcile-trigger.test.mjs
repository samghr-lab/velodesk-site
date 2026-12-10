/* S5: reconcile trigger adapter. Evidence: [simulated] fake scheduler/clock. No real cron, no deployment: see docs/design/S5-device-agent-status.md section L. */
import test from "node:test"; import assert from "node:assert/strict";
import fs from "node:fs"; import path from "node:path";
import { createReconcileTrigger } from "../lib/platform/reconcile-trigger.mjs";
const sched = (f) => ({ runOnce: f || (async () => ({ results: [{ tenantId: "acme-corp", status: "ok" }, { tenantId: "globex-inc", status: "failed" }] })) });
test("S5-T1 off by default: no env flag (or any value but '1') -> nothing runs, the platform provider is never even called", async () => {
  let called = 0; for (const env of [{}, { VD_RECONCILE_ENABLED: "true" }, { VD_RECONCILE_ENABLED: "0" }, { VD_RECONCILE_ENABLED: " 1" }]) {
    const t = createReconcileTrigger({ env, getScheduler: async () => { called++; return sched(); } }); assert.deepEqual(await t.handle(), { ok: true, ran: false, reason: "disabled" }); }
  assert.equal(called, 0); });
test("S5-T2 enabled but not wired -> refuses (not_wired), never throws", async () => { assert.deepEqual(await createReconcileTrigger({ env: { VD_RECONCILE_ENABLED: "1" } }).handle(), { ok: false, ran: false, reason: "not_wired" }); });
test("S5-T3 enabled + wired: runs once, returns only counts per status (no tenant data, no secrets)", async () => {
  const r = await createReconcileTrigger({ env: { VD_RECONCILE_ENABLED: "1" }, getScheduler: async () => sched() }).handle();
  assert.deepEqual(r, { ok: true, ran: true, companies: 2, by: { ok: 1, failed: 1 } }); assert.doesNotMatch(JSON.stringify(r), /acme|globex/); });
test("S5-T4 errors are contained: provider/scheduler failure -> ok:false with a fixed reason, no message leaks, no throw", async () => {
  for (const g of [async () => { throw new Error("secret-connection-string"); }, async () => sched(async () => { throw new Error("secret-connection-string"); }), async () => null]) {
    const r = await createReconcileTrigger({ env: { VD_RECONCILE_ENABLED: "1" }, getScheduler: g }).handle(); assert.equal(r.ok, false); assert.doesNotMatch(JSON.stringify(r), /secret/); } });
test("S5-T5 double-fired cron: concurrent call -> already_running; a second call within the minimum gap -> too_soon; after the gap it runs again", async () => {
  let open; const p = new Promise((r) => { open = r; }); let n = 0, clock = 1_000_000;
  const t = createReconcileTrigger({ env: { VD_RECONCILE_ENABLED: "1" }, now: () => clock, getScheduler: async () => sched(async () => { n++; await p; return { results: [] }; }) });
  const a = t.handle(); await new Promise((r) => setTimeout(r, 10)); assert.equal((await t.handle()).reason, "already_running"); open(); assert.equal((await a).ran, true); assert.equal(n, 1);
  assert.equal((await t.handle()).reason, "too_soon"); clock += 21_000; assert.equal((await t.handle()).ran, true); assert.equal(n, 2); });
test("S5-T6 nothing is deployed by this change: no scheduled function exists in netlify/functions, and no config schedule", () => {
  const root = path.resolve(import.meta.dirname, ".."); const fns = fs.readdirSync(path.join(root, "netlify/functions"));
  assert.equal(fns.filter((f) => /reconcile/i.test(f)).length, 0); for (const f of fns) assert.doesNotMatch(fs.readFileSync(path.join(root, "netlify/functions", f), "utf8"), /schedule\s*:\s*["'`]/, f);
  assert.doesNotMatch(fs.readFileSync(path.join(root, "netlify.toml"), "utf8"), /schedule\s*=/); });
