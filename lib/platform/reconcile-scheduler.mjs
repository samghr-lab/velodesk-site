/* S5: the reconciliation scheduler. It does not decide anything: it only calls core.reconcile({tenantId}) for each company, safely.
   - isolation: one company at a time, each in its own try/catch; a failing or slow company never blocks or touches another; core.reconcile itself is tenant-scoped
   - no overlap: a per-company LEASE (CAS record with an expiry) so that any number of triggers/instances (cron, retries, two servers) never run the same company at once;
     an expired lease (crashed holder) is taken over with CAS; a holder only ever releases its own lease. reconcile is idempotent, so a rare overlap after a lease expiry is still harmless
   - audit: every run is recorded with a STRICT audit entry before it starts and after it ends (counts, duration, ok/failed). If the audit sink is down the company is skipped (fail closed)
   - health: per-company state record (last run, consecutive failures) with exponential back-off; failures are visible, never swallowed
   - the trigger itself (a platform cron / Netlify scheduled function / Task Scheduler) is NOT part of this module: it must call runOnce() (see docs); `start()` is only an in-process timer for single-instance use */
import crypto from "node:crypto";
const TENANT = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/;
export const SCHED_DEFAULTS = Object.freeze({ leaseMs: 5 * 60_000, runTimeoutMs: 4 * 60_000, backoffBaseMs: 60_000, backoffMaxMs: 30 * 60_000, maxTenantsPerRun: 500 });
export function createReconcileScheduler({ store, core, listTenants, auditStrict, audit = () => {}, now = () => Date.now(), opts = {}, instanceId = "i_" + crypto.randomBytes(6).toString("hex") } = {}) {
  for (const [k, v] of Object.entries({ store, core, listTenants, auditStrict })) if (!v) throw new Error(k + " required");
  const o = { ...SCHED_DEFAULTS, ...opts }, ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* never changes a decision */ } };
  const strict = async (e) => { try { await auditStrict({ ts: now(), ...e }); return true; } catch { return false; } };
  const lk = (t) => "sched/lease/" + t, sk = (t) => "sched/state/" + t; let running = false, timer = null;
  async function acquire(t, runId) {
    for (let i = 0; i < 8; i++) {
      const e = await store.get(lk(t)), v = { holder: instanceId, runId, until: now() + o.leaseMs };
      if (!e) { if (await store.putIfNew(lk(t), v)) return true; continue; }
      if (e.value.until > now()) return false; // a live lease: someone else is on it
      if (await store.putIfMatch(lk(t), v, e.etag)) return true; // expired (crashed holder): taken over
    } return false;
  }
  async function release(t, runId) { const e = await store.get(lk(t)); if (e && e.value.runId === runId) await store.deleteIfMatch(lk(t), e.etag); }
  async function setState(t, fn) { for (let i = 0; i < 8; i++) { const e = await store.get(sk(t)), nv = fn(e ? e.value : { consecutiveFailures: 0 }); if (e ? await store.putIfMatch(sk(t), nv, e.etag) : await store.putIfNew(sk(t), nv)) return nv; } return null; }
  const withTimeout = (p, ms) => new Promise((res, rej) => { const h = setTimeout(() => rej(new Error("timeout")), ms); p.then((v) => { clearTimeout(h); res(v); }, (e) => { clearTimeout(h); rej(e); }); });
  async function runTenant(t) {
    let keepLease = false; // a timed-out reconcile cannot be cancelled and may still be running: its lease is NOT released, it expires by itself (leaseMs > runTimeoutMs), so the next trigger cannot overlap it
    if (typeof t !== "string" || !TENANT.test(t)) return { tenantId: String(t).slice(0, 40), status: "skipped_bad_tenant" };
    const st = await store.get(sk(t)); if (st && st.value.nextAt && st.value.nextAt > now()) return { tenantId: t, status: "backoff" };
    const runId = "rc_" + crypto.randomBytes(8).toString("hex");
    if (!(await acquire(t, runId))) { ev("reconcile_skipped_busy", { tenantId: t }); return { tenantId: t, status: "busy" }; }
    const t0 = now();
    try {
      if (!(await strict({ type: "reconcile_started", tenantId: t, runId, instance: instanceId }))) { ev("reconcile_skipped_audit_down", { tenantId: t }); return { tenantId: t, status: "audit_unavailable" }; }
      let res, err = null; try { res = await withTimeout(core.reconcile({ tenantId: t }), o.runTimeoutMs); } catch (e) { err = e && e.message === "timeout" ? "timeout" : "exception"; if (err === "timeout") keepLease = true; }
      const ok = !err && res && res.ok === true && res.failed === 0, counts = res && res.ok ? { applied: res.applied | 0, requeued: res.requeued | 0, failed: res.failed | 0 } : null;
      const audited = await strict({ type: "reconcile_finished", tenantId: t, runId, instance: instanceId, ok, error: err || (res && res.ok === false ? String(res.error || "refused").slice(0, 40) : null), applied: counts ? counts.applied : null, requeued: counts ? counts.requeued : null, failedItems: counts ? counts.failed : null, durationMs: now() - t0 });
      await setState(t, (s) => { const f = ok ? 0 : (s.consecutiveFailures || 0) + 1; return { lastRunAt: now(), lastRunId: runId, lastOk: ok, lastCounts: counts, consecutiveFailures: f, nextAt: ok ? 0 : now() + Math.min(o.backoffMaxMs, o.backoffBaseMs * 2 ** Math.min(f - 1, 10)), finishAudited: audited }; });
      if (!audited) ev("reconcile_finish_not_audited", { tenantId: t, runId });
      return { tenantId: t, status: ok ? "ok" : "failed", runId, counts };
    } finally { if (!keepLease) { try { await release(t, runId); } catch { /* the lease expires by itself */ } } }
  }
  const api = {
    /* one pass over all companies; never throws; a second call while one is in progress in THIS process returns immediately */
    async runOnce() {
      if (running) return { ok: true, skipped: "already_running_in_process", results: [] }; running = true;
      try { let ts; try { ts = await listTenants(); } catch { ev("reconcile_list_failed", {}); return { ok: false, results: [] }; } if (!Array.isArray(ts)) return { ok: false, results: [] };
        const results = []; for (const t of [...new Set(ts)].slice(0, o.maxTenantsPerRun)) { try { results.push(await runTenant(t)); } catch { results.push({ tenantId: String(t).slice(0, 40), status: "error" }); } } // one company's fault stays with that company
        return { ok: true, results }; } finally { running = false; }
    },
    async stateOf(tenantId) { const e = await store.get(sk(tenantId)); return e ? e.value : null; },
    start(everyMs = 60_000) { if (timer) return; timer = setInterval(() => { api.runOnce().catch(() => {}); }, Math.max(10_000, everyMs)); if (timer.unref) timer.unref(); },
    stop() { if (timer) clearInterval(timer); timer = null; },
  };
  return api;
}
