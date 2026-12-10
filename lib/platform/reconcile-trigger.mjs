/* S5: the TRIGGER adapter for the reconcile scheduler (a platform cron / Netlify scheduled function / Task Scheduler calls handle()).
   Fail closed and OFF by default: it does nothing unless (a) the env flag VD_RECONCILE_ENABLED is exactly "1" AND (b) a platform provider is injected AND returns a scheduler.
   It never builds the platform itself (store, keys, tenant list come from the deployment, which does not exist yet), never logs secrets, never throws to the cron runner, and
   returns only counts. The scheduler it calls already isolates companies, holds per-company leases (no overlap across instances) and writes strict audit entries. */
export function createReconcileTrigger({ env = {}, getScheduler, now = () => Date.now(), minGapMs = 20_000 } = {}) {
  let last = 0, inFlight = null;
  async function handle() {
    if (env.VD_RECONCILE_ENABLED !== "1") return { ok: true, ran: false, reason: "disabled" };
    if (typeof getScheduler !== "function") return { ok: false, ran: false, reason: "not_wired" };
    if (inFlight) return { ok: true, ran: false, reason: "already_running" };                       // same-process re-entrancy (the lease covers other instances)
    const t = now(); if (last && t - last < minGapMs) return { ok: true, ran: false, reason: "too_soon" }; // a double-fired cron is not a second run
    last = t;
    inFlight = (async () => {
      try {
        const s = await getScheduler(); if (!s || typeof s.runOnce !== "function") return { ok: false, ran: false, reason: "no_scheduler" };
        const r = await s.runOnce(); const rs = Array.isArray(r && r.results) ? r.results : [];
        const by = {}; for (const x of rs) by[x.status] = (by[x.status] || 0) + 1;
        return { ok: true, ran: true, companies: rs.length, by };
      } catch { return { ok: false, ran: false, reason: "scheduler_error" }; }
    })();
    try { return await inFlight; } finally { inFlight = null; }
  }
  return { handle };
}
