/* Owner decision 2026-11-25, D2.10 option C: the Agent's challenge (nonce) is created at the ACTUAL START of execution ("run now"), not at approval.
   This is the ONLY production path to devices.issueRunChallenge / devices.verifyResult (tests/run-start-guard.test.mjs).
     beginRun   : spend the permit for THIS runId (replay-safe), check the approval window is still open, count issues per run (1 + at most MAX_REISSUES re-issues),
                  refuse once the run is settled, write the audit (strict) BEFORE a re-issue, then issue the challenge. Returns { nonce, expiresAt, windowEndsAt, reissue }.
     acceptResult: refuse everything for a settled run (even with another open nonce), verify the device-signed result (nonce burn), then SETTLE the run exactly once.
   The challenge TTL ceiling (15 min) is NOT touched. Evidence: [simulated] on the in-memory CAS store. Not run on Windows or on real storage. */
import { RUN_ID_RE } from "../integrity/signed-result.mjs";
import { unifyResult } from "../fix/result-v4.mjs";
const isRunId = (v) => typeof v === "string" && RUN_ID_RE.test(v);
import { IDS } from "../fix/catalog.mjs";

export const MAX_REISSUES = 3;
const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/;
const no = (reason, extra = {}) => ({ ok: false, reason, ...extra });
export const runKey = (companyId, runId) => "run/" + companyId + "/" + runId;

export function createRunStart({ store, authority, devices, auditStrict, audit = () => {}, now = () => Date.now(), maxReissues = MAX_REISSUES } = {}) {
  if (!store || !authority || !devices) throw new Error("store, authority and devices are required");
  if (typeof auditStrict !== "function") throw new Error("auditStrict (an awaited audit append that throws on failure) is required");
  const cap = Number.isInteger(maxReissues) && maxReissues >= 0 ? Math.min(maxReissues, MAX_REISSUES) : MAX_REISSUES; /* the caller can lower the limit, never raise it */
  const strict = async (type, d) => { try { await auditStrict({ type, ts: now(), ...d }); return true; } catch { return false; } };
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* ignore */ } };

  async function cas(key, fn) { /* bounded CAS loop: fn(cur) -> next value | { __refuse } */
    for (let i = 0; i < 12; i++) {
      const e = await store.get(key), cur = e ? e.value : null, next = fn(cur);
      if (next && next.__refuse) return { ok: false, reason: next.__refuse, value: cur };
      const won = e ? await store.putIfMatch(key, next, e.etag) : await store.putIfNew(key, next);
      if (won) return { ok: true, value: next };
    }
    return { ok: false, reason: "contention" };
  }

  /* shared by the approved path and the automatic path: ONE place opens a run, counts re-issues, audits them and issues the challenge */
  async function open(companyId, { approvalId, runId, deviceId, fixId, windowEndsAt }) {
    const k = runKey(companyId, runId);
    const r = await cas(k, (cur) => {
      if (!cur) return { runId, approvalId, deviceId, fixId, state: "open", issues: 1, startedAt: now() };
      if (cur.state === "settled") return { __refuse: "run_settled" };
      if (cur.approvalId !== approvalId || cur.deviceId !== deviceId || cur.fixId !== fixId) return { __refuse: "run_mismatch" };
      if (cur.issues - 1 >= cap) return { __refuse: "reissue_limit" };
      return { ...cur, issues: cur.issues + 1 };
    });
    if (!r.ok) { ev("challenge_refused", { tenantId: companyId, approvalId, runId, fixId, reason: r.reason }); return no(r.reason); }
    const reissue = r.value.issues - 1;
    if (reissue > 0 && !(await strict("challenge_reissued", { tenantId: companyId, approvalId, runId, fixId, deviceId, reissue }))) return no("audit_unavailable"); /* no audit, no re-issue */
    const ch = await devices.issueRunChallenge({ deviceId, runId, fixId });
    if (!ch.ok) return ch;
    return { ok: true, nonce: ch.nonce, expiresAt: ch.expiresAt, windowEndsAt, reissue };
  }

  return {
    async beginRun(companyId, { approvalId, runId, deviceId, fixId, ticketId, requesterRef }) {
      if (!(typeof companyId === "string" && TENANT_RE.test(companyId))) return no("bad_company");
      if (!isRunId(runId)) return no("bad_run");
      if (!IDS.includes(fixId)) return no("bad_fix");
      const sp = await authority.spendAgentApproval(companyId, { approvalId, ticketId, deviceRef: deviceId, runId, requesterRef });
      if (!sp.spent) return no("permit_" + (sp.reason || "refused"));
      const ap = await authority.readAgentApproval(companyId, approvalId);
      if (!ap || ap.error || ap.fixId !== fixId || ap.deviceRef !== deviceId || ap.requesterRef !== requesterRef || ap.ticketId !== ticketId) return no("approval_mismatch"); /* the permit replay path answers before the requester check: bind it again here */
      const windowEndsAt = Date.parse(ap.expiresAt); /* the contract returns an ISO string */
      if (!Number.isFinite(windowEndsAt) || now() >= windowEndsAt) return no("window_closed"); /* re-issue needs the approval window to be still open */
      return open(companyId, { approvalId, runId, deviceId, fixId, windowEndsAt });
    },

    /* S5: AUTOMATIC run (safe fix, company policy opted in, owner-confirmed fix): no human permit exists, so the order itself (created and audited by lib/device-channel/orders.mjs) is the authority.
       Same run record, same re-issue cap, same challenge, same single settlement as the approved path. */
    async beginAutoRun(companyId, { policyRef, runId, deviceId, fixId, windowEndsAt }) {
      if (!(typeof companyId === "string" && TENANT_RE.test(companyId))) return no("bad_company");
      if (!isRunId(runId)) return no("bad_run");
      if (!IDS.includes(fixId)) return no("bad_fix");
      if (typeof policyRef !== "string" || !/^[A-Za-z0-9:_-]{3,80}$/.test(policyRef)) return no("bad_policy");
      if (!Number.isFinite(windowEndsAt) || now() >= windowEndsAt) return no("window_closed");
      return open(companyId, { approvalId: "auto:" + policyRef, runId, deviceId, fixId, windowEndsAt });
    },

    async acceptResult(companyId, raw, { runId, fixId }) {
      if (!(typeof companyId === "string" && TENANT_RE.test(companyId))) return no("bad_company");
      if (!isRunId(runId)) return no("bad_run");
      const k = runKey(companyId, runId), e = await store.get(k);
      if (!e) return no("run_not_started");
      const id = raw && typeof raw === "object" && typeof raw.deviceId === "string" ? raw.deviceId.slice(0, 40) : "";
      if (e.value.state === "settled") { ev("result_rejected", { tenantId: companyId, runId, fixId, deviceId: id, reason: "run_settled" }); return no("run_settled"); }
      if (e.value.deviceId !== id || e.value.fixId !== fixId) return no("run_mismatch");
      const v = await devices.verifyResult(raw, { runId, fixId });
      if (!v.ok) return v;
      /* settle exactly once: intent first (fail-closed), then the CAS, then the awaited effective record (same pattern as approvals) */
      if (!(await strict("run_settle_intent", { tenantId: companyId, runId, fixId, deviceId: id }))) return no("audit_unavailable");
      const s = await cas(k, (cur) => (cur && cur.state === "open" ? { ...cur, state: "settled", settledAt: now() } : { __refuse: "run_settled" }));
      if (!s.ok) { ev("result_rejected", { tenantId: companyId, runId, fixId, deviceId: id, reason: s.reason }); return no(s.reason); }
      await strict("run_settled", { tenantId: companyId, runId, fixId, deviceId: id });
      return { ...v, result: unifyResult(raw, v) }; /* Phase 2: unified status is derived ONLY after the signature was verified above; the original result and signature are untouched */
    },
  };
}
