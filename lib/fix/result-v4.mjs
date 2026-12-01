/* Agent result contract /4 (Phase 2: result states). PURE. The SIGNATURE is verified elsewhere (lib/integrity/signed-result.mjs accepts /2, /3 and /4 alike).
   Why a new schema id and not "/3": /3 already exists, is emitted by the Agent with the OLD vocabulary (completed|needs_reboot|...), and `schema` is inside the signed bytes. Re-using "/3"
   for a new meaning would make one signature carry two meanings. /1 /2 /3 stay readable (legacy); only /4 is produced from now on.

   Unified statuses:  success | partial | failed | inconclusive | interrupted | blocked | cancelled
     success       ONLY with measured verification evidence for this fix (REQUIRED_CHECKS) AND a clean execution (steps ok, services back, restore policy respected).
     partial       some of the work is PROVEN done (measured progress) and some failed (example: slow with locked temp files).
     failed        execution failed, a service did not come back, or verification was measured and says the problem is still there.
     inconclusive  the commands finished but nothing proves the problem is gone (or a restart is pending). This is what a clean run WITHOUT verification is.
     interrupted   the run was cut off.   blocked  nothing was changed (needs_admin | restore_point | service_state).   cancelled  the person said no / the window closed, nothing changed.
   The claimed status may be equal or WORSE than the evidence says, never rosier. A command's success is never proof the problem is solved.
   `unifyResult` is the ONLY place a legacy result becomes a unified status, and it refuses to work on a result whose signature was not verified first. Evidence level: [simulated] (pure code). */
import { IDS } from "./catalog.mjs";
import { classifyExit, TOOLS } from "./exit-codes.mjs";
import { requiresRestorePoint, restoreDecision, RESTORE_STATUSES } from "./restore-policy.mjs";
import { assessResult, SCHEMA_V3 } from "./result-v3.mjs";
import { GUARDED_SERVICES } from "./service-guard.mjs";
export const SCHEMA_V4 = "velodesk-agent-result/4";
export const SCHEMA_V1 = "velodesk-agent-result/1", SCHEMA_V2 = "velodesk-agent-result/2";
export const STATUSES = Object.freeze(["success", "partial", "failed", "inconclusive", "interrupted", "blocked", "cancelled"]);
export const BLOCKED_BY = Object.freeze(["needs_admin", "restore_point", "service_state"]);
export const SERVICE_STATES = Object.freeze(["running", "stopped"]);
/* Checks the Agent may report. The Agent reports MEASUREMENTS only; the verdict of each check is computed HERE (a claimed verdict key is refused).
   Phase 3 (Verification Engine) adds dns_resolve, net_gateway, net_web, spool_files, process_state. Service state is read from services[] (the service guard), not duplicated here. */
export const DNS_NAMES = Object.freeze(["microsoft.com", "cloudflare.com", "wikipedia.org"]); // the Agent resolves exactly these; total is part of the measurement and must equal this length
export const WEB_PROBES = 2;                                                                    // 1 HTTP probe with a known body (detects captive portals) + 1 HTTPS probe
export const GATEWAY_STATES = Object.freeze(["none", "present", "answers"]);                   // none = no default route; present = route but no answer; answers = ICMP reply OR a reachable neighbour entry (ICMP alone is never the verdict)
export const CHECKS = Object.freeze({
  temp_cleanup: Object.freeze({ fixes: Object.freeze(["slow"]) }),
  dns_resolve: Object.freeze({ fixes: Object.freeze(["dns", "network"]) }),
  net_gateway: Object.freeze({ fixes: Object.freeze(["network"]) }),
  net_web: Object.freeze({ fixes: Object.freeze(["network"]) }),
  spool_files: Object.freeze({ fixes: Object.freeze(["printer"]) }),
  process_state: Object.freeze({ fixes: Object.freeze(["explorer"]) }),
});
/* Which checks a fix needs before `success` can be granted. A fix with no check AND no required service has NO possible success: honest, not a gap to hide (sfc). */
export const REQUIRED_CHECKS = Object.freeze({
  slow: Object.freeze(["temp_cleanup"]), dns: Object.freeze(["dns_resolve"]), network: Object.freeze(["dns_resolve", "net_gateway", "net_web"]),
  printer: Object.freeze(["spool_files"]), explorer: Object.freeze(["process_state"]),
});
/* Services whose FINAL state must be `running` for success (read from services[]; the guard already measures original/final state). Same table the guard uses. */
export const REQUIRED_SERVICES = Object.freeze({ audio: GUARDED_SERVICES.audio, printer: GUARDED_SERVICES.printer, update: GUARDED_SERVICES.update });
/* Symptom fixes: success also needs a FAULT OBSERVED BEFORE (otherwise the fix cannot be credited). slow is exempt on purpose (0 items left is the goal itself); state checks (services, explorer) need only the required state. */
export const FAULT_REQUIRED = Object.freeze({ dns: true, network: true, printer: true });
export const PARTIAL_CAPABLE = Object.freeze({ slow: true, printer: true }); // a failed step may still be a PARTIAL result only for fixes whose work is divisible and measurable
const RANK = { success: 0, partial: 1, inconclusive: 2, cancelled: 3, blocked: 3, interrupted: 4, failed: 5 }; // higher = worse (less rosy)
const KEYS = ["schema", "mode", "status", "blockedBy", "adminRun", "command", "startedAt", "finishedAt", "steps", "restorePoint", "services", "changesApplied", "verification", "before", "after", "runId", "nonce", "deviceId", "issuedAt", "sig"];
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const NAME_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const COUNT = (n) => Number.isSafeInteger(n) && n >= 0 && n <= 1e9;

const CNT = (n, max) => Number.isSafeInteger(n) && n >= 0 && n <= max;
const CNT_OR_NULL = (n, max) => n === null || CNT(n, max);
const ENTRY = { // exact keys + value rules per check; anything else is refused
  temp_cleanup: { keys: ["check", "before", "after"], ok: (v) => COUNT(v.before) && COUNT(v.after) },
  dns_resolve: { keys: ["check", "before", "after", "total"], ok: (v) => v.total === DNS_NAMES.length && CNT_OR_NULL(v.before, DNS_NAMES.length) && CNT(v.after, DNS_NAMES.length) },
  net_web: { keys: ["check", "before", "after", "total"], ok: (v) => v.total === WEB_PROBES && CNT_OR_NULL(v.before, WEB_PROBES) && CNT(v.after, WEB_PROBES) },
  net_gateway: { keys: ["check", "before", "after"], ok: (v) => (v.before === null || GATEWAY_STATES.includes(v.before)) && GATEWAY_STATES.includes(v.after) },
  spool_files: { keys: ["check", "before", "after"], ok: (v) => CNT_OR_NULL(v.before, 1e6) && CNT(v.after, 1e6) },
  process_state: { keys: ["check", "before", "after", "replaced"], ok: (v) => CNT_OR_NULL(v.before, 1000) && CNT(v.after, 1000) && typeof v.replaced === "boolean" },
};
function entryValid(v, mode) {
  if (!isObj(v) || typeof v.check !== "string" || !Object.prototype.hasOwnProperty.call(CHECKS, v.check) || !CHECKS[v.check].fixes.includes(mode)) return false;
  const e = ENTRY[v.check]; return Object.keys(v).length === e.keys.length && e.keys.every((k) => Object.prototype.hasOwnProperty.call(v, k)) && e.ok(v);
}

export function shapeProblems(r) {
  const p = [];
  if (!isObj(r)) return ["not_an_object"];
  for (const k of Object.keys(r)) if (!KEYS.includes(k)) p.push("unknown_key:" + String(k).slice(0, 40));
  if (r.schema !== SCHEMA_V4) p.push("bad_schema");
  if (!IDS.includes(r.mode)) p.push("bad_mode");
  if (!STATUSES.includes(r.status)) p.push("bad_status");
  if (r.status === "blocked") { if (!BLOCKED_BY.includes(r.blockedBy)) p.push("bad_blockedBy"); } else if (r.blockedBy !== undefined) p.push("blockedBy_without_blocked");
  if (typeof r.changesApplied !== "boolean") p.push("bad_changesApplied");
  if (!Array.isArray(r.steps) || r.steps.length > 20) p.push("bad_steps");
  else r.steps.forEach((s, i) => { if (!isObj(s) || Object.keys(s).some((k) => k !== "tool" && k !== "exitCode") || !TOOLS.includes(s.tool) || !Number.isInteger(s.exitCode)) p.push("bad_step:" + i); });
  const rp = r.restorePoint;
  if (!isObj(rp) || Object.keys(rp).some((k) => !["status", "at", "override"].includes(k)) || !RESTORE_STATUSES.includes(rp.status)) p.push("bad_restorePoint");
  else { if (rp.status === "created" && !(Number.isSafeInteger(rp.at) && rp.at > 0)) p.push("restorePoint_created_untimed"); if (rp.override !== undefined && typeof rp.override !== "boolean") p.push("bad_restorePoint_override"); }
  if (!Array.isArray(r.services) || r.services.length > 10) p.push("bad_services");
  else r.services.forEach((s, i) => { if (!isObj(s) || Object.keys(s).some((k) => !["name", "originalState", "finalState", "restartAttempted"].includes(k)) || !NAME_RE.test(s.name || "") || !SERVICE_STATES.includes(s.originalState) || !SERVICE_STATES.includes(s.finalState) || typeof s.restartAttempted !== "boolean") p.push("bad_service:" + i); });
  if (!Array.isArray(r.verification) || r.verification.length > 10) p.push("bad_verification");
  else r.verification.forEach((v, i) => { if (!entryValid(v, r.mode)) p.push("bad_verification:" + i); }); // no `result`/`ok` key is accepted: the verdict is never the device's to give
  if (Array.isArray(r.verification) && new Set(r.verification.map((v) => v && v.check)).size !== r.verification.length) p.push("duplicate_verification");
  return p;
}

/* The verdict of ONE measured check, computed here. pass = the wanted state holds AFTER the fix; progress = something measurable improved. Shape must already be valid. */
const GW_RANK = { none: 0, present: 1, answers: 2 };
export function judgeCheck(v) {
  if (!v) return { pass: false, progress: false };
  switch (v.check) {
    case "temp_cleanup": return { pass: v.before === 0 || v.after < v.before, progress: v.after < v.before };
    case "dns_resolve": return { pass: v.after >= 2, progress: v.before !== null && v.after > v.before };                 // 2 of 3 names: one dead site is not an outage
    case "net_web": return { pass: v.after >= 1, progress: v.before !== null && v.after > v.before };
    case "net_gateway": return { pass: v.after !== "none", progress: v.before !== null && GW_RANK[v.after] > GW_RANK[v.before] }; // only "no default route" is bad; a gateway that ignores ping is NOT an outage
    case "spool_files": return { pass: v.after === 0, progress: v.before !== null && v.after < v.before };
    case "process_state": return { pass: v.after >= 1 && v.replaced === true, progress: false };                           // running AND a new process (the old one is gone)
    default: return { pass: false, progress: false };
  }
}
/* Was the problem observable BEFORE the fix? true / false / null (baseline unavailable). Used only for FAULT_REQUIRED fixes. */
export function faultBefore(v) {
  if (!v) return null;
  switch (v.check) {
    case "dns_resolve": return v.before === null ? null : v.before < 2;
    case "net_web": return v.before === null ? null : v.before === 0;
    case "net_gateway": return v.before === null ? null : v.before === "none";
    case "spool_files": return v.before === null ? null : v.before > 0;
    case "temp_cleanup": return v.before > 0;
    default: return null;
  }
}
/* Measurements that cannot all be true together. Not an outage verdict: the result becomes inconclusive. */
export function contradictions(r) {
  const by = Object.fromEntries((r.verification || []).map((v) => [v.check, v])), out = [];
  const g = by.net_gateway, w = by.net_web, ps = by.process_state;
  if (g && w && g.after === "none" && w.after > 0) out.push("gateway_none_but_web_ok_after");
  if (g && w && g.before === "none" && w.before !== null && w.before > 0) out.push("gateway_none_but_web_ok_before");
  if (ps && ps.after === 0 && ps.replaced === true) out.push("no_process_but_replaced");
  return out;
}

/* Never throws. `rule` = the signed matrix rule for this fix ("block" by default). Returns { ok, status, problems, reasons, derived, steps, proven, restoreVia }. */
export function assessResult4(r, { rule = "block" } = {}) {
  const problems = shapeProblems(r);
  if (problems.length) return { ok: false, status: "invalid", problems, reasons: [], notes: [], missing: [], derived: null, steps: [], proven: false, restoreVia: null };
  const out = [], reasons = [], notes = [];
  let missing = [];
  const steps = r.steps.map((s) => ({ ...s, ...classifyExit(s.tool, s.exitCode) }));
  const dec = restoreDecision(r.mode, r.restorePoint.status, rule);
  let derived;
  const neverStarted = !r.changesApplied && steps.length === 0 && (r.status === "cancelled" || (r.status === "blocked" && r.blockedBy === "needs_admin"));
  if (neverStarted) { if (r.restorePoint.status !== "not_attempted") out.push("restore_point_before_stop"); derived = r.status; reasons.push(r.status === "blocked" ? "blocked:needs_admin" : "cancelled"); }
  else if (!dec.proceed) {
    if (r.changesApplied || steps.length) out.push("changes_without_restore_point");
    derived = "blocked"; reasons.push("blocked:restore_point");
  } else {
    if (dec.via === "override_logged" && r.restorePoint.override !== true) out.push("override_not_logged");
    if (requiresRestorePoint(r.mode) && !r.changesApplied && !steps.length && r.status !== "blocked" && r.status !== "cancelled" && r.status !== "interrupted") out.push("completed_without_any_step");
    if (steps.length === 0 && r.changesApplied && r.status !== "interrupted") out.push("changes_without_steps"); // an interrupted run can be cut INSIDE its first step: changes began, no step finished (found by scenario S47)
    if (r.blockedBy === "restore_point") out.push("blocked_without_cause");
    /* service guard: same rules as v3 (F1) */
    const startsIt = (s) => new RegExp("(?:Start|Restart)-Service\\s+" + s.name.replace(/[^A-Za-z0-9_.-]/g, "") + "\\b", "i").test(String(r.command));
    const startedByFix = (s) => s.originalState === "stopped" && s.finalState === "running" && s.restartAttempted === true && startsIt(s);
    const startFailed = (s) => s.originalState === "stopped" && s.finalState === "stopped" && s.restartAttempted === true && startsIt(s);
    const serviceBad = r.services.some((s) => (s.finalState !== s.originalState && !startedByFix(s)) || startFailed(s));
    if (r.services.some((s) => s.originalState === "running" && s.finalState === "stopped" && s.restartAttempted !== true)) out.push("service_not_restarted");
    const failedSteps = steps.filter((s) => s.class === "failed"), reboot = steps.some((s) => s.class === "needs_reboot");
    const required = REQUIRED_CHECKS[r.mode] || [], reqSvc = REQUIRED_SERVICES[r.mode] || [];
    const items = [];
    for (const c of required) { const v = r.verification.find((x) => x.check === c); items.push(v ? { id: c, ...judgeCheck(v), fault: faultBefore(v) } : { id: c, missing: true }); }
    for (const n of reqSvc) { const sv = r.services.find((x) => x.name === n); items.push(sv ? { id: "service:" + n, pass: sv.finalState === "running", progress: sv.originalState !== "running" && sv.finalState === "running", fault: sv.originalState !== "running", was: sv.originalState } : { id: "service:" + n, missing: true }); }
    const measured = items.filter((i) => !i.missing), missingIds = items.filter((i) => i.missing).map((i) => i.id), unhealthy = measured.filter((i) => !i.pass);
    const haveAll = items.length > 0 && missingIds.length === 0, anyProgress = measured.some((i) => i.progress), contra = contradictions(r);
    notes.push(...reqSvc.filter((n) => r.services.some((x) => x.name === n && x.originalState === "running" && x.finalState === "running")).map((n) => "state_unchanged:" + n));
    if (r.status === "blocked" && r.blockedBy === "service_state") { derived = "blocked"; reasons.push("blocked:service_state"); if (steps.length || r.changesApplied) out.push("changes_while_blocked"); }
    else if (r.status === "interrupted") { derived = "interrupted"; reasons.push("interrupted"); }
    else if (serviceBad) { derived = "failed"; reasons.push("service_not_restored"); }
    else if (failedSteps.length) {
      const divisible = PARTIAL_CAPABLE[r.mode] === true && failedSteps.every((s) => s.tool === "powershell") && haveAll && anyProgress;
      derived = divisible ? "partial" : "failed"; reasons.push(divisible ? "partial:step_errors_with_measured_progress" : "step_failed");
    } else if (items.length === 0) { derived = "inconclusive"; reasons.push("no_verification_defined_for_this_fix"); }
    else if (contra.length) { derived = "inconclusive"; reasons.push("contradictory_measurements"); notes.push(...contra); }
    else if (unhealthy.length) { derived = anyProgress ? "partial" : "failed"; reasons.push(anyProgress ? "partial:measured_progress_not_complete" : "verification_failed"); notes.push(...unhealthy.map((i) => "unhealthy:" + i.id)); }
    else if (missingIds.length) { derived = "inconclusive"; reasons.push("verification_missing"); }
    else if (FAULT_REQUIRED[r.mode] && !measured.some((i) => i.fault === true)) { derived = "inconclusive"; reasons.push(measured.some((i) => i.fault === null) ? "baseline_missing" : "no_fault_observed_before"); }
    else if (reboot) { derived = "inconclusive"; reasons.push("reboot_required"); }
    else { derived = "success"; reasons.push("verified"); }
    missing = missingIds;
    if (reboot && derived !== "inconclusive" && !reasons.includes("reboot_required")) reasons.push("reboot_required");
  }
  if (RANK[r.status] < RANK[derived]) out.push("status_overstated"); // the Agent claimed more than its own evidence supports
  let status = RANK[r.status] > RANK[derived] ? r.status : derived;
  if (out.length && RANK[status] < RANK.cancelled) status = "failed"; // an inconsistent result never counts as a success (or anything rosier than a stop)
  return { ok: out.length === 0, status, problems: out, reasons, notes, missing, derived, steps, proven: status === "success", restoreVia: dec.via };
}

/* ---- legacy -> unified. The table is the whole policy: NOTHING here maps to "success". ---- */
export const LEGACY_MAP = Object.freeze({
  completed: { status: "inconclusive", reason: "legacy_completed_without_verification" },
  needs_reboot: { status: "inconclusive", reason: "reboot_required" },
  error: { status: "failed", reason: "legacy_error" },
  interrupted: { status: "interrupted", reason: "interrupted" },
  cancelled: { status: "cancelled", reason: "cancelled" },
  needs_admin: { status: "blocked", reason: "blocked:needs_admin", blockedBy: "needs_admin" },
  blocked_restore_point: { status: "blocked", reason: "blocked:restore_point", blockedBy: "restore_point" },
});
const SIGNED_SCHEMAS = [SCHEMA_V2, SCHEMA_V3, SCHEMA_V4];
const deepFreeze = (o) => { if (o && typeof o === "object" && !Object.isFrozen(o)) { Object.freeze(o); Object.values(o).forEach(deepFreeze); } return o; };

/* raw      = the parsed result EXACTLY as received (never modified here; its signature stays attached to it by the caller).
   verified = the ok result of verifySignedResult for THIS raw. Without it the result is unauthenticated: it is described, never believed (status inconclusive).
   Returns a frozen { originalSchema, originalStatus, unifiedStatus, blockedBy, authenticated, proven, reasons, problems }. Never throws. */
export function unifyResult(raw, verified, { rule = "block" } = {}) {
  const base = { originalSchema: null, originalStatus: null, unifiedStatus: "inconclusive", blockedBy: null, authenticated: false, proven: false, reasons: [], problems: [] };
  if (!isObj(raw)) return deepFreeze({ ...base, reasons: ["not_an_object"] });
  const schema = typeof raw.schema === "string" ? raw.schema.slice(0, 60) : null;
  const originalStatus = typeof raw.status === "string" ? raw.status.slice(0, 40) : typeof raw.outcome === "string" ? raw.outcome.slice(0, 40) : null;
  const o = { ...base, originalSchema: schema, originalStatus };
  const authenticated = !!(verified && verified.ok === true && SIGNED_SCHEMAS.includes(raw.schema) && verified.deviceId === raw.deviceId && verified.runId === raw.runId);
  if (!authenticated) return deepFreeze({ ...o, reasons: [SIGNED_SCHEMAS.includes(raw.schema) ? "signature_not_verified" : "unsigned_legacy"] });
  o.authenticated = true;
  if (raw.schema === SCHEMA_V4) {
    const a = assessResult4(raw, { rule });
    if (a.status === "invalid") return deepFreeze({ ...o, unifiedStatus: "failed", reasons: ["invalid_shape"], problems: a.problems });
    return deepFreeze({ ...o, unifiedStatus: a.status, blockedBy: a.status === "blocked" ? (raw.blockedBy || (a.reasons[0] || "").replace(/^blocked:/, "") || null) : null, proven: a.proven, reasons: a.reasons, problems: a.problems });
  }
  /* legacy /3: the contract's own consistency check may only make the claim WORSE (never rosier); then the table above */
  let legacy = raw.outcome;
  const problems = [];
  if (raw.schema === SCHEMA_V3) { const a = assessResult(raw, { rule }); if (a.status === "invalid") return deepFreeze({ ...o, unifiedStatus: "failed", reasons: ["invalid_shape"], problems: a.problems }); legacy = a.status; problems.push(...a.problems); }
  const m = Object.prototype.hasOwnProperty.call(LEGACY_MAP, legacy) ? LEGACY_MAP[legacy] : null;
  if (!m) return deepFreeze({ ...o, unifiedStatus: "failed", reasons: ["unknown_legacy_outcome"], problems });
  return deepFreeze({ ...o, unifiedStatus: m.status, blockedBy: m.blockedBy || null, reasons: [m.reason], problems });
}
