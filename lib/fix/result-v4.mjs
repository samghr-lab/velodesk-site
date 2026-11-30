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
export const SCHEMA_V4 = "velodesk-agent-result/4";
export const SCHEMA_V1 = "velodesk-agent-result/1", SCHEMA_V2 = "velodesk-agent-result/2";
export const STATUSES = Object.freeze(["success", "partial", "failed", "inconclusive", "interrupted", "blocked", "cancelled"]);
export const BLOCKED_BY = Object.freeze(["needs_admin", "restore_point", "service_state"]);
export const SERVICE_STATES = Object.freeze(["running", "stopped"]);
/* Checks the Agent may report. The Agent reports MEASUREMENTS only; the verdict of each check is computed HERE (a claimed verdict key is refused). Phase 3 extends this table. */
export const CHECKS = Object.freeze({ temp_cleanup: Object.freeze({ fixes: Object.freeze(["slow"]) }) });
/* Which checks a fix needs before `success` can be granted. A fix with no entry has NO possible success until a verification exists for it: honest, not a gap to hide. */
export const REQUIRED_CHECKS = Object.freeze({ slow: Object.freeze(["temp_cleanup"]) });
export const PARTIAL_CAPABLE = Object.freeze({ slow: true }); // a failed step may still be a PARTIAL result only for fixes whose work is divisible and measurable
const RANK = { success: 0, partial: 1, inconclusive: 2, cancelled: 3, blocked: 3, interrupted: 4, failed: 5 }; // higher = worse (less rosy)
const KEYS = ["schema", "mode", "status", "blockedBy", "adminRun", "command", "startedAt", "finishedAt", "steps", "restorePoint", "services", "changesApplied", "verification", "before", "after", "runId", "nonce", "deviceId", "issuedAt", "sig"];
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const NAME_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const COUNT = (n) => Number.isSafeInteger(n) && n >= 0 && n <= 1e9;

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
  else r.verification.forEach((v, i) => {
    const ok = isObj(v) && typeof v.check === "string" && Object.prototype.hasOwnProperty.call(CHECKS, v.check) && CHECKS[v.check].fixes.includes(r.mode);
    if (!ok) { p.push("bad_verification:" + i); return; }
    if (v.check === "temp_cleanup" && (Object.keys(v).some((k) => !["check", "before", "after"].includes(k)) || !COUNT(v.before) || !COUNT(v.after))) p.push("bad_verification:" + i); // no `result`/`ok` key is accepted: the verdict is never the device's to give
  });
  if (Array.isArray(r.verification) && new Set(r.verification.map((v) => v && v.check)).size !== r.verification.length) p.push("duplicate_verification");
  return p;
}

/* The verdict of ONE measured check, computed here. pass = the problem measure is satisfied; progress = something measurable improved. */
export function judgeCheck(v) {
  if (v && v.check === "temp_cleanup") return { pass: v.before === 0 || v.after < v.before, progress: v.after < v.before };
  return { pass: false, progress: false };
}

/* Never throws. `rule` = the signed matrix rule for this fix ("block" by default). Returns { ok, status, problems, reasons, derived, steps, proven, restoreVia }. */
export function assessResult4(r, { rule = "block" } = {}) {
  const problems = shapeProblems(r);
  if (problems.length) return { ok: false, status: "invalid", problems, reasons: [], derived: null, steps: [], proven: false, restoreVia: null };
  const out = [], reasons = [];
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
    if (steps.length === 0 && r.changesApplied) out.push("changes_without_steps");
    if (r.blockedBy === "restore_point") out.push("blocked_without_cause");
    /* service guard: same rules as v3 (F1) */
    const startsIt = (s) => new RegExp("(?:Start|Restart)-Service\\s+" + s.name.replace(/[^A-Za-z0-9_.-]/g, "") + "\\b", "i").test(String(r.command));
    const startedByFix = (s) => s.originalState === "stopped" && s.finalState === "running" && s.restartAttempted === true && startsIt(s);
    const startFailed = (s) => s.originalState === "stopped" && s.finalState === "stopped" && s.restartAttempted === true && startsIt(s);
    const serviceBad = r.services.some((s) => (s.finalState !== s.originalState && !startedByFix(s)) || startFailed(s));
    if (r.services.some((s) => s.originalState === "running" && s.finalState === "stopped" && s.restartAttempted !== true)) out.push("service_not_restarted");
    const failedSteps = steps.filter((s) => s.class === "failed"), reboot = steps.some((s) => s.class === "needs_reboot");
    const required = REQUIRED_CHECKS[r.mode] || [];
    const byCheck = {}; for (const v of r.verification) byCheck[v.check] = judgeCheck(v);
    const haveAll = required.length > 0 && required.every((c) => byCheck[c]);
    const allPass = haveAll && required.every((c) => byCheck[c].pass), anyProgress = required.some((c) => byCheck[c] && byCheck[c].progress);
    if (r.status === "blocked" && r.blockedBy === "service_state") { derived = "blocked"; reasons.push("blocked:service_state"); if (steps.length || r.changesApplied) out.push("changes_while_blocked"); }
    else if (r.status === "interrupted") { derived = "interrupted"; reasons.push("interrupted"); }
    else if (serviceBad) { derived = "failed"; reasons.push("service_not_restored"); }
    else if (failedSteps.length) {
      const divisible = PARTIAL_CAPABLE[r.mode] === true && failedSteps.every((s) => s.tool === "powershell") && haveAll && anyProgress;
      derived = divisible ? "partial" : "failed"; reasons.push(divisible ? "partial:step_errors_with_measured_progress" : "step_failed");
    } else if (required.length === 0) { derived = "inconclusive"; reasons.push("no_verification_defined_for_this_fix"); }
    else if (!haveAll) { derived = "inconclusive"; reasons.push("verification_missing"); }
    else if (!allPass) { derived = "failed"; reasons.push("verification_failed"); }
    else if (reboot) { derived = "inconclusive"; reasons.push("reboot_required"); }
    else { derived = "success"; reasons.push("verified"); }
    if (reboot && derived !== "inconclusive" && !reasons.includes("reboot_required")) reasons.push("reboot_required");
  }
  if (RANK[r.status] < RANK[derived]) out.push("status_overstated"); // the Agent claimed more than its own evidence supports
  let status = RANK[r.status] > RANK[derived] ? r.status : derived;
  if (out.length && RANK[status] < RANK.cancelled) status = "failed"; // an inconsistent result never counts as a success (or anything rosier than a stop)
  return { ok: out.length === 0, status, problems: out, reasons, derived, steps, proven: status === "success", restoreVia: dec.via };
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
