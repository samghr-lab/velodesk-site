/* L1 -> L2 escalation rules, the Circuit Breaker and the L2 Handoff Bundle (pure code, no I/O).
   The AI is untrusted: it can only NAME one fixId; this module decides whether that fix may run on the automatic line. A fix runs automatically ONLY when the registry says it is
   cleared with no approval (requirementFor(agentApproval, ...).mode === "not_required", which needs the OWNER's confirmation). With OWNER_CONFIRMED empty nothing ever runs automatically.
   Escalation reasons (stable codes): needs_triage, no_fix_proposed, unknown_fix, fix_not_owner_confirmed, approval_required, circuit_open, repair_failed, repair_not_verified, repair_inconclusive, employee_rejected. */
import { requirementFor } from "./policy.mjs";
import { agentApproval } from "./fix-registry.mjs";
import { clip } from "../fix/util.mjs";

export const REASONS = Object.freeze(["needs_triage", "no_fix_proposed", "unknown_fix", "fix_not_owner_confirmed", "approval_required", "circuit_open", "repair_failed", "repair_not_verified", "repair_inconclusive", "employee_rejected", "approval_denied", "cooldown_active", "auto_gate_closed"]);
/* Owner decision 2026-12-12: 2 failures / 24 h, plus a configurable COOLDOWN: after ANY failure on a device the automatic line waits cooldownMs before trying again on it (0 disables). */
export const BREAKER_DEFAULTS = Object.freeze({ maxFailures: 2, windowMs: 24 * 3600_000, cooldownMs: 30 * 60_000 }); // owner order P3a (2026-12-13): 30 minutes
const FAILURES = new Set(["failed", "not_verified", "inconclusive"]);

/* history: [{ at(ms), fixId, outcome: "success"|"failed"|"not_verified"|"inconclusive"|"reset" }] for ONE device (any ticket). Counts the consecutive failures since the last success/reset inside the window. */
export function breakerState(history, { now = Date.now(), maxFailures = BREAKER_DEFAULTS.maxFailures, windowMs = BREAKER_DEFAULTS.windowMs, cooldownMs = BREAKER_DEFAULTS.cooldownMs } = {}) {
  let n = 0, lastFail = null;
  const items = (Array.isArray(history) ? history : []).map((h, i) => ({ h, i })).sort((a, b) => (b.h.at - a.h.at) || (b.i - a.i)).map((x) => x.h);   // newest first; equal timestamps keep append order (later entry = newer)
  for (const h of items) {
    if (now - h.at > windowMs) break;
    if (h.outcome === "success" || h.outcome === "reset") break;
    if (FAILURES.has(h.outcome)) { n++; if (lastFail === null) lastFail = h.at; }
  }
  const threshold = n >= maxFailures, cooling = !threshold && n >= 1 && cooldownMs > 0 && now - lastFail < cooldownMs;
  return { open: threshold || cooling, failures: n, maxFailures, cause: threshold ? "threshold" : cooling ? "cooldown" : null, cooldownUntil: n >= 1 && cooldownMs > 0 ? lastFail + cooldownMs : null };
}

/* The ONE decision for "may the automatic line try this fix now?". triage = { status?: "needs_triage"|..., fixId?: string|null }. Returns { action: "auto"|"escalate", reasons, proposedFix, requirement } */
export function decideRemediation({ triage, history, policy, classify = agentApproval, now, breaker, gate } = {}) {
  const reasons = []; const t = triage && typeof triage === "object" ? triage : {};
  const fixId = typeof t.fixId === "string" ? t.fixId : null; let requirement = null;
  if (t.status === "needs_triage") reasons.push("needs_triage");
  if (!fixId) reasons.push("no_fix_proposed");
  else {
    requirement = requirementFor(classify, fixId, policy, gate);
    if (requirement.mode === "blocked") reasons.push(requirement.code === "unknown_fix" ? "unknown_fix" : "fix_not_owner_confirmed");
    else if (requirement.mode === "require_it_approval") { reasons.push("approval_required"); if (gate !== undefined && requirement.autoL1 && !requirement.autoL1.open) reasons.push("auto_gate_closed"); }
  }
  const br = breakerState(history, { now, ...(breaker || {}) });
  if (br.open) reasons.push(br.cause === "cooldown" ? "cooldown_active" : "circuit_open");
  const proposedFix = fixId && requirement && requirement.mode !== "blocked" ? fixId : null;   // a blocked/unknown fix is never proposed for approval; it is kept as suggestedFix (information) only
  return { action: reasons.length === 0 ? "auto" : "escalate", reasons, proposedFix, suggestedFix: fixId, requirement: requirement ? { mode: requirement.mode, code: requirement.code || null, autoL1Missing: requirement.autoL1 ? requirement.autoL1.missing : null } : null };
}

const FORBIDDEN_KEYS = /^(command|commands|script|scripts|args|arguments|cmd|powershell|bash|code)$/i;
const walkForbidden = (o, d = 0) => { if (d > 6 || o === null || typeof o !== "object") return false; for (const [k, v] of Object.entries(o)) { if (FORBIDDEN_KEYS.test(k) || walkForbidden(v, d + 1)) return true; } return false; };

/* L2 Handoff Bundle: what an engineer gets with an escalated ticket. It carries facts and ONE proposed fixId; it never carries a command, script or argument. */
export function buildHandoff({ ticketId, summary, diagnostics, deviceState, proposedFix, suggestedFix, reasons, attempts, leaf, remote, at = Date.now() } = {}) {
  const b = {
    schema: "velodesk-l2-handoff/1", ticketId: Number.isInteger(ticketId) ? ticketId : null, createdAt: new Date(at).toISOString(),
    summary: clip(String(summary || ""), 1000),
    diagnostics: (Array.isArray(diagnostics) ? diagnostics : []).slice(0, 20).map((d) => clip(typeof d === "string" ? d : String((d && d.text) || ""), 300)),
    deviceState: deviceState && typeof deviceState === "object" ? { deviceRef: clip(String(deviceState.deviceRef || ""), 64), lastOutcome: clip(String(deviceState.lastOutcome || ""), 40), consecutiveFailures: Number(deviceState.consecutiveFailures) || 0, circuitOpen: deviceState.circuitOpen === true } : { deviceRef: "", lastOutcome: "", consecutiveFailures: 0, circuitOpen: false },
    proposedFix: typeof proposedFix === "string" ? proposedFix : null,   // approvable by IT (cleared by the registry)
    suggestedFix: typeof suggestedFix === "string" ? clip(suggestedFix, 40) : null,   // information only: the AI's naming of a fix that is NOT cleared; never executable or approvable
    escalationReasons: (Array.isArray(reasons) ? reasons : []).filter((r) => REASONS.includes(r)),
    leaf: leaf && typeof leaf === "object" ? { tree: clip(String(leaf.tree || ""), 30), leafId: clip(String(leaf.leafId || ""), 30), typeId: Number.isInteger(leaf.typeId) ? leaf.typeId : null, evidence: (Array.isArray(leaf.evidence) ? leaf.evidence : []).slice(0, 20).map((x) => clip(String(x), 120)) } : null,
    remote: remote && typeof remote === "object" ? { teamviewerClientId: /^[0-9]{6,12}$/.test(String(remote.teamviewerClientId || "")) ? String(remote.teamviewerClientId) : null } : null,
    attempts: (Array.isArray(attempts) ? attempts : []).slice(-10).map((a) => ({ fixId: clip(String(a.fixId || ""), 40), outcome: clip(String(a.outcome || ""), 20), at: clip(String(a.at || ""), 30) })),
  };
  return b;
}
export function validateHandoff(b) {
  const e = [];
  if (!b || typeof b !== "object" || b.schema !== "velodesk-l2-handoff/1") return ["schema"];
  if (walkForbidden(b)) e.push("carries a command/script/argument field");
  if (typeof b.summary !== "string" || !b.summary.trim()) e.push("summary");
  if (!Array.isArray(b.diagnostics)) e.push("diagnostics");
  if (!b.deviceState || typeof b.deviceState !== "object") e.push("deviceState");
  if (!(b.proposedFix === null || typeof b.proposedFix === "string")) e.push("proposedFix");
  if (!Array.isArray(b.escalationReasons) || b.escalationReasons.length === 0) e.push("escalationReasons");
  return e;
}
