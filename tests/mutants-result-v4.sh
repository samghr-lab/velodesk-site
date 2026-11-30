#!/usr/bin/env bash
# Mutation check for Phase 2 (run from the repo root): each mutant edits lib/fix/result-v4.mjs (or its wiring) and tests/result-v4.test.mjs MUST then fail.
# A surviving mutant = a rule nobody tests. Every safety rule of the status model has at least one mutant.
set -u
T="tests/result-v4.test.mjs"; R=lib/fix/result-v4.mjs; S=lib/integrity/signed-result.mjs; Q=lib/authority/run-start.mjs; A=lib/fix/agent-result.mjs
cp $R /tmp/r4.orig; cp $S /tmp/sr.orig; cp $Q /tmp/rs.orig; cp $A /tmp/ar.orig; surv=0; n=0
m() { # name file old new
  n=$((n+1)); python3 - "$2" "$3" "$4" <<'PY' || { echo "BAD MUTANT PATTERN: $1"; cp /tmp/r4.orig $R; cp /tmp/sr.orig $S; cp /tmp/rs.orig $Q; cp /tmp/ar.orig $A; exit 3; }
import sys
f,old,new=sys.argv[1],sys.argv[2],sys.argv[3]; s=open(f,encoding='utf8').read()
if s.count(old)!=1: sys.exit(1)
open(f,'w',encoding='utf8').write(s.replace(old,new))
PY
  if node --test $T >/dev/null 2>&1; then echo "SURVIVED  $1"; surv=$((surv+1)); else echo "killed    $1"; fi
  cp /tmp/r4.orig $R; cp /tmp/sr.orig $S; cp /tmp/rs.orig $Q; cp /tmp/ar.orig $A
}
m r1-completed-is-success     $R 'completed: { status: "inconclusive", reason: "legacy_completed_without_verification" }' 'completed: { status: "success", reason: "legacy_completed_without_verification" }'
m r2-needs-reboot-success     $R 'needs_reboot: { status: "inconclusive", reason: "reboot_required" }' 'needs_reboot: { status: "success", reason: "reboot_required" }'
m r3-error-not-failed         $R 'error: { status: "failed", reason: "legacy_error" }' 'error: { status: "inconclusive", reason: "legacy_error" }'
m r4-no-signature-needed      $R 'const authenticated = !!(verified && verified.ok === true &&' 'const authenticated = !!(true || verified && verified.ok === true &&'
m r5-ok-truthy                $R 'verified.ok === true &&' 'verified.ok &&'
m r6-device-unchecked         $R ' && verified.deviceId === raw.deviceId && verified.runId === raw.runId);' ' && verified.runId === raw.runId);'
m r7-run-unchecked            $R ' && verified.deviceId === raw.deviceId && verified.runId === raw.runId);' ' && verified.deviceId === raw.deviceId);'
m r8-unknown-schema-signed    $R 'const SIGNED_SCHEMAS = [SCHEMA_V2, SCHEMA_V3, SCHEMA_V4];' 'const SIGNED_SCHEMAS = [SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, "velodesk-agent-result/9"];'
m r9-original-status-dropped  $R 'const o = { ...base, originalSchema: schema, originalStatus };' 'const o = { ...base, originalSchema: schema, originalStatus: null };'
m r10-not-frozen              $R 'const deepFreeze = (o) => { if (o && typeof o === "object" && !Object.isFrozen(o)) { Object.freeze(o); Object.values(o).forEach(deepFreeze); } return o; };' 'const deepFreeze = (o) => o;'
m r11-success-without-checks  $R '} else if (required.length === 0) { derived = "inconclusive"; reasons.push("no_verification_defined_for_this_fix"); }' '} else if (required.length === 0) { derived = "success"; reasons.push("no_verification_defined_for_this_fix"); }'
m r12-missing-check-ok        $R 'else if (!haveAll) { derived = "inconclusive"; reasons.push("verification_missing"); }' 'else if (!haveAll) { derived = "success"; reasons.push("verification_missing"); }'
m r13-failed-check-ok         $R 'else if (!allPass) { derived = "failed"; reasons.push("verification_failed"); }' 'else if (!allPass) { derived = "success"; reasons.push("verification_failed"); }'
m r14-reboot-success          $R 'else if (reboot) { derived = "inconclusive"; reasons.push("reboot_required"); }' 'else if (reboot) { derived = "success"; reasons.push("reboot_required"); }'
m r15-partial-no-progress     $R 'const divisible = PARTIAL_CAPABLE[r.mode] === true && failedSteps.every((s) => s.tool === "powershell") && haveAll && anyProgress;' 'const divisible = PARTIAL_CAPABLE[r.mode] === true && failedSteps.every((s) => s.tool === "powershell") && haveAll;'
m r17-partial-any-tool        $R 'failedSteps.every((s) => s.tool === "powershell") && haveAll && anyProgress;' 'haveAll && anyProgress;'
m r19-claim-rosier-ok         $R 'if (RANK[r.status] < RANK[derived]) out.push("status_overstated");' ''
m r21-derived-wins-always     $R 'let status = RANK[r.status] > RANK[derived] ? r.status : derived;' 'let status = derived;'
m r22-inconsistent-stays      $R 'if (out.length && RANK[status] < RANK.cancelled) status = "failed";' ''
m r23-service-bad-ignored     $R 'else if (serviceBad) { derived = "failed"; reasons.push("service_not_restored"); }' ''
m r24-step-failed-ignored     $R 'else if (failedSteps.length) {' 'else if (false) {'
m r25-progress-wrong          $R 'if (v && v.check === "temp_cleanup") return { pass: v.before === 0 || v.after < v.before, progress: v.after < v.before };' 'if (v && v.check === "temp_cleanup") return { pass: true, progress: v.after < v.before };'
m r26-progress-le             $R 'progress: v.after < v.before };' 'progress: v.after <= v.before };'
m r27-device-verdict          $R '|| !COUNT(v.before) || !COUNT(v.after))) p.push("bad_verification:" + i);' ')) p.push("bad_verification:" + i);'
m r28-extra-key-in-check      $R 'Object.keys(v).some((k) => !["check", "before", "after"].includes(k)) ||' ''
m r29-check-any-fix           $R '&& CHECKS[v.check].fixes.includes(r.mode);' ';'
m r30-duplicates-ok           $R 'if (Array.isArray(r.verification) && new Set(r.verification.map((v) => v && v.check)).size !== r.verification.length) p.push("duplicate_verification");' ''
m r31-outcome-key-allowed     $R 'const KEYS = ["schema", "mode", "status",' 'const KEYS = ["schema", "mode", "outcome", "status",'
m r32-blockedby-free          $R 'if (r.status === "blocked") { if (!BLOCKED_BY.includes(r.blockedBy)) p.push("bad_blockedBy"); } else if (r.blockedBy !== undefined) p.push("blockedBy_without_blocked");' ''
m r33-blocked-without-cause   $R 'if (r.blockedBy === "restore_point") out.push("blocked_without_cause");' ''
m r34-changes-while-blocked   $R 'if (steps.length || r.changesApplied) out.push("changes_while_blocked"); }' '}'
m r35-cancel-after-rp         $R 'if (r.restorePoint.status !== "not_attempted") out.push("restore_point_before_stop");' ''
m r36-rp-block-ignored        $R 'if (r.changesApplied || steps.length) out.push("changes_without_restore_point");' ''
m r37-override-unlogged       $R 'if (dec.via === "override_logged" && r.restorePoint.override !== true) out.push("override_not_logged");' ''
m r38-interrupted-lost        $R 'else if (r.status === "interrupted") { derived = "interrupted"; reasons.push("interrupted"); }' ''
m r39-legacy-assess-skipped   $R 'if (raw.schema === SCHEMA_V3) { const a = assessResult(raw, { rule });' 'if (false) { const a = assessResult(raw, { rule });'
m w1-signed-v4-refused        $S 'raw.schema !== RESULT_SCHEMA_V3 && raw.schema !== RESULT_SCHEMA_V4) return no("unsigned_schema");' 'raw.schema !== RESULT_SCHEMA_V3) return no("unsigned_schema");'
m w2-signed-v2-removed        $S 'if (raw.schema !== RESULT_SCHEMA_V2 && raw.schema !== RESULT_SCHEMA_V3' 'if (raw.schema !== RESULT_SCHEMA_V3'
m w4-accept-no-result         $Q 'return { ...v, result: unifyResult(raw, v) };' 'return v;'
m w5-parser-v4-dropped        $A 'const v4 = o.schema === SCHEMA_V4,' 'const v4 = false && o.schema === SCHEMA_V4,'
# EQUIVALENT mutants, removed on purpose (no observable difference today, shown by reading the code):
#  - PARTIAL_CAPABLE unchecked / partial without haveAll: only `slow` has a REQUIRED check, and anyProgress implies haveAll for a single check. REVISIT when a 2nd fix gets a required check.
#  - status = claim: when claim >= derived the two are identical; claim < derived always adds status_overstated.
#  - acceptResult passing a synthetic ok: acceptResult returns before that line unless verification already succeeded.
#  - dead conditionals simplified in code instead (legacy problems on an inconclusive row; proven re-checking out.length).
echo "mutants: $n, survived: $surv"; [ $surv -eq 0 ]
