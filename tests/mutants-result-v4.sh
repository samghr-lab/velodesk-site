#!/usr/bin/env bash
# Mutation check for Phase 2 (run from the repo root): each mutant edits lib/fix/result-v4.mjs (or its wiring) and tests/result-v4.test.mjs + tests/verification-engine.test.mjs MUST then fail.
# A surviving mutant = a rule nobody tests. Every safety rule of the status model has at least one mutant.
set -u
T="tests/result-v4.test.mjs"; R=lib/fix/result-v4.mjs; S=lib/integrity/signed-result.mjs; Q=lib/authority/run-start.mjs; A=lib/fix/agent-result.mjs
cp $R /tmp/r4.orig; cp $S /tmp/sr.orig; cp $Q /tmp/rs.orig; cp $A /tmp/ar.orig; surv=0; n=0; bad=0
m() { # name file old new
  n=$((n+1)); python3 - "$2" "$3" "$4" <<'PY' || { echo "BAD MUTANT PATTERN: $1"; cp /tmp/r4.orig $R; cp /tmp/sr.orig $S; cp /tmp/rs.orig $Q; cp /tmp/ar.orig $A; bad=1; return; }
import sys
f,old,new=sys.argv[1],sys.argv[2],sys.argv[3]; s=open(f,encoding='utf8').read()
if s.count(old)!=1: sys.exit(1)
open(f,'w',encoding='utf8').write(s.replace(old,new))
PY
  if [ -n "${DRY:-}" ]; then cp /tmp/r4.orig $R; cp /tmp/sr.orig $S; cp /tmp/rs.orig $Q; cp /tmp/ar.orig $A; return; fi
  if node --test $T tests/verification-engine.test.mjs >/dev/null 2>&1; then echo "SURVIVED  $1"; surv=$((surv+1)); else echo "killed    $1"; fi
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
m r11-success-without-checks  $R 'else if (items.length === 0) { derived = "inconclusive"; reasons.push("no_verification_defined_for_this_fix"); }' 'else if (items.length === 0) { derived = "success"; reasons.push("no_verification_defined_for_this_fix"); }'
m r12-missing-check-ok        $R 'else if (missingIds.length) { derived = "inconclusive"; reasons.push("verification_missing"); }' 'else if (missingIds.length) { derived = "success"; reasons.push("verification_missing"); }'
m r13-failed-check-ok         $R 'derived = anyProgress ? "partial" : "failed"; reasons.push(anyProgress' 'derived = anyProgress ? "partial" : "success"; reasons.push(anyProgress'
m r14-reboot-success          $R 'else if (reboot) { derived = "inconclusive"; reasons.push("reboot_required"); }' 'else if (reboot) { derived = "success"; reasons.push("reboot_required"); }'
m r15-partial-no-progress     $R 'const divisible = PARTIAL_CAPABLE[r.mode] === true && failedSteps.every((s) => s.tool === "powershell") && haveAll && anyProgress;' 'const divisible = PARTIAL_CAPABLE[r.mode] === true && failedSteps.every((s) => s.tool === "powershell") && haveAll;'
m r17-partial-any-tool        $R 'failedSteps.every((s) => s.tool === "powershell") && haveAll && anyProgress;' 'haveAll && anyProgress;'
m r19-claim-rosier-ok         $R 'if (RANK[r.status] < RANK[derived]) out.push("status_overstated");' ''
m r21-derived-wins-always     $R 'let status = RANK[r.status] > RANK[derived] ? r.status : derived;' 'let status = derived;'
m r22-inconsistent-stays      $R 'if (out.length && RANK[status] < RANK.cancelled) status = "failed";' ''
m r23-service-bad-ignored     $R 'else if (serviceBad) { derived = "failed"; reasons.push("service_not_restored"); }' ''
m r24-step-failed-ignored     $R 'else if (failedSteps.length) {' 'else if (false) {'
m r25-progress-wrong          $R 'case "temp_cleanup": return { pass: v.before === 0 || v.after < v.before,' 'case "temp_cleanup": return { pass: true,'
m r26-progress-le             $R 'progress: v.after < v.before };' 'progress: v.after <= v.before };'
m r27-device-verdict          $R 'e.keys.every((k) => Object.prototype.hasOwnProperty.call(v, k)) && e.ok(v);' 'e.keys.every((k) => Object.prototype.hasOwnProperty.call(v, k));'
m r28-extra-key-in-check      $R 'return Object.keys(v).length === e.keys.length && ' 'return '
m r29-check-any-fix           $R ' || !CHECKS[v.check].fixes.includes(mode)) return false;' ') return false;'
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
# ---- Phase 3 (verification engine) mutants ----
m p1-dns-threshold-1          $R 'case "dns_resolve": return { pass: v.after >= 2,' 'case "dns_resolve": return { pass: v.after >= 1,'
m p2-dns-threshold-3          $R 'case "dns_resolve": return { pass: v.after >= 2,' 'case "dns_resolve": return { pass: v.after >= 3,'
m p3-dns-progress-from-null   $R 'case "dns_resolve": return { pass: v.after >= 2, progress: v.before !== null && v.after > v.before };' 'case "dns_resolve": return { pass: v.after >= 2, progress: v.after > (v.before ?? 0) };'
m p4-web-needs-both           $R 'case "net_web": return { pass: v.after >= 1,' 'case "net_web": return { pass: v.after >= 2,'
m p5-web-zero-ok              $R 'case "net_web": return { pass: v.after >= 1,' 'case "net_web": return { pass: v.after >= 0,'
m p6-gateway-present-bad      $R 'case "net_gateway": return { pass: v.after !== "none",' 'case "net_gateway": return { pass: v.after === "answers",'
m p7-gateway-none-ok          $R 'case "net_gateway": return { pass: v.after !== "none",' 'case "net_gateway": return { pass: true,'
m p8-spool-nonzero-ok         $R 'case "spool_files": return { pass: v.after === 0,' 'case "spool_files": return { pass: v.after <= v.before,'
m p9-process-not-replaced-ok  $R 'return { pass: v.after >= 1 && v.replaced === true, progress: false };' 'return { pass: v.after >= 1, progress: false };'
m p11-no-contradiction-gate   $R 'else if (contra.length) { derived = "inconclusive"; reasons.push("contradictory_measurements"); notes.push(...contra); }' ''
m p12-contra-gw-after         $R 'if (g && w && g.after === "none" && w.after > 0) out.push("gateway_none_but_web_ok_after");' ''
m p13-contra-gw-before        $R 'if (g && w && g.before === "none" && w.before !== null && w.before > 0) out.push("gateway_none_but_web_ok_before");' ''
m p14-contra-process          $R 'if (ps && ps.after === 0 && ps.replaced === true) out.push("no_process_but_replaced");' ''
m p15-fault-not-required      $R 'else if (FAULT_REQUIRED[r.mode] && !measured.some((i) => i.fault === true)) {' 'else if (false) {'
m p16-fault-null-is-fault     $R 'case "dns_resolve": return v.before === null ? null : v.before < 2;' 'case "dns_resolve": return v.before === null ? true : v.before < 2;'
m p17-fault-spool-inverted    $R 'case "spool_files": return v.before === null ? null : v.before > 0;' 'case "spool_files": return v.before === null ? null : v.before >= 0;'
m p18-fault-web-wrong         $R 'case "net_web": return v.before === null ? null : v.before === 0;' 'case "net_web": return v.before === null ? null : v.before < 2;'
m p19-fault-gw-wrong          $R 'case "net_gateway": return v.before === null ? null : v.before === "none";' 'case "net_gateway": return v.before === null ? null : v.before !== "answers";'
m p20-baseline-reason         $R 'measured.some((i) => i.fault === null) ? "baseline_missing" : "no_fault_observed_before"' '"no_fault_observed_before"'
m p21-unhealthy-progress-any  $R 'derived = anyProgress ? "partial" : "failed"; reasons.push(anyProgress ? "partial:measured_progress_not_complete" : "verification_failed");' 'derived = "partial"; reasons.push("partial:measured_progress_not_complete");'
m p22-unhealthy-ignored       $R 'else if (unhealthy.length) {' 'else if (false) {'
m p23-missing-after-unhealthy $R 'else if (missingIds.length) { derived = "inconclusive"; reasons.push("verification_missing"); }' ''
m p24-service-state-optional  $R 'for (const n of reqSvc) {' 'for (const n of []) {'
m p25-interrupted-no-changes  $R 'if (steps.length === 0 && r.changesApplied && r.status !== "interrupted") out.push("changes_without_steps");' 'if (steps.length === 0 && r.changesApplied) out.push("changes_without_steps");'
m p26-process-before-bound    $R 'CNT_OR_NULL(v.before, 1000) && CNT(v.after, 1000) && typeof v.replaced === "boolean"' 'CNT_OR_NULL(v.before, 1000) && CNT(v.after, 1000)'
m p27-gateway-state-free      $R '(v.before === null || GATEWAY_STATES.includes(v.before)) && GATEWAY_STATES.includes(v.after)' 'true'
m p28-dns-total-free          $R 'v.total === DNS_NAMES.length && CNT_OR_NULL(v.before, DNS_NAMES.length) && CNT(v.after, DNS_NAMES.length)' 'CNT_OR_NULL(v.before, 1e6) && CNT(v.after, 1e6)'
m p29-web-bound-free          $R 'v.total === WEB_PROBES && CNT_OR_NULL(v.before, WEB_PROBES) && CNT(v.after, WEB_PROBES)' 'v.total === WEB_PROBES'
m p30-state-unchanged-fault   $R 'notes.push(...reqSvc.filter(' 'if (false) notes.push(...reqSvc.filter('
# EQUIVALENT mutants, removed on purpose (no observable difference today, shown by reading the code):
#  - Phase 3: process_state pass without `after >= 1` (replaced=true with after=0 is already caught by the contradiction gate, which runs first).
#  - PARTIAL_CAPABLE unchecked / partial without haveAll: only `slow` has a REQUIRED check, and anyProgress implies haveAll for a single check. REVISIT when a 2nd fix gets a required check.
#  - status = claim: when claim >= derived the two are identical; claim < derived always adds status_overstated.
#  - acceptResult passing a synthetic ok: acceptResult returns before that line unless verification already succeeded.
#  - dead conditionals simplified in code instead (legacy problems on an inconclusive row; proven re-checking out.length).
echo "mutants: $n, survived: $surv, bad patterns: $bad"; [ $surv -eq 0 ] && [ $bad -eq 0 ]
