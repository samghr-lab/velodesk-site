#!/usr/bin/env bash
# Mutation check for the Agent's status logic (run from the repo root; needs pwsh): each mutant edits the Agent and the Agent-vs-server parity tests MUST fail.
set -u
P=agent/endpoint/VeloDesk-EndpointAgent.ps1; cp $P /tmp/agent.orig; trap "cp /tmp/agent.orig $P" EXIT INT TERM; surv=0; n=0; bad=0
m() { n=$((n+1)); python3 - "$P" "$2" "$3" <<'PY' || { echo "BAD MUTANT PATTERN: $1"; cp /tmp/agent.orig $P; bad=$((bad+1)); return; }
import sys
f,old,new=sys.argv[1],sys.argv[2],sys.argv[3]; s=open(f,encoding='utf-8').read()
if s.count(old)!=1: sys.exit(1)
open(f,'w',encoding='utf-8').write(s.replace(old,new))
PY
  if [ -n "${DRY:-}" ]; then cp /tmp/agent.orig $P; return; fi
  if node --test tests/endpoint-agent.test.mjs tests/endpoint-scenarios.test.mjs >/dev/null 2>&1; then echo "SURVIVED  $1"; surv=$((surv+1)); else echo "killed    $1"; fi
  cp /tmp/agent.orig $P; }
m a1-no-verification-needed " if(\$items.Count -eq 0){return 'inconclusive'}" " if(\$items.Count -eq 0){return 'success'}"
m a2-partial-without-all-measured "-and \$onlyPs -and \$haveAll -and \$progress" "-and \$onlyPs -and \$progress"
m a3-unhealthy-no-progress-success "return 'partial'}; return 'failed' }" "return 'partial'}; return 'success' }"
m a4-reboot-success " if(\$reboot.Count -gt 0){return 'inconclusive'}" ""
m a5-partial-no-progress "-and \$haveAll -and \$progress){return 'partial'}" "-and \$haveAll){return 'partial'}"
m a6-partial-any-tool "-and \$onlyPs -and \$have" "-and \$have"
m a7-service-ignored " if(\$s.finalState -ne \$s.originalState -and -not (\$s.originalState -eq 'stopped' -and \$s.finalState -eq 'running' -and \$s.restartAttempted)){return 'failed'}
 }
 \$failed" " }
 \$failed"
m a8-interrupted-lost " if(\$State -eq 'interrupted'){return 'interrupted'}
 foreach(\$s in \$services){
  if(\$s.restartAttempted" " foreach(\$s in \$services){
  if(\$s.restartAttempted"
m a9-judge-le "progress=(\$v.after -lt \$v.before);fault=(\$v.before -gt 0)" "progress=(\$v.after -le \$v.before);fault=(\$v.before -gt 0)"
m a10-judge-pass-always "pass=((\$v.before -eq 0) -or (\$v.after -lt \$v.before))" "pass=\$true"
m a11-baseline-after-delete "\$tempBefore=\$null; if(\$Mode -eq 'slow'){\$tempBefore=Get-VdTempCount}" "\$tempBefore=\$null"
m a12-schema-old "schema='velodesk-agent-result/4'" "schema='velodesk-agent-result/3'"
m a13-exit-failed-zero "if(\$Status -eq 'failed'){return 1};" ""
m a14-exit-partial-one "if(\$Status -eq 'partial'){return 7}" "if(\$Status -eq 'partial'){return 1}"
# ---- Phase 3 ----
m a15-dns-threshold "'dns_resolve'{return @{pass=(\$v.after -ge 2)" "'dns_resolve'{return @{pass=(\$v.after -ge 1)"
m a16-web-zero-ok "'net_web'{return @{pass=(\$v.after -ge 1)" "'net_web'{return @{pass=(\$v.after -ge 0)"
m a17-gateway-always-ok "pass=([string]\$v.after -ne 'none')" "pass=\$true"
m a18-spool-any-ok "'spool_files'{return @{pass=(\$v.after -eq 0)" "'spool_files'{return @{pass=\$true"
m a19-process-not-replaced-ok "pass=((\$v.after -ge 1) -and (\$v.replaced -eq \$true))" "pass=(\$v.after -ge 1)"
m a20-no-contra-gw-after " if(\$g -and \$w -and [string]\$g.after -eq 'none' -and \$w.after -gt 0){return 'inconclusive'}" ""
m a21-no-contra-gw-before " if(\$g -and \$w -and [string]\$g.before -eq 'none' -and \$null -ne \$w.before -and \$w.before -gt 0){return 'inconclusive'}" ""
m a22-no-contra-process " if(\$pp -and \$pp.after -eq 0 -and \$pp.replaced -eq \$true){return 'inconclusive'}" ""
m a23-no-fault-gate " if(\$FaultRequired.ContainsKey(\$Fix) -and \$FaultRequired[\$Fix] -and @(\$measured | Where-Object{\$_.fault -eq \$true}).Count -eq 0){return 'inconclusive'}" ""
m a24-services-not-required " if(\$VerifyServices.ContainsKey(\$Fix)){" " if(\$false){"
m a25-missing-ignored " if(\$missing.Count -gt 0){return 'inconclusive'}" ""
m a26-unhealthy-always-partial "if(\$unhealthy.Count -gt 0){ if(\$progress){return 'partial'}; return 'failed' }" "if(\$unhealthy.Count -gt 0){ return 'partial' }"
m a27-replaced-default-true "\$rep=(@(\$ea).Count -gt 0); foreach" "\$rep=\$true; foreach"
m a28-measure-when-interrupted "if(\$state -ne 'interrupted'){" "if(\$true){"
m a29-baseline-faked "'dns'{\$vb.dns=Get-VdDnsCount}" "'dns'{\$vb.dns=3}"
m a30-captive-counts "([string]\$r.Content).Trim() -eq 'Microsoft Connect Test'" "([string]\$r.Content).Trim() -ne ''"
m a33-notfound-is-unmeasurable "if(\$_.CategoryInfo.Category -eq 'ObjectNotFound' -or [string]\$_.FullyQualifiedErrorId -like '*NotFound*'){ \$rt=@() } else { throw }" "throw"
m a31-route-none-lost "if(\$rt.Count -eq 0){return 'none'}" "if(\$rt.Count -eq 0){return 'present'}"
m a32-interrupt-not-written "if(-not \$measured){\$state='interrupted'; \$ctx.verification=@()}" ""
echo "mutants: $n, survived: $surv, bad patterns: $bad"; [ $surv -eq 0 ] && [ $bad -eq 0 ]
