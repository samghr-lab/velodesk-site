#!/usr/bin/env bash
# Mutation check for the Agent's status logic (run from the repo root; needs pwsh): each mutant edits the Agent and the Agent-vs-server parity tests MUST fail.
set -u
P=agent/endpoint/VeloDesk-EndpointAgent.ps1; cp $P /tmp/agent.orig; trap "cp /tmp/agent.orig $P" EXIT INT TERM; surv=0; n=0
m() { n=$((n+1)); python3 - "$P" "$2" "$3" <<'PY' || { echo "BAD MUTANT PATTERN: $1"; cp /tmp/agent.orig $P; exit 3; }
import sys
f,old,new=sys.argv[1],sys.argv[2],sys.argv[3]; s=open(f,encoding='utf-8').read()
if s.count(old)!=1: sys.exit(1)
open(f,'w',encoding='utf-8').write(s.replace(old,new))
PY
  if node --test tests/endpoint-agent.test.mjs tests/endpoint-scenarios.test.mjs >/dev/null 2>&1; then echo "SURVIVED  $1"; surv=$((surv+1)); else echo "killed    $1"; fi
  cp /tmp/agent.orig $P; }
m a1-no-verification-needed " if(\$req.Count -eq 0 -or -not \$have){return 'inconclusive'}" " if(\$req.Count -eq 0){return 'success'}; if(-not \$have){return 'inconclusive'}"
m a2-missing-check-success "if(\$req.Count -eq 0 -or -not \$have){return 'inconclusive'}" "if(\$req.Count -eq 0){return 'inconclusive'}"
m a3-failed-check-ok " if(-not \$allPass){return 'failed'}" ""
m a4-reboot-success " if(\$reboot.Count -gt 0){return 'inconclusive'}" ""
m a5-partial-no-progress "-and \$have -and \$progress){return 'partial'}" "-and \$have){return 'partial'}"
m a6-partial-any-tool "-and \$onlyPs -and \$have" "-and \$have"
m a7-service-ignored " if(\$s.finalState -ne \$s.originalState -and -not (\$s.originalState -eq 'stopped' -and \$s.finalState -eq 'running' -and \$s.restartAttempted)){return 'failed'}
 }
 \$failed" " }
 \$failed"
m a8-interrupted-lost " if(\$State -eq 'interrupted'){return 'interrupted'}
 foreach(\$s in \$services){
  if(\$s.restartAttempted" " foreach(\$s in \$services){
  if(\$s.restartAttempted"
m a9-judge-le "progress=(\$v.after -lt \$v.before)}" "progress=(\$v.after -le \$v.before)}"
m a10-judge-pass-always "pass=((\$v.before -eq 0) -or (\$v.after -lt \$v.before))" "pass=\$true"
m a11-baseline-after-delete "\$tempBefore=\$null; if(\$Mode -eq 'slow'){\$tempBefore=Get-VdTempCount}" "\$tempBefore=\$null"
m a12-schema-old "schema='velodesk-agent-result/4'" "schema='velodesk-agent-result/3'"
m a13-exit-failed-zero "if(\$Status -eq 'failed'){return 1};" ""
m a14-exit-partial-one "if(\$Status -eq 'partial'){return 7}" "if(\$Status -eq 'partial'){return 1}"
echo "mutants: $n, survived: $surv"; [ $surv -eq 0 ]
