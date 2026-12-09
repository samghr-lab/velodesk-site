<#
 VeloDesk Device Launcher (R-12, design: docs/design/S5-hardening-R12-R13-R19.md).
 A small, STABLE script that the scheduled tasks run instead of the Agent. It is installed (and replaced) only by the installer, never by the Agent's update path.
 It runs the Agent as a CHILD process and owns the crash-loop accounting, so a release that fails before the Agent's own health gate can still be rolled back:
   1. the Agent file must parse; if it does not, the previous version (<agent>.prev) is restored;
   2. after an update the marker update-pending-health.txt is counted once per run-once start; the Agent clears it only after a completed platform round trip;
      more than 3 starts without that proof restore <agent>.prev.
 It never reads the network, the token or the keys. Windows PowerShell 5.1 and PowerShell 7 compatible. NOT a security boundary against a local administrator.
#>
param([ValidateSet('run-once','update')][string]$Mode='run-once',[string]$AgentPath,[string]$ConfigPath)
$ErrorActionPreference='Stop'
function Write-VdLauncherLog([string]$Dir,[string]$Msg){ try{ Add-Content -LiteralPath (Join-Path $Dir 'agent.log') -Value ((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')+' launcher: '+$Msg) -Encoding UTF8 }catch{} }
function Test-VdScriptParses([string]$Path){ try{ $t=$null;$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($Path,[ref]$t,[ref]$e); return (-not ($e -and $e.Count -gt 0)) }catch{ return $false } }
# counts one start while the post-update marker exists. 'none' = no marker; 'counted' = within the allowance; 'exceeded' = the 4th start (or a damaged marker) without proof of health
function Step-VdPendingCounter([string]$Dir){
 $f=Join-Path $Dir 'update-pending-health.txt'; if(-not (Test-Path -LiteralPath $f)){return 'none'}
 $line=''; try{ $line=[string](Get-Content -LiteralPath $f -Encoding ASCII | Select-Object -First 1) }catch{ return 'exceeded' }
 $m=[regex]::Match($line,'^(\d{1,9}) (\d{1,3})$'); $n=if($m.Success){[int]$m.Groups[2].Value+1}else{99}
 if($n -le 3){ try{ Set-Content -LiteralPath $f -Value ("{0} {1}" -f $m.Groups[1].Value,$n) -Encoding ASCII }catch{ return 'exceeded' }; return 'counted' }
 return 'exceeded'
}
# restores <agent>.prev through a temp file in the same directory + Replace (never a half-written agent); the previous file must itself parse
function Restore-VdPrevious([string]$Agent,[string]$Dir,[string]$Why){
 $prev=$Agent+'.prev'; if(-not (Test-Path -LiteralPath $prev)){ Write-VdLauncherLog $Dir "no_previous ($Why)"; return 'no_previous' }
 if(-not (Test-VdScriptParses $prev)){ Write-VdLauncherLog $Dir "previous_unparsable ($Why)"; return 'previous_unparsable' }
 $tmp=$Agent+'.restore-'+[guid]::NewGuid().ToString('N'); $bak=$Agent+'.restore-bak'
 try{ [System.IO.File]::Copy($prev,$tmp,$true); if(Test-Path -LiteralPath $Agent){ [System.IO.File]::Replace($tmp,$Agent,$bak); Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue } else { [System.IO.File]::Move($tmp,$Agent) } }
 catch{ Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; Write-VdLauncherLog $Dir "rollback_failed ($Why)"; return 'rollback_failed' }
 Remove-Item -LiteralPath (Join-Path $Dir 'update-pending-health.txt') -Force -ErrorAction SilentlyContinue
 Write-VdLauncherLog $Dir "rolled_back ($Why)"; return 'rolled_back'
}
# returns the verdict BEFORE the Agent is started: 'ok' | 'rolled_back_crash_loop' | 'rolled_back_unparsable' | 'unrecoverable:<why>'
function Invoke-VdLaunchChecks([string]$Mode,[string]$Agent,[string]$Dir){
 if(-not (Test-Path -LiteralPath $Agent)){ Write-VdLauncherLog $Dir 'agent_missing'; return 'unrecoverable:agent_missing' }
 if(-not (Test-VdScriptParses $Agent)){ $r=Restore-VdPrevious $Agent $Dir 'unparsable'; if($r -eq 'rolled_back'){return 'rolled_back_unparsable'}; return "unrecoverable:$r" }
 if($Mode -eq 'run-once'){ $c=Step-VdPendingCounter $Dir; if($c -eq 'exceeded'){ $r=Restore-VdPrevious $Agent $Dir 'crash_loop'; if($r -eq 'rolled_back'){return 'rolled_back_crash_loop'}; Remove-Item -LiteralPath (Join-Path $Dir 'update-pending-health.txt') -Force -ErrorAction SilentlyContinue; return "unrecoverable:$r" } }
 return 'ok'
}
if($MyInvocation.InvocationName -eq '.'){return}   # dot-sourced by the tests: functions only
if([string]::IsNullOrEmpty($AgentPath) -or [string]::IsNullOrEmpty($ConfigPath)){ Write-Output 'launcher: AgentPath and ConfigPath are required'; exit 2 }
$dir=Split-Path -Parent $ConfigPath
$v=Invoke-VdLaunchChecks $Mode $AgentPath $dir
if($v -like 'unrecoverable:*'){ Write-Output "launcher: $v"; exit 1 }
$ps=(Get-Process -Id $PID).Path; $env:VD_LAUNCHER_ACTIVE='1'   # tells the Agent not to count starts a second time
& $ps -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $AgentPath -Mode $Mode -ConfigPath $ConfigPath
exit $LASTEXITCODE
