<#
 Windows 11 test plan, phases 1-3, as a runner. Run it ON the disposable VM (snapshot taken first), in an ELEVATED Windows PowerShell 5.1:
   node tools\win-vm-test\make-test-config.mjs C:\vdtest\cfg
   powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\win-vm-test\Run-Phase123.ps1 -Inputs C:\vdtest\cfg\inputs.json -Evidence C:\vdtest\evidence [-StandardUser (Get-Credential)] [-WaitMinutes 4]
 and ONCE MORE from a NON-elevated prompt (only W3-2 can run there). Every step writes PASS / FAIL / BLOCKED / MANUAL with its evidence into results.md / results.json; a failing step never stops the run and is never hidden.
 STATUS: written on Linux, parse-checked only. It has NOT been run on Windows: a step that fails with "runner_error" may be a bug of THIS script, not of the agent: read the evidence before judging.
 It uses only the agent's default install locations and TEST material from make-test-config.mjs. It refuses to run if those locations already exist (use a clean snapshot).
#>
param([Parameter(Mandatory)][string]$Inputs,[Parameter(Mandatory)][string]$Evidence,[pscredential]$StandardUser,[int]$WaitMinutes=0,[switch]$SkipNodeTests)
$ErrorActionPreference='Continue'
$in=Get-Content -Raw -LiteralPath $Inputs | ConvertFrom-Json; New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$PS51="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; $Installer=Join-Path $in.repoRoot 'agent\device\Install-VeloDeskDeviceAgent.ps1'; $Agent=$in.agentPath
$isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$pf=$env:ProgramFiles; $pd=$env:ProgramData; $InstDir="$pf\VeloDesk\DeviceAgent"; $DataDir="$pd\VeloDesk\device"; $AgentInst="$InstDir\VeloDesk-DeviceAgent.ps1"; $CfgInst="$DataDir\agent.json"
$Allowed=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$script:Results=@()
function Save-Text($n,$t){ $p=Join-Path $Evidence $n; Set-Content -LiteralPath $p -Value $t -Encoding UTF8; return $p }
function Step([string]$Id,[string]$Desc,[scriptblock]$Body){
 $r=$null; try{ $r=& $Body }catch{ $r=@{result='FAIL';evidence="runner_error: $($_.Exception.Message)"} }
 if($null -eq $r -or -not $r.result){ $r=@{result='FAIL';evidence='runner_error: step returned nothing'} }
 $script:Results+=[pscustomobject]@{id=$Id;desc=$Desc;result=$r.result;evidence=[string]$r.evidence;time=(Get-Date).ToString('s')}
 Write-Host ("{0,-8} {1,-8} {2}" -f $Id,$r.result,$Desc); if($r.result -ne 'PASS'){ Write-Host ("   EVIDENCE[{0}]: {1}" -f $Id,([string]$r.evidence)) }
}
function Pass($e){@{result='PASS';evidence=$e}}; function Fail($e){@{result='FAIL';evidence=$e}}; function Blocked($e){@{result='BLOCKED';evidence=$e}}; function Manual($e){@{result='MANUAL';evidence=$e}}
function Inst([string[]]$A){ $o=& $PS51 -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $Installer @A 2>&1 | Out-String; return @{out=$o.Trim();code=$LASTEXITCODE} }
function InstallArgs($cfg=$in.configPath,$cfgSha=$in.configSha256,$agent=$Agent,$agentSha=$in.agentSha256){ return @('-Action','install','-AgentSource',$agent,'-ExpectedSha256',$agentSha,'-ConfigSource',$cfg,'-ExpectedConfigSha256',$cfgSha) }
function Get-Sha($p){ (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
function Test-TreeAcl([string]$Dir){
 $bad=@(); foreach($i in @(Get-Item -LiteralPath $Dir -Force)+@(Get-ChildItem -LiteralPath $Dir -Recurse -Force)){
  $a=Get-Acl -LiteralPath $i.FullName; foreach($r in $a.Access){ $s=$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value; if($Allowed -cnotcontains $s){$bad+="$($i.FullName): ace $s"} }
  if(($i.FullName.TrimEnd("\") -ieq $Dir.TrimEnd("\")) -and -not $a.AreAccessRulesProtected){$bad+="$($i.FullName): inheritance not removed"}; $o=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value; if($Allowed -cnotcontains $o){$bad+="$($i.FullName): owner $o"} }
 return $bad
}
function Get-VdTasks{ @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'VeloDesk Device Agent*' }) }
function Reset-Install{ if($isAdmin){ [void](Inst @('-Action','uninstall','-RemoveData')) } }

# ---------------- environment ----------------
Save-Text 'env.txt' ((@("whoami: $(whoami)","admin: $isAdmin","winver: $([Environment]::OSVersion.Version)","PS: $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition)","computer: $env:COMPUTERNAME") + (Get-ComputerInfo -ErrorAction SilentlyContinue | Out-String -Stream | Select-Object -First 12)) -join "`n") | Out-Null
$dirty=@($InstDir,$DataDir | Where-Object { Test-Path -LiteralPath $_ })
if($dirty.Count -gt 0 -and $isAdmin){ Write-Host "refusing to run: $($dirty -join ', ') already exist. Revert the snapshot."; exit 3 }

# ---------------- phase 1 ----------------
if($SkipNodeTests){ Step 'W1-1' 'node tests on Windows PowerShell 5.1' { Blocked 'skipped by -SkipNodeTests' } }
else{ Step 'W1-1' 'node tests (interop, installer, http) against Windows PowerShell 5.1' {
  $node=(Get-Command node -ErrorAction SilentlyContinue); if(-not $node){return (Blocked 'node not installed on the VM')}
  $env:VELODESK_PS_EXE=$PS51; Push-Location $in.repoRoot; try{ $o=& node --test tests/s5-agent-interop.test.mjs tests/s5-installer.test.mjs tests/s5-agent-http.test.mjs 2>&1 | Out-String }finally{Pop-Location}
  $f=Save-Text 'phase1-tap.txt' $o; foreach($ln in @($o -split "`n" | Where-Object { $_ -match 'H8 evidence' })){ Write-Host ('   '+$ln.Trim()) };  if($o -match '(?m)^not ok'){ $tapLines=@($o -split "`n"); $first=0; for($k=0;$k -lt $tapLines.Count;$k++){ if($tapLines[$k] -match '^not ok'){$first=$k;break} }; Write-Host ('   TAP not-ok block: '+(($tapLines[$first..([Math]::Min($first+60,$tapLines.Count-1))]) -join "`n   "))}; $p=[regex]::Match($o,'# pass (\d+)').Groups[1].Value; $fl=[regex]::Match($o,'# fail (\d+)').Groups[1].Value; $sk=[regex]::Match($o,'# skipped (\d+)').Groups[1].Value
  if($fl -eq '0' -and $sk -eq '0' -and [int]$p -ge 24){ Pass "pass=$p fail=$fl skipped=$sk ($f)" } else { Fail "pass=$p fail=$fl skipped=$sk ($f): read the failing subtests" } } }

# ---------------- phase 2 ----------------
Step 'W2-1' 'execution policy list (a MachinePolicy/UserPolicy of AllSigned/Restricted blocks the unsigned agent)' {
 $l=Get-ExecutionPolicy -List | Out-String; Save-Text 'w2-1-executionpolicy.txt' $l | Out-Null
 $pol=@(Get-ExecutionPolicy -List | Where-Object { $_.Scope -in 'MachinePolicy','UserPolicy' -and $_.ExecutionPolicy -ne 'Undefined' })
 if($pol.Count -eq 0){ Pass 'no MachinePolicy/UserPolicy set' } else { Fail ("policy set by GPO: "+(($pol|%{"$($_.Scope)=$($_.ExecutionPolicy)"}) -join ', ')) } }
Step 'W2-2' 'language mode and agent self-test under the installer-style command line' {
 $lm=(& $PS51 -NoProfile -Command '$ExecutionContext.SessionState.LanguageMode' 2>&1 | Out-String).Trim()
 $o=& $PS51 -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $Agent -Mode self-test -ConfigPath $in.configPath 2>&1 | Out-String; $code=$LASTEXITCODE
 Save-Text 'w2-2-selftest.txt' "LanguageMode=$lm`nexit=$code`n$o" | Out-Null
 if($lm -eq 'FullLanguage' -and $code -eq 0 -and $o -match '"agentVersion":1'){ Pass "FullLanguage, self-test exit 0" } else { Fail "LanguageMode=$lm exit=$code (see w2-2-selftest.txt)" } }
Step 'W2-3' 'Defender detections around the test (record, do not disable Defender)' {
 $t=@(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddHours(-2) }); Save-Text 'w2-3-defender.txt' ($t | Out-String) | Out-Null
 if($t.Count -eq 0){ Pass 'no detections in the last 2 hours (Get-MpThreatDetection)' } else { Fail "$($t.Count) detection(s): see w2-3-defender.txt" } }

# ---------------- phase 3 ----------------
Step 'W3-2' 'non-elevated install is refused and writes nothing' {
 if($isAdmin){
  if(-not $StandardUser){ return (Manual 'run this runner from a NON-elevated prompt, or pass -StandardUser so the installer is started as a standard (non-elevated) user') }
  $outf=Join-Path $Evidence 'w3-2-out.txt'; $a=@('-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',$Installer)+(InstallArgs)
  try{ Start-Process -FilePath $PS51 -ArgumentList $a -Credential $StandardUser -LoadUserProfile -Wait -RedirectStandardOutput $outf -WindowStyle Hidden -ErrorAction Stop }catch{ return (Blocked "could not start the installer as the standard user: $($_.Exception.Message)") }
  $o=(Get-Content -Raw -LiteralPath $outf -ErrorAction SilentlyContinue); $made=@($InstDir,$DataDir | Where-Object { Test-Path -LiteralPath $_ })
  if($o -match 'refused: run from an elevated session' -and $made.Count -eq 0){ return (Pass "as standard user: $($o.Trim())") } else { return (Fail "out=$o created=$($made -join ',')") }
 }
 $r=Inst (InstallArgs); $made=@($InstDir,$DataDir | Where-Object { Test-Path -LiteralPath $_ })
 if($r.out -match 'refused: run from an elevated session' -and $r.code -ne 0 -and $made.Count -eq 0){ Pass $r.out } else { Fail "out=$($r.out) code=$($r.code) created=$($made -join ',')" } }
if(-not $isAdmin){ Save-Text 'results.json' ($script:Results | ConvertTo-Json -Depth 4) | Out-Null; $script:Results | Format-Table -AutoSize | Out-String | Write-Host; Write-Host 'Not elevated: only W3-2 ran. Run again elevated for the rest.'; exit 0 }

Step 'W3-1' 'plan output: dirs under Program Files / ProgramData' {
 $r=Inst @('-Action','plan'); $j=$r.out | ConvertFrom-Json
 if($j.ok -ne $false -and $j.installDir -eq $InstDir -and $j.dataDir -eq $DataDir -and @($j.tasks).Count -eq 2){ Pass "install=$($j.installDir) data=$($j.dataDir) tasks=$(@($j.tasks).Count)" } else { Fail $r.out } }
Step 'W3-3' 'unsafe install paths are refused' {
 $ev=@(); $ok=$true; foreach($p in @('C:\Tools\VeloDesk',"C:\Users\$env:USERNAME\vd",'C:\Windows\Temp\vd')){ $r=Inst ((InstallArgs)+@('-InstallDir',$p)); $ev+="$p => $($r.out) [$($r.code)]"; if($r.out -notmatch '^refused:' -or (Test-Path -LiteralPath $p)){$ok=$false} }
 if($ok){Pass ($ev -join '; ')}else{Fail ($ev -join '; ')} }
Step 'W3-4' 'wrong hashes are refused; no files, no tasks' {
 $a=Inst (InstallArgs -agentSha ('0'*64)); $b=Inst (InstallArgs -cfgSha ('0'*64)); $made=@($InstDir,$DataDir | Where-Object { Test-Path -LiteralPath $_ }); $t=@(Get-VdTasks)
 if($a.out -match 'agent hash does not match' -and $b.out -match 'config hash does not match' -and $made.Count -eq 0 -and $t.Count -eq 0){ Pass "$($a.out) | $($b.out)" } else { Fail "a=$($a.out) b=$($b.out) dirs=$($made -join ',') tasks=$($t.Count)" } }
Step 'W3-5' 'correct install: locked ACL tree, owner, 2 SYSTEM tasks' {
 $r=Inst (InstallArgs); Save-Text 'w3-5-install.txt' $r.out | Out-Null
 if($r.out -ne 'installed'){ return (Fail "install output: $($r.out) [$($r.code)]") }
 Save-Text 'w3-5-icacls.txt' ((@(& icacls.exe $InstDir 2>&1) + @(& icacls.exe $DataDir 2>&1)) -join "`n") | Out-Null
 $bad=@(@(Test-TreeAcl $InstDir)+@(Test-TreeAcl $DataDir) | Where-Object { $_ }); $tasks=Get-VdTasks; $ti=@($tasks | ForEach-Object { "$($_.TaskName): user=$($_.Principal.UserId) runlevel=$($_.Principal.RunLevel) multi=$($_.Settings.MultipleInstances) limit=$($_.Settings.ExecutionTimeLimit) rep=$($_.Triggers[0].Repetition.Interval)/$($_.Triggers[0].Repetition.Duration)" })
 Save-Text 'w3-5-tasks.txt' ($ti -join "`n") | Out-Null
 $sysOk=@($tasks | Where-Object { $_.Principal.UserId -in 'SYSTEM','S-1-5-18' -and $_.Principal.RunLevel -eq 'Highest' -and $_.Settings.MultipleInstances -eq 'IgnoreNew' }).Count -eq 2
 if($bad.Count -eq 0 -and $tasks.Count -eq 2 -and $sysOk){ Pass "ACL clean; tasks: $($ti -join ' | ')" } else { Fail "acl problems: $($bad -join '; '); tasks=$($tasks.Count) sysOk=$sysOk" } }
Step 'W3-6' 'standard user cannot modify the install or data directory' {
 if(-not $StandardUser){ return (Manual 'pass -StandardUser (Get-Credential) or test by hand: write/rename/delete in both dirs, rename the install dir, create a junction in the parent') }
 $script=@"
`$r=@(); foreach(`$d in @('$InstDir','$DataDir')){
 try{ Set-Content -LiteralPath "`$d\_probe.txt" -Value x -ErrorAction Stop; `$r+="WRITE_OK `$d" }catch{}
 try{ Add-Content -LiteralPath "`$d\agent.json" -Value ' ' -ErrorAction Stop; `$r+="APPEND_OK `$d" }catch{}
 try{ Remove-Item -LiteralPath "`$d\agent.json" -Force -ErrorAction Stop; `$r+="DELETE_OK `$d" }catch{}
 try{ Rename-Item -LiteralPath `$d -NewName 'vd-moved' -ErrorAction Stop; `$r+="RENAME_OK `$d" }catch{} }
try{ Rename-Item -LiteralPath '$InstDir' -NewName x -ErrorAction Stop; `$r+='RENAME_INSTALL_OK' }catch{}
if(`$r.Count -eq 0){'ALL_DENIED'}else{`$r}
"@
 $sp=Save-Text 'w3-6-probe.ps1' $script; $outf=Join-Path $Evidence 'w3-6-out.txt'
 try{ Start-Process -FilePath $PS51 -ArgumentList @('-NoProfile','-ExecutionPolicy','RemoteSigned','-File',$sp) -Credential $StandardUser -LoadUserProfile -Wait -RedirectStandardOutput $outf -WindowStyle Hidden -ErrorAction Stop }catch{ return (Blocked "could not start a process as the standard user: $($_.Exception.Message)") }
 $o=(Get-Content -Raw -LiteralPath $outf -ErrorAction SilentlyContinue); if($o -match 'ALL_DENIED'){ Pass 'all write/append/delete/rename attempts denied' } else { Fail "output: $o" } }
Step 'W3-12' 'a second run-once while the lock is held prints busy and exits 0' {
 $lk=$null; for($i=0;$i -lt 40 -and -not $lk;$i++){ try{ $lk=[IO.File]::Open("$DataDir\agent.lock",'OpenOrCreate','ReadWrite','None') }catch{ Start-Sleep -Milliseconds 750 } }
 if(-not $lk){ return (Blocked 'could not take the lock (the scheduled task kept it): retry') }
 try{ $o=& $PS51 -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $AgentInst -Mode run-once -ConfigPath $CfgInst 2>&1 | Out-String; $code=$LASTEXITCODE }finally{ $lk.Dispose() }
 if($o.Trim() -eq 'busy' -and $code -eq 0){ Pass 'busy, exit 0' } else { Fail "out=$($o.Trim()) code=$code" } }
Step 'W3-8' 'downgrade and below-floor installs are refused' {
 $v3=Join-Path $Evidence 'agent-v3.ps1'; (Get-Content -Raw -LiteralPath $Agent) -replace '(?m)^\$AgentVersion=1\s*$','$AgentVersion=3' | Set-Content -LiteralPath $v3 -Encoding UTF8 -NoNewline; $h3=Get-Sha $v3
 $a=Inst (InstallArgs -agent $v3 -agentSha $h3); $b=Inst (InstallArgs); Set-Content -LiteralPath "$DataDir\version-floor.txt" -Value '9' -Encoding ASCII; $c=Inst (InstallArgs -agent $v3 -agentSha $h3); Set-Content -LiteralPath "$DataDir\version-floor.txt" -Value '0' -Encoding ASCII
 if($a.out -eq 'installed' -and $b.out -match 'downgrade_refused' -and $c.out -match 'below_version_floor'){ Pass "v3 installed; v1 => $($b.out); floor 9 => $($c.out)" } else { Fail "a=$($a.out) b=$($b.out) c=$($c.out)" } }
Step 'W3-9' 'failed upgrade keeps the previous agent, config and TASKS' {
 $beforeA=Get-Sha $AgentInst; $beforeC=Get-Sha $CfgInst; $tb=@(Get-VdTasks).Count
 $r=Inst (InstallArgs -cfg $in.badConfigPath -cfgSha $in.badConfigSha256 -agent $Agent -agentSha $in.agentSha256)   # equal/greater version needed: the installed one is v3, so this v1 may be refused first
 $note=$r.out
 if($r.out -match 'downgrade_refused'){ $v4=Join-Path $Evidence 'agent-v4.ps1'; (Get-Content -Raw -LiteralPath $Agent) -replace '(?m)^\$AgentVersion=1\s*$','$AgentVersion=4' | Set-Content -LiteralPath $v4 -Encoding UTF8 -NoNewline; $r=Inst (InstallArgs -cfg $in.badConfigPath -cfgSha $in.badConfigSha256 -agent $v4 -agentSha (Get-Sha $v4)); $note=$r.out }
 $afterA=Get-Sha $AgentInst; $afterC=Get-Sha $CfgInst; $ta=@(Get-VdTasks).Count; $bak=Test-Path -LiteralPath "$InstDir\.install-backup"
 if($r.out -match '^install failed' -and $afterA -eq $beforeA -and $afterC -eq $beforeC -and $ta -eq $tb -and $tb -eq 2 -and -not $bak){ Pass "failed as expected; agent/config hashes unchanged; tasks=$ta; no backup left" } else { Fail "out=$note agentSame=$($afterA -eq $beforeA) cfgSame=$($afterC -eq $beforeC) tasks $tb->$ta backupLeft=$bak" } }
Step 'W3-10' 'uninstall keeps data; -RemoveData removes the directories' {
 $r=Inst @('-Action','uninstall'); $t=@(Get-VdTasks).Count; $keep=(Test-Path -LiteralPath $DataDir); $r2=Inst @('-Action','uninstall','-RemoveData'); $gone=-not (Test-Path -LiteralPath $InstDir) -and -not (Test-Path -LiteralPath $DataDir)
 if($t -eq 0 -and $keep -and $gone){ Pass 'tasks removed; data kept; -RemoveData removed both dirs' } else { Fail "tasks=$t dataKept=$keep removed=$gone out=$($r.out)|$($r2.out)" } }
Step 'W3-7a' 'pre-existing dir with an extra ACE (Users:Modify) is repaired, never left open' {
 New-Item -ItemType Directory -Force -Path $InstDir | Out-Null; & icacls.exe $InstDir /grant 'BUILTIN\Users:(OI)(CI)M' | Out-Null
 $r=Inst (InstallArgs); $bad=@(); if(Test-Path -LiteralPath $InstDir){$bad=@(Test-TreeAcl $InstDir)}
 if($r.out -eq 'installed' -and $bad.Count -eq 0){ Pass 'installed and ACL clean after repair' } elseif($r.out -match '^install failed'){ Pass "refused safely: $($r.out)" } else { Fail "out=$($r.out) problems=$($bad -join '; ')" }
 Reset-Install }
Step 'W3-7b' 'pre-existing dir containing a junction is refused with rollback' {
 New-Item -ItemType Directory -Force -Path $InstDir | Out-Null; $tgt=Join-Path $Evidence 'junction-target'; New-Item -ItemType Directory -Force -Path $tgt | Out-Null; cmd /c mklink /J "$InstDir\evil" $tgt | Out-Null
 $r=Inst (InstallArgs); $installedAgent=Test-Path -LiteralPath $AgentInst
 if($r.out -match '^install failed' -and -not $installedAgent -and @(Get-VdTasks).Count -eq 0){ Pass $r.out } else { Fail "out=$($r.out) agentPresent=$installedAgent tasks=$(@(Get-VdTasks).Count)" }
 cmd /c rmdir "$InstDir\evil" | Out-Null; Reset-Install }
if($WaitMinutes -gt 0){ Step 'W3-11' "scheduled cycles run about once a minute for $WaitMinutes minutes, no crash loop" {
 $r=Inst (InstallArgs); if($r.out -ne 'installed'){return (Fail "install: $($r.out)")}; Start-Sleep -Seconds (60*$WaitMinutes+30)
 $log=Get-Content -LiteralPath "$DataDir\agent.log" -ErrorAction SilentlyContinue; Save-Text 'w3-11-agent.log' ($log -join "`n") | Out-Null; $ti=Get-ScheduledTaskInfo -TaskName 'VeloDesk Device Agent'; Save-Text 'w3-11-taskinfo.txt' ($ti | Out-String) | Out-Null
 $n=@($log).Count; if($n -ge $WaitMinutes -and $ti.NumberOfMissedRuns -eq 0){ Pass "log lines=$n lastResult=$($ti.LastTaskResult) missed=$($ti.NumberOfMissedRuns)" } else { Fail "log lines=$n lastResult=$($ti.LastTaskResult) missed=$($ti.NumberOfMissedRuns)" }
 Reset-Install } }
else{ Step 'W3-11' 'scheduled cycles' { Manual 'run again with -WaitMinutes 4' } }

Reset-Install
Save-Text 'results.json' ($script:Results | ConvertTo-Json -Depth 4) | Out-Null
$md=@('| ID | result | step | evidence |','|---|---|---|---|'); foreach($r in $script:Results){ $md+="| $($r.id) | $($r.result) | $($r.desc) | $(($r.evidence -replace '\|','/' -replace '\r?\n',' ').Substring(0,[Math]::Min(300,$r.evidence.Length))) |" }
Save-Text 'results.md' ($md -join "`n") | Out-Null; $script:Results | Format-Table id,result,desc -AutoSize | Out-String | Write-Host
$f=@($script:Results | Where-Object { $_.result -eq 'FAIL' }).Count; Write-Host "FAIL=$f. Evidence folder: $Evidence"; exit $(if($f -gt 0){1}else{0})
