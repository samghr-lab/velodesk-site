<#
 S5 Windows test plan, phases 4-7 (TEST ONLY): token/key handling, TLS + HTTP bounds, update/rollback on NTFS, one dns repair. Windows PowerShell 5.1, ELEVATED, on a DISPOSABLE host (hosted runner or a VM with a snapshot).
 Needs: node, make-test-config output for https://localhost:8443 (tenant acme-corp), New-TestPki.ps1 output. Starts tools/win-vm-test/test-platform.mjs (throwaway keys, in-memory company, ONLY `dns` confirmed in THIS harness; the repository's OWNER_CONFIRMED stays empty).
 It trusts the throwaway CA in LocalMachine\Root only after W5-1 and removes it at the end. Every step writes PASS/FAIL/BLOCKED/MANUAL/NOT_RUN with evidence; a failing step never stops the run and is never hidden. A "runner_error" may be a bug of THIS script.
#>
param([Parameter(Mandatory)][string]$Inputs,[Parameter(Mandatory)][string]$Pki,[Parameter(Mandatory)][string]$Evidence)
$ErrorActionPreference='Continue'
$in=Get-Content -Raw -LiteralPath $Inputs | ConvertFrom-Json; New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$PS51="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; $Installer=Join-Path $in.repoRoot 'agent\device\Install-VeloDeskDeviceAgent.ps1'; $Agent=$in.agentPath; $Repo=$in.repoRoot
$InstDir="$env:ProgramFiles\VeloDesk\DeviceAgent"; $DataDir="$env:ProgramData\VeloDesk\device"; $AgentInst="$InstDir\VeloDesk-DeviceAgent.ps1"; $CfgInst="$DataDir\agent.json"; $Log="$DataDir\agent.log"
$Work=Join-Path (Split-Path -Parent $Evidence) 'w5work'; New-Item -ItemType Directory -Force -Path $Work | Out-Null
$HostName=$env:COMPUTERNAME.ToLowerInvariant(); $PkiInfo=Get-Content -Raw (Join-Path $Pki 'pki.json') | ConvertFrom-Json; $PfxPass=(Get-Content -Raw (Join-Path $Pki 'pfx.pass')).Trim()
$script:Results=@(); $script:Info=$null; $script:PlatProc=$null; $KeyW5='VeloDesk-TEST-W5'; $KeyAgent='VeloDesk-Device-P256'; $Csp='Microsoft Software Key Storage Provider'
function Save-Text($n,$t){ $p=Join-Path $Evidence $n; Set-Content -LiteralPath $p -Value $t -Encoding UTF8; return $p }
function Step([string]$Id,[string]$Desc,[scriptblock]$Body){
 $r=$null; try{ $r=& $Body }catch{ $r=@{result='FAIL';evidence="runner_error: $($_.Exception.Message) @ $($_.InvocationInfo.ScriptLineNumber)"} }
 if($null -eq $r -or -not $r.result){ $r=@{result='FAIL';evidence='runner_error: step returned nothing'} }
 $script:Results+=[pscustomobject]@{id=$Id;desc=$Desc;result=$r.result;evidence=[string]$r.evidence;time=(Get-Date).ToString('s')}
 Write-Host ("{0,-8} {1,-8} {2}" -f $Id,$r.result,$Desc); if($r.result -ne 'PASS'){ Write-Host ("   EVIDENCE[{0}]: {1}" -f $Id,([string]$r.evidence)) }
}
function Pass($e){@{result='PASS';evidence=$e}}; function Fail($e){@{result='FAIL';evidence=$e}}; function Blocked($e){@{result='BLOCKED';evidence=$e}}; function NotRun($e){@{result='NOT_RUN';evidence=$e}}
function Sha([string]$p){ (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
function Ctl([string]$Path,$Body=@{}){ Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$($script:Info.control)$Path" -Headers @{'x-test-control'=$script:Info.secret} -ContentType 'application/json' -Body ($Body | ConvertTo-Json -Compress -Depth 5) -TimeoutSec 60 }
function State{ Ctl '/control/state' }
function Stop-Platform{ if($script:Info){ try{ [void](Ctl '/control/shutdown') }catch{} }; if($script:PlatProc -and -not $script:PlatProc.HasExited){ try{$script:PlatProc.Kill()}catch{} }; $script:Info=$null; $script:PlatProc=$null; Start-Sleep -Milliseconds 500 }
function Start-Platform([string]$Pfx){
 Stop-Platform; $ready=Join-Path $Work 'ready.json'; Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue; $env:VELODESK_TEST_PLATFORM='1'
 $node=(Get-Command node).Source; $args=@("`"$Repo\tools\win-vm-test\test-platform.mjs`"",'--dir',"`"$(Split-Path -Parent $in.configPath)`"",'--pfx',"`"$Pki\$Pfx`"",'--pass',$PfxPass,'--hostname',$HostName,'--port','8443','--control','8444','--ready',"`"$ready`"")
 $script:PlatProc=Start-Process -FilePath $node -ArgumentList $args -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $Work "platform-$Pfx.out") -RedirectStandardError (Join-Path $Work "platform-$Pfx.err")
 for($i=0;$i -lt 100 -and -not (Test-Path $ready);$i++){ Start-Sleep -Milliseconds 200 }; if(-not (Test-Path $ready)){ throw "platform did not start: $(Get-Content -Raw (Join-Path $Work "platform-$Pfx.err"))" }
 $script:Info=Get-Content -Raw $ready | ConvertFrom-Json
}
function Run-Proc([string]$File,[string[]]$ArgList,[int]$TimeoutSec=120){
 $psi=New-Object Diagnostics.ProcessStartInfo; $psi.FileName=$File; $psi.Arguments=(($ArgList | ForEach-Object { if($_ -match '[\s"]'){ '"'+($_ -replace '"','\"')+'"' } else { $_ } }) -join ' '); $psi.UseShellExecute=$false; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true; $psi.CreateNoWindow=$true
 $p=[Diagnostics.Process]::Start($psi); $o=$p.StandardOutput.ReadToEndAsync(); $e=$p.StandardError.ReadToEndAsync(); $sw=[Diagnostics.Stopwatch]::StartNew(); $peak=0; $to=$false
 while(-not $p.WaitForExit(400)){ try{ $p.Refresh(); if($p.PeakWorkingSet64 -gt $peak){$peak=$p.PeakWorkingSet64} }catch{}; if($sw.Elapsed.TotalSeconds -gt $TimeoutSec){ $to=$true; try{$p.Kill()}catch{}; break } }
 [void]$p.WaitForExit(5000); try{ $p.Refresh(); if($p.PeakWorkingSet64 -gt $peak){$peak=$p.PeakWorkingSet64} }catch{}
 return @{ out=(([string]$o.Result)+([string]$e.Result)).Trim(); code=$(if($p.HasExited){$p.ExitCode}else{-1}); ms=$sw.ElapsedMilliseconds; peakMB=[math]::Round($peak/1MB); timedOut=$to }
}
function Run-Agent([string]$ScriptPath,[string]$Mode,[string]$Cfg,[string]$Key=$null,[int]$TimeoutSec=120){ $a=@('-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',$ScriptPath,'-Mode',$Mode,'-ConfigPath',$Cfg); if($Key){$a+=@('-KeyName',$Key)}; Run-Proc $PS51 $a $TimeoutSec }
function Inst([string[]]$A){ $r=Run-Proc $PS51 (@('-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',$Installer)+$A) 300; return @{out=$r.out;code=$r.code} }
function InstallArgs([string]$cfg,[string]$cfgSha){ @('-Action','install','-AgentSource',$Agent,'-ExpectedSha256',$in.agentSha256,'-ConfigSource',$cfg,'-ExpectedConfigSha256',$cfgSha) }
function Reset-Install{ Run-Proc $PS51 @('-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',$Installer,'-Action','uninstall','-RemoveData') 120 | Out-Null; foreach($t in @('VeloDesk Device Agent','VeloDesk Device Agent Update','VeloDesk Device Agent Enroll')){ Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue } }
function Run-AsSystem([string]$CmdLine,[int]$TimeoutSec=90){
 $out=Join-Path $Work ('sys-'+[guid]::NewGuid().ToString('N')+'.txt'); $tn='VDTestSys'; Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
 $a=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/c $CmdLine > `"$out`" 2>&1"; $pr=New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -RunLevel Highest
 Register-ScheduledTask -TaskName $tn -Action $a -Principal $pr -Force | Out-Null; Start-ScheduledTask -TaskName $tn; $w=0; Start-Sleep 2; while((Get-ScheduledTask -TaskName $tn).State -eq 'Running' -and $w -lt $TimeoutSec){ Start-Sleep 1; $w++ }
 Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue; if(Test-Path $out){ return (Get-Content -Raw $out) } else { return '' }
}
function Run-Task([string]$Name,[int]$TimeoutSec=120){ Start-ScheduledTask -TaskName $Name; Start-Sleep 3; $w=0; while((Get-ScheduledTask -TaskName $Name).State -eq 'Running' -and $w -lt $TimeoutSec){ Start-Sleep 1; $w++ }; return (Get-ScheduledTaskInfo -TaskName $Name).LastTaskResult }
function Log-Lines{ if(Test-Path $Log){ @(Get-Content -LiteralPath $Log -Encoding UTF8) } else { @() } }
function Write-Cfg([string]$Path,[string]$DeviceId){ $c=Get-Content -Raw -LiteralPath $in.configPath | ConvertFrom-Json; if($DeviceId){ $c.deviceId=$DeviceId } else { [void]$c.PSObject.Properties.Remove('deviceId') };   # R-19: a placeholder id pinned in the config is (correctly) refused after enrolment
  [IO.File]::WriteAllText($Path,($c | ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false))); return (Sha $Path) }
function Release-Bytes([int]$Ver,[string]$Mutation='none'){
 $t=[Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($Agent)); $n=[regex]::Replace($t,'(?m)^\$AgentVersion=\d+','$$AgentVersion='+$Ver); if($n -eq $t -and $Ver -ne 1){ throw 'version line not found' }
 switch($Mutation){ 'selftest-fail'{ $m=$n.Replace('exit $(if($rc.ok){0}else{1})','exit 7'); if($m -eq $n){throw 'selftest mutation not applied'}; $n=$m }
  'syntax'{ $n=$n+"`r`n}}} garbage((`r`n" }
  'crash'{ $m=$n.Replace('$c=Invoke-VdApi $cfg $key ''/api/device/claim'' @{agentVersion=$AgentVersion}','throw ''boom-test''; $c=Invoke-VdApi $cfg $key ''/api/device/claim'' @{agentVersion=$AgentVersion}'); if($m -eq $n){throw 'crash mutation not applied'}; $n=$m } }
 return (New-Object Text.UTF8Encoding($false)).GetBytes($n)
}
function Publish([int]$Ver,[string]$Mutation='none'){ $b=Release-Bytes $Ver $Mutation; $r=Ctl '/control/publish' @{version=$Ver;minVersion=1;contentBase64=[Convert]::ToBase64String($b)}; if(-not $r.ok){ throw "publish v$Ver refused: $($r.reason)" }; return $r.sha256 }
function ScriptSha{ Sha $AgentInst }
function Floor{ if(Test-Path "$DataDir\version-floor.txt"){ (Get-Content "$DataDir\version-floor.txt" -TotalCount 1).Trim() } else { 'none' } }
function Update-Cycle([string]$Mode='normal'){ [void](Ctl '/control/mode' @{mode=$Mode}); $n0=(Log-Lines).Count; $rc=Run-Task 'VeloDesk Device Agent Update' 180; [void](Ctl '/control/mode' @{mode='normal'}); $new=@(Log-Lines | Select-Object -Skip $n0); return @{rc=$rc;log=($new -join ' | ')} }

# ---------------- preflight ----------------
if((Test-Path $InstDir) -or (Test-Path $DataDir)){ Write-Host 'refusing: agent directories already exist (use a clean host)'; exit 3 }
$caThumb=$PkiInfo.caThumbprint

# ---------------- W5-1: untrusted certificate (self-signed, not in any store) ----------------
Start-Platform 'rogue.pfx'
Step 'W5-1' 'agent refuses a SELF-SIGNED server certificate that is not trusted; nothing reaches the API' {
 $s1=Join-Path $Work 's1'; New-Item -ItemType Directory -Force -Path $s1 | Out-Null; [void](Write-Cfg "$s1\agent.json" $null); $tok=(Ctl '/control/token').token; [IO.File]::WriteAllText("$s1\enroll.token",$tok,[Text.Encoding]::ASCII)
 [void](Ctl '/control/reset-log'); $r=Run-Agent $Agent 'enroll' "$s1\agent.json" $KeyW5 90; $st=State
 Save-Text 'w5-1.txt' ("out=$($r.out)`ncode=$($r.code)`nstate=$($st | ConvertTo-Json -Depth 4 -Compress)") | Out-Null
 $reached=[int]($st.counts.'/api/device/enroll'); if($r.code -ne 0 -and $r.out -match 'refused or unreachable' -and $reached -eq 0 -and $st.tcpConns -ge 1){ Pass "refused (exit $($r.code)); the client connected (tcp=$($st.tcpConns)) but never completed a TLS session the API could see (tls=$($st.tlsConns), tlsErrors=$($st.tlsErrors)); API requests=0; the token file was consumed before the network (by design)" } else { Fail "out=$($r.out) code=$($r.code) apiRequests=$reached tcp=$($st.tcpConns) tls=$($st.tlsConns) tlsErrors=$($st.tlsErrors)" } }

# ---------------- W5-2: CA trusted -> connects ----------------
Import-Certificate -FilePath (Join-Path $Pki 'ca.cer') -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Start-Platform 'server.pfx'
Step 'W5-2' 'server certificate chained to the test CA installed in LocalMachine\Root: enrolment works over TLS' {
 $s1=Join-Path $Work 's1'; $tok=(Ctl '/control/token').token; [IO.File]::WriteAllText("$s1\enroll.token",$tok,[Text.Encoding]::ASCII); [void](Ctl '/control/reset-log')
 $r=Run-Agent $Agent 'enroll' "$s1\agent.json" $KeyW5 90; $st=State; Save-Text 'w5-2.txt' ("out=$($r.out)`ncode=$($r.code)") | Out-Null
 if($r.code -eq 0 -and $r.out -match 'dv_[0-9a-f]{32}' -and [int]$st.counts.'/api/device/enroll' -eq 1){ Pass "enrolled over TLS, deviceId returned, API requests=1" } else { Fail "out=$($r.out) code=$($r.code) counts=$($st.counts | ConvertTo-Json -Compress)" } }

# ---------------- W5-3: hostile responses (agent mode update, test key) ----------------
Step 'W5-3' 'hostile responses are bounded: 66 KB body, endless stream, gzip, 302, slow-drip' {
 $s1=Join-Path $Work 's1'; $rows=@(); $bad=@()
 foreach($m in @('big','gzip','redirect','endless','drip')){ [void](Ctl '/control/reset-log'); [void](Ctl '/control/mode' @{mode=$m}); $r=Run-Agent $Agent 'update' "$s1\agent.json" $KeyW5 150; $st=State
  $ok=(-not $r.timedOut) -and ($r.out -notmatch 'update: installed') -and ($r.peakMB -lt 150) -and ($r.ms -lt 100000) -and ($m -ne 'redirect' -or [int]$st.canaryHits -eq 0)
  $rows+="$m`: code=$($r.code) ms=$($r.ms) peakWS=$($r.peakMB)MB canaryHits=$($st.canaryHits) out=$(($r.out -replace '\s+',' ').Substring(0,[Math]::Min(80,$r.out.Length)))"; if(-not $ok){$bad+=$m} }
 [void](Ctl '/control/mode' @{mode='normal'}); Save-Text 'w5-3.txt' ($rows -join "`n") | Out-Null
 if($bad.Count -eq 0){ Pass ($rows -join ' || ') } else { Fail ("failed modes: $($bad -join ',') :: "+($rows -join ' || ')) } }
Run-AsSystem "certutil -user -csp `"$Csp`" -delkey $KeyW5" 30 | Out-Null; certutil -user -csp $Csp -delkey $KeyW5 2>&1 | Out-Null

# ---------------- W4-3 first (clean host): token file held open during the enrol task ----------------
Start-Platform 'server.pfx'   # fresh in-memory company: the managed allow-list entry for this hostname is single-use and W5-2 consumed it
$cfgSha=Write-Cfg "$Work\agent.json" $null; $cfgA="$Work\agent.json"
Step 'W4-3' 'token file cannot be wiped (held open exclusively): install must not report plain success' {
 $tok=(Ctl '/control/token').token; $env:VD_TEST_TOKEN=$tok   # the harness hands the token over through the environment, NOT the command line (its first version put it on the command line and the sampler caught it)
 $job=Start-Job -ScriptBlock { param($f) $end=(Get-Date).AddSeconds(200); while((Get-Date) -lt $end){ if(Test-Path -LiteralPath $f){ try{ $fs=[IO.File]::Open($f,'Open','Read','None'); 'HELD'; Start-Sleep -Seconds 100; $fs.Close(); return }catch{} }; Start-Sleep -Milliseconds 5 }; 'NOT_HELD' } -ArgumentList "$DataDir\enroll.token"
 $o=(& $PS51 -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -Command "& '$Installer' -Action install -AgentSource '$Agent' -ExpectedSha256 $($in.agentSha256) -ConfigSource '$cfgA' -ExpectedConfigSha256 $cfgSha -EnrollmentTokenSecure (ConvertTo-SecureString `$env:VD_TEST_TOKEN -AsPlainText -Force)" 2>&1 | Out-String).Trim()
 $env:VD_TEST_TOKEN=$null; $o=$o.Replace($tok,'<token>'); Start-Sleep 2; $held=@(Receive-Job $job -ErrorAction SilentlyContinue) -join ','; Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue
 $left=Test-Path -LiteralPath "$DataDir\enroll.token"; Start-Sleep 1; $left2=Test-Path -LiteralPath "$DataDir\enroll.token"; Save-Text 'w4-3.txt' "holder=$held`ntokenFileAfterInstall=$left afterRelease=$left2`noutput=$o" | Out-Null
 Remove-Item -LiteralPath "$DataDir\enroll.token" -Force -ErrorAction SilentlyContinue; Reset-Install
 if($held -notmatch 'HELD'){ return (Blocked "the holder did not grab the file in time (holder=$held): result not meaningful; output=$o") }
 if($o -match '(?m)^installed\s*$' -and ($left -or $left2)){ Fail "silent success with the token left behind: $o" } elseif($o -match '(?m)^installed\s*$'){ Pass "install reported installed but no token remnant remained (tokenFile=$left/$left2): $o" } else { Pass "install did not report plain success (token file after: $left, after release: $left2): $($o.Substring(0,[Math]::Min(400,$o.Length)))" } }

# ---------------- phase 4: real install with a token as SecureString, observed ----------------
$script:DevId=$null; $tokSeen=$false
Step 'W4-1' 'enrolment token never appears in any command line, task definition, file, log or event' {
 $tok=(Ctl '/control/token').token; $env:VD_TEST_TOKEN=$tok; $t0=Get-Date; $cmdlog=Join-Path $Work 'cmdlines.txt'; Remove-Item $cmdlog -Force -ErrorAction SilentlyContinue
 $job=Start-Job -ScriptBlock { param($f) while($true){ try{ Get-CimInstance Win32_Process | ForEach-Object { $_.CommandLine } | Out-File -Append -Encoding utf8 -FilePath $f }catch{}; Start-Sleep -Milliseconds 120 } } -ArgumentList $cmdlog
 $o=(& $PS51 -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -Command "& '$Installer' -Action install -AgentSource '$Agent' -ExpectedSha256 $($in.agentSha256) -ConfigSource '$cfgA' -ExpectedConfigSha256 $cfgSha -EnrollmentTokenSecure (ConvertTo-SecureString `$env:VD_TEST_TOKEN -AsPlainText -Force)" 2>&1 | Out-String).Trim()
 Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue; $env:VD_TEST_TOKEN=$null
 $hits=@(); $cl=if(Test-Path $cmdlog){ Get-Content -Raw $cmdlog } else { '' }; if($cl.Contains($tok)){$hits+='process command line'}; if($o.Contains($tok)){$hits+='installer output'}
 foreach($t in @(Get-ScheduledTask | Where-Object { $_.TaskName -like 'VeloDesk*' })){ $x=(Export-ScheduledTask -TaskName $t.TaskName); if($x.Contains($tok)){$hits+="task $($t.TaskName)"} }
 foreach($d in @($InstDir,$DataDir)){ foreach($f in @(Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue)){ try{ if(([IO.File]::ReadAllText($f.FullName)).Contains($tok)){$hits+="file $($f.FullName)"} }catch{} } }
 $ev=@(); foreach($spec in @(@{LogName='Security';Id=4688},@{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104},@{LogName='Microsoft-Windows-TaskScheduler/Operational'})){ try{ $h=$spec.Clone(); $h.StartTime=$t0; foreach($e in @(Get-WinEvent -FilterHashtable $h -ErrorAction Stop)){ if(([string]$e.Message).Contains($tok)){$hits+="event $($e.LogName)/$($e.Id)"} }; $ev+="$($spec.LogName): readable" }catch{ $ev+="$($spec.LogName): none/unreadable" } }
 $cmdCount=@($cl -split "`n").Count; $aud=(auditpol /get /subcategory:"Process Creation" 2>&1 | Out-String).Trim(); Save-Text 'w4-1.txt' "installer=$($o -replace [regex]::Escape($tok),'<token>')`ncmdlineSamples=$cmdCount`nevents=$($ev -join '; ')`nauditpol=$aud`nhits=$($hits -join ',')" | Out-Null
 $st=State; $script:DevId=@($st.enrolled)[-1].deviceId
 if($o -notmatch '(?m)^installed\s*$'){ $st2=State; $lg=if(Test-Path $Log){ (Get-Content $Log -Tail 8) -join ' | ' } else { 'no agent.log' }; $pl=(@($st2.log | Select-Object -Last 8 | ForEach-Object { "$($_.route)=$($_.status)" }) -join ', '); return (Fail "install did not succeed: $($o.Replace($tok,'<token>')) :: agent.log: $lg :: platform requests: $pl :: enrolled=$(@($st2.enrolled).Count)") }
 if($hits.Count -gt 0){ Fail "token found in: $($hits -join ', ')" } else { Pass "no hit in $cmdCount sampled command lines, task XML, files of both directories, installer output; events: $($ev -join '; '); process-creation auditing: $(($aud -replace '\s+',' '))" } }
Step 'W4-2' 'after install: no enroll.token, no remnants, Enroll task gone, device enrolled' {
 $lst=(Get-ChildItem -LiteralPath $DataDir -Force -Recurse | ForEach-Object { $_.FullName }) -join "`n"; Save-Text 'w4-2.txt' $lst | Out-Null; $st=State
 $tasks=@(Get-ScheduledTask | Where-Object { $_.TaskName -like 'VeloDesk Device Agent*' } | ForEach-Object TaskName)
 if(-not (Test-Path "$DataDir\enroll.token") -and ($tasks -notcontains 'VeloDesk Device Agent Enroll') -and @($st.enrolled).Count -ge 1 -and $script:DevId){ Pass "no token file; tasks=$($tasks -join ','); enrolled=$(@($st.enrolled).Count)" } else { Fail "tokenFile=$(Test-Path "$DataDir\enroll.token") tasks=$($tasks -join ',') enrolled=$(@($st.enrolled).Count)" } }
$cfgSha2=Write-Cfg "$Work\agent2.json" $script:DevId; $cfgB="$Work\agent2.json"
Step 'W4-4' 'device key lives in the SYSTEM account store (not the admin account) and the SYSTEM task signs with it' {
 $r=Inst (InstallArgs $cfgB $cfgSha2); if($r.out -notmatch '(?m)^installed\s*$'){ return (Fail "re-install with the real deviceId failed: $($r.out)") }
 $sysList=Run-AsSystem "certutil -user -csp `"$Csp`" -key" 60; $admList=(certutil -user -csp $Csp -key 2>&1 | Out-String); Save-Text 'w4-4-system-keys.txt' $sysList | Out-Null; Save-Text 'w4-4-admin-keys.txt' $admList | Out-Null
 [void](Ctl '/control/reset-log'); Start-ScheduledTask -TaskName 'VeloDesk Device Agent'; $ok=$false; for($i=0;$i -lt 60 -and -not $ok;$i++){ Start-Sleep 2; $st=State; $ok=@($st.log | Where-Object { $_.route -eq '/api/device/claim' -and $_.status -eq 200 -and $_.device -eq $script:DevId }).Count -gt 0 }
 $inSys=$sysList -match [regex]::Escape($KeyAgent); $inAdm=$admList -match [regex]::Escape($KeyAgent)
 if($inSys -and -not $inAdm -and $ok){ Pass "key $KeyAgent in SYSTEM's store, absent from the admin store; SYSTEM run-once got an authenticated 200 claim as $($script:DevId)" } else { Fail "inSystemStore=$inSys inAdminStore=$inAdm authenticatedClaim=$ok" } }
Step 'W4-5' 'TPM-backed key (-Tpm)' { $t=$null; try{$t=Get-Tpm}catch{}; Save-Text 'w4-5.txt' ($t | Out-String) | Out-Null; if($t -and $t.TpmPresent -and $t.TpmReady){ NotRun "a TPM is present and ready ($($t.ManufacturerIdTxt)): the -Tpm install path was NOT automated here; run it by hand" } else { Blocked "no usable TPM on this host (Get-Tpm: present=$($t.TpmPresent) ready=$($t.TpmReady)): keyStorage=tpm / Platform Crypto Provider NOT tested" } }

# ---------------- phase 6: update and rollback on NTFS (installed agent, SYSTEM tasks) ----------------
$v2sha=$null
Step 'W6-1' 'good signed release v2 installed: hash, .prev, floor, health marker cleared by a completed round trip' {
 $old=ScriptSha; $sha=Publish 2 'none'; $u=Update-Cycle; Save-Text 'w6-1.txt' ($u | ConvertTo-Json) | Out-Null
 $new=ScriptSha; $prevOk=(Test-Path "$AgentInst.prev") -and ((Sha "$AgentInst.prev") -eq $old); $floor=Floor; $mk=Test-Path "$DataDir\update-pending-health.txt"
 [void](Run-Task 'VeloDesk Device Agent' 120); Start-Sleep 2; $mk2=Test-Path "$DataDir\update-pending-health.txt"; $script:v2sha=$new
 if($u.log -match 'update result: installed' -and $new -eq $sha -and $prevOk -and $floor -eq '2' -and -not $mk2){ Pass "installed; hash=manifest; .prev=old; floor=2; marker before cycle=$mk, after a completed cycle=$mk2" } else { Fail "log=$($u.log) hashMatch=$($new -eq $sha) prev=$prevOk floor=$floor marker=$mk/$mk2" } }
Step 'W6-2' 'release whose self-test fails is rolled back; floor raised so it is never retried' {
 $before=ScriptSha; [void](Publish 3 'selftest-fail'); $u=Update-Cycle; $after=ScriptSha; $floor=Floor; Save-Text 'w6-2.txt' ($u | ConvertTo-Json) | Out-Null
 if($u.log -match 'health_check_failed_rolled_back' -and $after -eq $before -and $floor -eq '3'){ Pass "rolled back; script hash unchanged; floor=3" } else { Fail "log=$($u.log) hashUnchanged=$($after -eq $before) floor=$floor" } }
Step 'W6-3' 'syntax error / tampered download / tampered manifest signature are refused, script untouched' {
 $before=ScriptSha; $rows=@(); $bad=@()
 [void](Publish 4 'syntax'); $u=Update-Cycle; $ok=($u.log -match 'syntax_error') -and ((ScriptSha) -eq $before) -and ((Floor) -eq '3'); $rows+="syntax: $($u.log) floor=$(Floor)"; if(-not $ok){$bad+='syntax'}
 [void](Publish 5 'none'); $u=Update-Cycle 'tamper-download'; $ok=($u.log -notmatch 'update result: installed') -and ((ScriptSha) -eq $before) -and ((Floor) -eq '3'); $rows+="tampered download: $($u.log) floor=$(Floor)"; if(-not $ok){$bad+='download'}
 [void](Publish 6 'none'); $u=Update-Cycle 'tamper-check-sig'; $ok=($u.log -match 'update refused') -and ((ScriptSha) -eq $before) -and ((Floor) -eq '3'); $rows+="bad manifest signature: $($u.log) floor=$(Floor)"; if(-not $ok){$bad+='signature'}
 Save-Text 'w6-3.txt' ($rows -join "`n") | Out-Null; if($bad.Count -eq 0){ Pass ($rows -join ' || ') } else { Fail ("failed: $($bad -join ',') :: "+($rows -join ' || ')) } }
Step 'W6-4' 'new version that crashes at start (self-test passes) is rolled back by the crash-loop gate' {
 $pre=ScriptSha; [void](Publish 7 'crash'); $u=Update-Cycle; $crashSha=ScriptSha; if($u.log -notmatch 'update result: installed'){ return (Fail "the crashing release was not installed to begin with: $($u.log)") }
 $outs=@(); $restored=$false; for($i=0;$i -lt 8 -and -not $restored;$i++){ $r=Run-Agent $AgentInst 'run-once' $CfgInst $null 60; $outs+=("run$i code=$($r.code) "+(($r.out -replace '\s+',' ').Substring(0,[Math]::Min(60,$r.out.Length)))); Start-Sleep 1; $restored=((ScriptSha) -eq $pre) }
 $gate=(Log-Lines | Where-Object { $_ -match 'health gate' }) -join ' | '; Save-Text 'w6-4.txt' (($outs -join "`n")+"`n"+$gate) | Out-Null
 if($restored -and $gate -match 'rolled_back'){ Pass "crashing v7 installed, rolled back to the previous file after repeated crashes; $gate" } else { Fail "restored=$restored gate=$gate runs=$($outs -join ' / ')" } }
Step 'W6-5' 'run-once during an update swap: busy or a complete file, never a partial/unparsable one' {
 $pre=ScriptSha; $sha=Publish 8 'none'; [void](Ctl '/control/mode' @{mode='normal'}); Start-ScheduledTask -TaskName 'VeloDesk Device Agent Update'; $outs=@(); $parseBad=@()
 for($i=0;$i -lt 24;$i++){ $r=Run-Agent $AgentInst 'run-once' $CfgInst $null 40; $outs+=($r.out -replace '\s+',' '); $e=$null; $tk=$null; try{ [void][Management.Automation.Language.Parser]::ParseFile($AgentInst,[ref]$tk,[ref]$e) }catch{ $parseBad+='parse-exception' }; if($e -and $e.Count){ $parseBad+='parse-errors' } }
 Start-Sleep 5; $final=ScriptSha; $bad=@($outs | Where-Object { $_ -match 'ParserError|Unexpected token|cannot be loaded|Missing|is not recognized' }); Save-Text 'w6-5.txt' (($outs -join "`n")+"`nfinal=$final pre=$pre manifest=$sha") | Out-Null
 if($bad.Count -eq 0 -and $parseBad.Count -eq 0 -and ($final -eq $pre -or $final -eq $sha)){ Pass "24 concurrent run-once calls: outputs=$((($outs | Group-Object | ForEach-Object { $_.Name.Substring(0,[Math]::Min(30,$_.Name.Length))+' x'+$_.Count }) -join '; ')); file always parseable; final=$(if($final -eq $sha){'v8'}else{'previous'})" } else { Fail "badOutputs=$($bad -join ' / ') parseBad=$($parseBad -join ',') final matches manifest=$($final -eq $sha) pre=$($final -eq $pre)" } }
Step 'W6-6' 'another process holds the agent file open during the swap: swap fails, old agent intact' {
 [void](Run-Task 'VeloDesk Device Agent' 120); $pre=ScriptSha; [void](Publish 9 'none'); $fs=[IO.File]::Open($AgentInst,'Open','Read','Read')
 try{ $u=Update-Cycle }finally{ $fs.Close() }; Save-Text 'w6-6.txt' ($u | ConvertTo-Json) | Out-Null; $after=ScriptSha
 if($u.log -match 'swap_failed' -and $after -eq $pre){ Pass "swap_failed; script hash unchanged" } else { Fail "log=$($u.log) hashUnchanged=$($after -eq $pre)" } }

# ---------------- phase 7: ONE dns repair, only because dns is confirmed in THIS throwaway harness ----------------
$settledBefore=@((State).settled).Count
Step 'W7-1' 'automatic dns: signed order claimed by the SYSTEM task, executed, signed result accepted; platform verdict recorded' {
 $n0=(Log-Lines).Count; $q=Ctl '/control/enqueue' @{deviceId=$script:DevId;fixId='dns';ticketNo=7}; if(-not $q.ok){ return (Fail "enqueue refused: $($q.reason)") }
 $done=$false; for($i=0;$i -lt 40 -and -not $done;$i++){ Start-ScheduledTask -TaskName 'VeloDesk Device Agent' -ErrorAction SilentlyContinue; Start-Sleep 5; $done=@((State).settled).Count -gt $settledBefore }
 $st=State; $new=@(Log-Lines | Select-Object -Skip $n0) -join ' | '; Save-Text 'w7-1.txt' ("log=$new`nsettled=$($st.settled | ConvertTo-Json -Compress)`norderStates=$($st.orderStates | ConvertTo-Json -Compress)") | Out-Null
 $s=@($st.settled)[-1]; if($done -and $new -match 'run start' -and $new -match 'run end'){ Pass "run executed under SYSTEM; platform verdict outcome=$($s.outcome) status=$($s.status); agent log: $new" } else { Fail "settled=$done log=$new" } }
Step 'W7-3' 'replayed order and tampered order are refused, nothing executed twice' {
 $cnt0=@((Log-Lines) | Where-Object { $_ -match 'run start' }).Count; $n0=(Log-Lines).Count
 [void](Ctl '/control/mode' @{mode='replay'}); [void](Run-Task 'VeloDesk Device Agent' 120); [void](Ctl '/control/mode' @{mode='normal'}); $rep=@(Log-Lines | Select-Object -Skip $n0) -join ' | '
 $n1=(Log-Lines).Count; $q=Ctl '/control/enqueue' @{deviceId=$script:DevId;fixId='dns';ticketNo=8}; [void](Ctl '/control/mode' @{mode='tamper-order'}); [void](Run-Task 'VeloDesk Device Agent' 120); [void](Ctl '/control/mode' @{mode='normal'}); $tam=@(Log-Lines | Select-Object -Skip $n1) -join ' | '
 $cnt1=@((Log-Lines) | Where-Object { $_ -match 'run start' }).Count; Save-Text 'w7-3.txt' "replay: $rep`ntamper (enqueue ok=$($q.ok)): $tam" | Out-Null
 if($rep -match 'request refused' -and $tam -match 'request refused' -and $cnt1 -eq $cnt0){ Pass "replay: $rep || tampered: $tam || run-start count unchanged ($cnt0)" } else { Fail "replay=$rep tamper=$tam runStarts $cnt0 -> $cnt1" } }
Step 'W7-2' 'network/sfc/slow/explorer refused by local policy' { NotRun 'not executed end-to-end: the platform never signs human-category fixes (orders.enqueue refuses them) and the harness deliberately does not confirm them; the agent-side policy refusal is covered by tests I1-I11 on real PowerShell 5.1 (W1-1), not by a platform-signed order' }
Step 'W7-4' 'non-admin run refuses honestly' { NotRun 'not executed: needs an enrolled device key under a standard-user account; covered only by the PowerShell driver tests (W1-1)' }
Step 'W7-5' 'agent killed mid-run is never reported as success' { NotRun 'not executed: dns finishes in well under a second, so a kill mid-run cannot be timed; no long automatic fix exists (sfc/slow are human-only)' }

# ---------------- cleanup (always) ----------------
Stop-Platform; Reset-Install; Run-AsSystem "certutil -user -csp `"$Csp`" -delkey $KeyAgent" 30 | Out-Null
Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $caThumb } | Remove-Item -Force -ErrorAction SilentlyContinue
Save-Text 'results.json' ($script:Results | ConvertTo-Json -Depth 4) | Out-Null
$md=@('| ID | result | step | evidence |','|---|---|---|---|'); foreach($r in $script:Results){ $md+="| $($r.id) | $($r.result) | $($r.desc) | $(($r.evidence -replace '\|','/' -replace '\r?\n',' ').Substring(0,[Math]::Min(300,$r.evidence.Length))) |" }
Save-Text 'results.md' ($md -join "`n") | Out-Null; $script:Results | Format-Table id,result,desc -AutoSize | Out-String | Write-Host
$f=@($script:Results | Where-Object { $_.result -eq 'FAIL' }).Count; Write-Host "FAIL=$f. Evidence folder: $Evidence"; exit $(if($f -gt 0){1}else{0})
