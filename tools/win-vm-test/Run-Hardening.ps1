<#
 S5 hardening evidence run (TEST ONLY): R-12 launcher, R-13 token remnant, R-19 single install, real DNS repair measured before/after against a controlled fault, W6-5 swap interleaved with healthy runs, W7-2/W7-4/W7-5, 4688 process-creation audit, machine-policy (AllSigned / CLM emulation) behaviour.
 Windows PowerShell 5.1, ELEVATED, on a DISPOSABLE host (hosted runner or a VM with a snapshot). It changes: DNS server of the adapters (restored), an audit policy (restored), a machine ExecutionPolicy value (removed), a local user vdstd (removed), PendingFileRenameOperations (restored).
 Starts tools/win-vm-test/test-platform.mjs (throwaway keys; ONLY `dns` confirmed in THIS harness; the repository's OWNER_CONFIRMED stays empty). Every step writes PASS/FAIL/BLOCKED/NOT_RUN with evidence; a failing step never stops the run and is never hidden.
 Complements (does not repeat) Run-Phase4567.ps1, whose passing steps are not affected by the hardening.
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
function Write-Cfg([string]$Path,[string]$DeviceId){ $c=Get-Content -Raw -LiteralPath $in.configPath | ConvertFrom-Json; if($DeviceId){$c.deviceId=$DeviceId}; [IO.File]::WriteAllText($Path,($c | ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false))); return (Sha $Path) }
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
$script:Results=@(); $script:Info=$null; $script:PlatProc=$null; $KeyAgent='VeloDesk-Device-P256'; $Csp='Microsoft Software Key Storage Provider'; $KeyStd='VeloDesk-TEST-STD'
$script:DnsSaved=$null; $script:DnsProc=$null; $script:AuditSaved=$null; $script:PfroSaved=$null; $StdUser='vdstd'; $StdWork='C:\vdstd'
# the old runner's mutation list does not know the early crash: it fires ONLY in run-once, right after the version line (before the Agent's own health gate and before any network call), so the update self-test still passes
$MutEarly='crash-early'
function Release-Bytes2([int]$Ver,[string]$Mutation='none'){
 if($Mutation -ne $MutEarly){ return (Release-Bytes $Ver $Mutation) }
 $t=[Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($Agent)); $n=[regex]::Replace($t,'(?m)^\$AgentVersion=\d+',('$$AgentVersion='+$Ver+"`r`n"+'if($Mode -ceq ''run-once''){ throw ''boom-early-test'' }')); if($n -eq $t){ throw 'early-crash mutation not applied' }
 return (New-Object Text.UTF8Encoding($false)).GetBytes($n)
}
function Publish2([int]$Ver,[string]$Mutation='none'){ $b=Release-Bytes2 $Ver $Mutation; $r=Ctl '/control/publish' @{version=$Ver;minVersion=1;contentBase64=[Convert]::ToBase64String($b)}; if(-not $r.ok){ throw "publish v$Ver refused: $($r.reason)" }; return $r.sha256 }
function Cfg-NoId([string]$Path){ $c=Get-Content -Raw -LiteralPath $in.configPath | ConvertFrom-Json; [void]$c.PSObject.Properties.Remove('deviceId'); [IO.File]::WriteAllText($Path,($c | ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false))); return (Sha $Path) }
function DeleteKey([string]$k){ Run-AsSystem "certutil -user -csp `"$Csp`" -delkey $k" 30 | Out-Null }
function Fresh{ Reset-Install; DeleteKey $KeyAgent; Start-Platform 'server.pfx' }
function Install-WithToken([string]$cfg,[string]$cfgSha,[string]$tok){
 $env:VD_TEST_TOKEN=$tok; $o=''; $c=-1
 try{ $o=(& $PS51 -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -Command "& '$Installer' -Action install -AgentSource '$Agent' -ExpectedSha256 $($in.agentSha256) -ConfigSource '$cfg' -ExpectedConfigSha256 $cfgSha -EnrollmentTokenSecure (ConvertTo-SecureString `$env:VD_TEST_TOKEN -AsPlainText -Force); exit `$LASTEXITCODE" 2>&1 | Out-String).Trim(); $c=$LASTEXITCODE }finally{ $env:VD_TEST_TOKEN=$null }
 return @{out=([string]$o).Replace($tok,'<token>');code=$c}
}
# holds the token file open WITHOUT Delete sharing (readable by the enrol task, not removable/overwritable) from its appearance; releases $Sec seconds after the platform saw the enrolment
function Start-Holder([string]$f,[int]$Sec){ Start-Job -ScriptBlock { param($f,$Sec)
  $end=(Get-Date).AddSeconds(240); $fs=$null; while((Get-Date) -lt $end -and -not $fs){ if(Test-Path -LiteralPath $f){ try{ $fs=[IO.File]::Open($f,'Open','Read','ReadWrite') }catch{} }; if(-not $fs){ Start-Sleep -Milliseconds 20 } }
  if(-not $fs){ return 'NEVER' }; 'HELD'; Start-Sleep -Seconds $Sec; $fs.Close(); 'RELEASED' } -ArgumentList $f,$Sec }
function Pfro{ try{ (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations }catch{ $null } }
function Newlog([int]$n0){ @(Log-Lines | Select-Object -Skip $n0) -join ' | ' }
function Task-Run([string]$n='VeloDesk Device Agent',[int]$sec=120){ return (Run-Task $n $sec) }
function Hash-Eq([string]$a,[string]$b){ (Test-Path $a) -and (Test-Path $b) -and ((Sha $a) -eq (Sha $b)) }
# ----- independent DNS measurement: a DIFFERENT API than the agent's Resolve-DnsName (getaddrinfo via System.Net.Dns), each name with a hard timeout -----
$DnsProbe=@('microsoft.com','cloudflare.com','wikipedia.org')
function Measure-DnsIndependent{ $ok=0; $det=@(); foreach($n in $DnsProbe){ $t=[Net.Dns]::GetHostAddressesAsync($n); $done=$false; try{ $done=$t.Wait(15000) }catch{}; if($done -and -not $t.IsFaulted -and $t.Result.Count -gt 0){ $ok++; $det+="$n=ok" } else { $det+="$n=fail" } }
 $rd=0; foreach($n in $DnsProbe){ try{ if(@(Resolve-DnsName -Name $n -Type A -DnsOnly -ErrorAction Stop).Count -gt 0){$rd++} }catch{} }; return @{ok=$ok;rd=$rd;detail=(($det -join ',')+" ; Resolve-DnsName(agent API)=$rd/3")} }
function Dns-Start{
 $rows=@(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { @($_.ServerAddresses).Count -gt 0 -and $_.InterfaceAlias -notmatch 'Loopback' }); if($rows.Count -eq 0){ throw 'no IPv4 adapter with DNS servers' }
 $script:DnsSaved=@($rows | ForEach-Object { @{idx=$_.InterfaceIndex;servers=@($_.ServerAddresses);dhcp=[bool](Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).Dhcp -eq 'Enabled'} }); $up=$rows[0].ServerAddresses[0]
 $mf=Join-Path $Work 'dns-mode.txt'; Set-Content -LiteralPath $mf -Value 'pass' -Encoding ASCII; $script:DnsMode=$mf
 $node=(Get-Command node).Source; $script:DnsProc=Start-Process -FilePath $node -ArgumentList @("`"$Repo\tools\win-vm-test\fake-dns.mjs`"",'--port','53','--upstream',$up,'--mode-file',"`"$mf`"",'--names',($DnsProbe -join ',')) -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $Work 'fake-dns.out') -RedirectStandardError (Join-Path $Work 'fake-dns.err')
 for($i=0;$i -lt 50 -and -not ((Test-Path (Join-Path $Work 'fake-dns.out')) -and ((Get-Content -Raw (Join-Path $Work 'fake-dns.out')) -match 'fake dns ready'));$i++){ Start-Sleep -Milliseconds 200 }
 if(-not ((Get-Content -Raw (Join-Path $Work 'fake-dns.out')) -match 'fake dns ready')){ throw "fake dns did not start: $(Get-Content -Raw (Join-Path $Work 'fake-dns.err'))" }
 foreach($r in $rows){ Set-DnsClientServerAddress -InterfaceIndex $r.InterfaceIndex -ServerAddresses '127.0.0.1' }; Clear-DnsClientCache; return $up
}
function Dns-Mode([string]$m){ Set-Content -LiteralPath $script:DnsMode -Value $m -Encoding ASCII }
function Dns-Stats{ $f="$($script:DnsMode).stats"; if(Test-Path $f){ Get-Content -Raw $f } else { '{}' } }
function Dns-Restore{ if($script:DnsSaved){ foreach($s in $script:DnsSaved){ try{ if($s.dhcp){ Set-DnsClientServerAddress -InterfaceIndex $s.idx -ResetServerAddresses }else{ Set-DnsClientServerAddress -InterfaceIndex $s.idx -ServerAddresses $s.servers } }catch{} }; $script:DnsSaved=$null }; if($script:DnsProc -and -not $script:DnsProc.HasExited){ try{ $script:DnsProc.Kill() }catch{} }; $script:DnsProc=$null; Clear-DnsClientCache -ErrorAction SilentlyContinue }
function Settled-Count{ @((State).settled).Count }
function Wait-Settled([int]$before,[int]$maxIter=40){ $d=$false; for($i=0;$i -lt $maxIter -and -not $d;$i++){ Start-ScheduledTask -TaskName 'VeloDesk Device Agent' -ErrorAction SilentlyContinue; Start-Sleep 5; $d=(Settled-Count) -gt $before }; return $d }

# ---------------- preflight ----------------
if((Test-Path $InstDir) -or (Test-Path $DataDir)){ Write-Host 'refusing: agent directories already exist (use a clean host)'; exit 3 }
Import-Certificate -FilePath (Join-Path $Pki 'ca.cer') -CertStoreLocation Cert:\LocalMachine\Root | Out-Null; $caThumb=$PkiInfo.caThumbprint
$script:AuditSaved=(auditpol /get /subcategory:"Process Creation" /r 2>&1 | Out-String)

# ================= R-13: the token file cannot be wiped (held WITHOUT delete sharing; the enrol task can still read it) =================
Fresh; $cfgNo="$Work\agent-noid.json"; $cfgNoSha=Cfg-NoId $cfgNo
Step 'H-R13a' 'token file cannot be wiped for 100 s: the agent REFUSES to use it (token never presented), install fails loudly, delete-at-reboot registered; revoking kills the remnant' {
 $tok=(Ctl '/control/token').token; $tokFile="$DataDir\enroll.token"; $pf0=Pfro; $job=Start-Holder $tokFile 100
 $r=Install-WithToken $cfgNo $cfgNoSha $tok; Start-Sleep 1; $held=@(Receive-Job $job -ErrorAction SilentlyContinue) -join ','; $left=Test-Path -LiteralPath $tokFile; $pf=Pfro; $schedOk=($pf -and (($pf -join ';') -match 'enroll\.token'))
 $enrolledNow=@((State).enrolled).Count; $rv=Ctl '/control/revoke-token' @{token=$tok}
 $s2=Join-Path $Work 's2'; New-Item -ItemType Directory -Force -Path $s2 | Out-Null; [void](Cfg-NoId "$s2\agent.json"); [IO.File]::WriteAllText("$s2\enroll.token",$tok,[Text.Encoding]::ASCII)
 $rr=Run-Agent $Agent 'enroll' "$s2\agent.json" 'VeloDesk-TEST-REUSE' 90; $st=State; $refusedAfterRevoke=($rr.code -ne 0) -and (@($st.enrolled).Count -eq 0)
 Stop-Job $job -ErrorAction SilentlyContinue; Wait-Job $job -Timeout 20 | Out-Null; Remove-Job $job -Force -ErrorAction SilentlyContinue
 Save-Text 'h-r13a.txt' "holder=$held`
installer(code $($r.code))=$($r.out)`
tokenFileAfter=$left pfroRegistered=$schedOk platformEnrolledAfterInstall=$enrolledNow`
revoke=$($rv | ConvertTo-Json -Compress); enrol with the revoked remnant: code=$($rr.code) out=$($rr.out) enrolled=$(@($st.enrolled).Count)" | Out-Null
 Remove-Item -LiteralPath $tokFile -Force -ErrorAction SilentlyContinue; $residueGone=-not (Test-Path -LiteralPath $tokFile)
 if($null -ne $pf0){ Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -Value $pf0 -Type MultiString } else { Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue }
 DeleteKey 'VeloDesk-TEST-REUSE'
 if($held -notmatch 'HELD'){ return (Blocked "holder never grabbed the file: $held; $($r.out)") }
 $notOk=($r.code -ne 0) -and ($r.out -notmatch '(?m)^installed\s*$')
 if($notOk -and $left -and $schedOk -and $enrolledNow -eq 0 -and $rv.ok -and $refusedAfterRevoke -and $residueGone){ Pass "install failed loudly (exit $($r.code)); the unwipeable token was NEVER presented to the platform (enrolled=0), delete-at-reboot REGISTERED in PendingFileRenameOperations (restored afterwards); the remnant was revoked (ok) and then refused (exit $($rr.code)); residue removed by hand after release. NTFS: no secure erase claimed" } else { Fail "installFailedLoudly=$notOk fileLeft=$left rebootDeleteRegistered=$schedOk enrolledAfterInstall=$enrolledNow revoke=$($rv | ConvertTo-Json -Compress) refusedAfterRevoke=$refusedAfterRevoke(code $($rr.code): $($rr.out)) residueRemovedAfterRelease=$residueGone holder=$held :: $($r.out)" } }
Fresh
Step 'H-R13b' 'token file locked for ~3 s only: the agent still refuses (no retry by design), the installer cleanup wipes the file once the lock is gone and reports failure; nothing enrolled' {
 $tok=(Ctl '/control/token').token; $tokFile="$DataDir\enroll.token"; $job=Start-Holder $tokFile 3
 $r=Install-WithToken $cfgNo $cfgNoSha $tok; Start-Sleep 1; $held=@(Receive-Job $job -Wait -ErrorAction SilentlyContinue) -join ','; Remove-Job $job -Force -ErrorAction SilentlyContinue; $left=Test-Path -LiteralPath $tokFile; $en=@((State).enrolled).Count
 Save-Text 'h-r13b.txt' "holder=$held`
installer(code $($r.code))=$($r.out)`
tokenFileAfter=$left enrolled=$en" | Out-Null
 if($held -notmatch 'HELD'){ return (Blocked "holder never grabbed the file: $held") }
 if($r.code -ne 0 -and $r.out -notmatch '(?m)^installed\s*$' -and -not $left -and $en -eq 0){ Pass "install failed (exit $($r.code)), no enrolment, and the token file is GONE after the lock was released (installer cleanup retries); out=$($r.out)" } else { Fail "code=$($r.code) tokenFileAfter=$left enrolled=$en holder=$held :: $($r.out)" } }
Fresh
Step 'H-R13c' 'an UNUSED token that was left behind can be revoked; the revoked token enrols nothing' {
 $tok=(Ctl '/control/token').token; $rv=Ctl '/control/revoke-token' @{token=$tok}; $s3=Join-Path $Work 's3'; New-Item -ItemType Directory -Force -Path $s3 | Out-Null; [void](Cfg-NoId "$s3\agent.json"); [IO.File]::WriteAllText("$s3\enroll.token",$tok,[Text.Encoding]::ASCII)
 $r=Run-Agent $Agent 'enroll' "$s3\agent.json" 'VeloDesk-TEST-REVOKED' 90; $st=State; Save-Text 'h-r13c.txt' "revoke=$($rv | ConvertTo-Json -Compress) enrolCode=$($r.code) out=$($r.out) enrolled=$(@($st.enrolled).Count)" | Out-Null; DeleteKey 'VeloDesk-TEST-REVOKED'
 if($rv.ok -and $r.code -ne 0 -and @($st.enrolled).Count -eq 0){ Pass "revoked (ok), then enrolment with the revoked token refused (exit $($r.code)), nothing enrolled" } else { Fail "revoke=$($rv | ConvertTo-Json -Compress) code=$($r.code) enrolled=$(@($st.enrolled).Count) out=$($r.out)" } }

# ================= R-19 + 4688: ONE install, no deviceId in the config, process-creation auditing ON (with a positive canary) =================
Fresh
$null=auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable 2>&1
New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Out-Null; Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
$script:DevId=$null
Step 'H-R19' 'single install, config WITHOUT deviceId: enrolment stores device-id.txt, SYSTEM task authenticates as that id; tasks run the Launcher; token never in a 4688 command line' {
 $t0=Get-Date; $canary='VDCANARY'+[guid]::NewGuid().ToString('N'); [void](Run-Proc "$env:SystemRoot\System32\cmd.exe" @('/c',"echo $canary") 20); Start-Sleep 2
 $tok=(Ctl '/control/token').token; $r=Install-WithToken $cfgNo $cfgNoSha $tok; Start-Sleep 3
 $ev=@(); try{ $ev=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688;StartTime=$t0.AddSeconds(-5)} -ErrorAction Stop | ForEach-Object { $_.Message }) }catch{}
 $canaryVisible=@($ev | Where-Object { $_ -match $canary }).Count -ge 1; $tokenInEvents=@($ev | Where-Object { $_ -like "*$tok*" }).Count
 $idf="$DataDir\device-id.txt"; $stored=if(Test-Path $idf){ ([IO.File]::ReadAllText($idf)).Trim() } else { $null }; $st=State; $script:DevId=@($st.enrolled)[-1].deviceId
 $launcherIn=Test-Path "$InstDir\VeloDesk-DeviceLauncher.ps1"; $taskUsesLauncher=@(@('VeloDesk Device Agent','VeloDesk Device Agent Update') | ForEach-Object { (Export-ScheduledTask -TaskName $_) -match 'VeloDesk-DeviceLauncher\.ps1' }) -notcontains $false
 $cfgHasId=((Get-Content -Raw $CfgInst) -match '"deviceId"')
 [void](Ctl '/control/reset-log'); Start-ScheduledTask -TaskName 'VeloDesk Device Agent'; $ok=$false; for($i=0;$i -lt 40 -and -not $ok;$i++){ Start-Sleep 2; $s=State; $ok=@($s.log | Where-Object { $_.route -eq '/api/device/claim' -and $_.status -eq 200 }).Count -ge 1 }
 $acl=(Get-Acl $InstDir).Access | Where-Object { $_.IdentityReference -match 'Users|Everyone' -and $_.FileSystemRights -match 'Write|Modify|FullControl' -and $_.AccessControlType -eq 'Allow' }
 Save-Text 'h-r19.txt' "installer(code $($r.code))=$($r.out)`nstoredId=$stored platformId=$($script:DevId) configHasDeviceId=$cfgHasId launcherInstalled=$launcherIn tasksUseLauncher=$taskUsesLauncher authClaim200=$ok`n4688 events sampled=$($ev.Count) canaryVisible=$canaryVisible tokenInEvents=$tokenInEvents`nusersWriteAcl=$(@($acl).Count)" | Out-Null
 if($r.out -notmatch '(?m)^installed\s*$'){ return (Fail "install failed: $($r.out) log=$((Log-Lines | Select-Object -Last 5) -join ' | ')") }
 if(-not ($stored -and $stored -ceq $script:DevId -and -not $cfgHasId -and $launcherIn -and $taskUsesLauncher -and $ok -and @($acl).Count -eq 0 -and $tokenInEvents -eq 0)){ return (Fail "stored=$stored platform=$($script:DevId) cfgHasId=$cfgHasId launcher=$launcherIn tasksUseLauncher=$taskUsesLauncher claim200=$ok usersWriteAcl=$(@($acl).Count) tokenIn4688=$tokenInEvents") }
 if(-not $canaryVisible){ return (Blocked "functional checks passed (single install, id=$stored, launcher tasks, authenticated claim), but the 4688 audit did NOT show even the positive canary ($($ev.Count) events): absence of the token in 4688 proves nothing here") }
 Pass "one install; device-id.txt=$stored matches the platform; config has no deviceId; both tasks run the Launcher; SYSTEM claim 200; 4688 auditing WORKS (canary seen, $($ev.Count) events) and the token appears in none; Users have no write ACL on the install dir" }
Step 'H-R19b' 'device id mismatch (config pins another id) and a malformed state file are refused, nothing is sent' {
 $keep=Get-Content -Raw $CfgInst; $idf="$DataDir\device-id.txt"; $idKeep=Get-Content -Raw $idf; $rows=@(); $bad=@()
 $c=$keep | ConvertFrom-Json; $c | Add-Member -NotePropertyName deviceId -NotePropertyValue ('dv_'+('0'*32)) -Force; [IO.File]::WriteAllText($CfgInst,($c | ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
 [void](Ctl '/control/reset-log'); $n0=(Log-Lines).Count; [void](Task-Run); $l=Newlog $n0; $api=[int](State).counts.'/api/device/claim'; $ok=($l -match 'device id refused: device_id_mismatch') -and $api -eq 0; $rows+="mismatch: $l claimRequests=$api"; if(-not $ok){$bad+='mismatch'}
 [IO.File]::WriteAllText($CfgInst,$keep,(New-Object Text.UTF8Encoding($false))); [IO.File]::WriteAllText($idf,'not-a-device-id',[Text.Encoding]::ASCII)
 [void](Ctl '/control/reset-log'); $n0=(Log-Lines).Count; [void](Task-Run); $l=Newlog $n0; $api=[int](State).counts.'/api/device/claim'; $ok=($l -match 'device id refused: bad_device_state') -and $api -eq 0; $rows+="malformed: $l claimRequests=$api"; if(-not $ok){$bad+='malformed'}
 [IO.File]::WriteAllText($idf,$idKeep,[Text.Encoding]::ASCII); [IO.File]::WriteAllText($CfgInst,$keep,(New-Object Text.UTF8Encoding($false)))
 Save-Text 'h-r19b.txt' ($rows -join "`n") | Out-Null; if($bad.Count -eq 0){ Pass ($rows -join ' || ') } else { Fail ("failed: $($bad -join ',') :: "+($rows -join ' || ')) } }
# 4688 audit back to its original state
$null=auditpol /set /subcategory:"Process Creation" /success:disable /failure:disable 2>&1; Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue

# ================= R-12 launcher: update, then crash / early crash / unparsable / no previous =================
$v1sha=ScriptSha
Step 'H-R12a' 'good signed v2 through the Launcher-run update task; healthy run clears the pending marker' {
 $sha=Publish2 2 'none'; $u=Update-Cycle; $new=ScriptSha; [void](Task-Run); Start-Sleep 2; $mk=Test-Path "$DataDir\update-pending-health.txt"; Save-Text 'h-r12a.txt' ($u | ConvertTo-Json) | Out-Null
 if($u.log -match 'update result: installed' -and $new -eq $sha -and (Floor) -eq '2' -and -not $mk -and (Hash-Eq "$AgentInst.prev" $Agent)){ Pass "v2 installed via the Launcher; floor=2; .prev=v1; marker cleared after a healthy cycle" } else { Fail "log=$($u.log) hashOk=$($new -eq $sha) floor=$(Floor) marker=$mk" } }
$v2sha=ScriptSha
Step 'H-R12b' 'release crashing AFTER the gate area (throws before the platform call): Launcher restores the previous version after repeated crashes' {
 [void](Publish2 3 'crash'); $u=Update-Cycle; if($u.log -notmatch 'update result: installed'){ return (Fail "crashing v3 was not installed: $($u.log)") }
 $rc=@(); $restored=$false; for($i=0;$i -lt 7 -and -not $restored;$i++){ $rc+=(Task-Run); $restored=((ScriptSha) -eq $v2sha) }; $l=(Log-Lines | Where-Object { $_ -match 'launcher:' }) -join ' | '; Save-Text 'h-r12b.txt' "taskResults=$($rc -join ',')`n$l`nfloor=$(Floor)" | Out-Null
 if($restored -and $l -match 'rolled_back \(crash_loop\)' -and (Floor) -eq '3'){ Pass "restored v2 after $($rc.Count) task runs without a manual reinstall; $l; floor=3 (v3 never retried)" } else { Fail "restored=$restored launcherLog=$l floor=$(Floor) results=$($rc -join ',')" } }
Step 'H-R12c' 'release that crashes BEFORE the Agent health gate (first statements, run-once only; self-test passes): Launcher restores it WITHOUT the Agent code running' {
 [void](Publish2 4 $MutEarly); $u=Update-Cycle; if($u.log -notmatch 'update result: installed'){ return (Fail "early-crash v4 was not installed (its self-test should pass): $($u.log)") }
 $gateBefore=@(Log-Lines | Where-Object { $_ -match 'health gate' }).Count; $rc=@(); $restored=$false; for($i=0;$i -lt 7 -and -not $restored;$i++){ $rc+=(Task-Run); $restored=((ScriptSha) -eq $v2sha) }; $gateAfter=@(Log-Lines | Where-Object { $_ -match 'health gate' }).Count
 $l=(Log-Lines | Where-Object { $_ -match 'launcher:' } | Select-Object -Last 3) -join ' | '; Save-Text 'h-r12c.txt' "taskResults=$($rc -join ',')`n$l`nfloor=$(Floor) agentGateLines $gateBefore -> $gateAfter" | Out-Null
 if($restored -and $l -match 'rolled_back \(crash_loop\)' -and $gateAfter -eq $gateBefore){ Pass "restored v2; the rollback came from the LAUNCHER (no new 'health gate' line from the crashing Agent); $l" } else { Fail "restored=$restored l=$l gateLines $gateBefore->$gateAfter results=$($rc -join ',')" } }
Step 'H-R12d' 'agent file damaged on disk (unparsable) while .prev exists: restored at the next task start, then runs' {
 if(-not (Test-Path "$AgentInst.prev")){ return (Blocked 'no .prev to restore from at this point (previous steps failed)') }; $prevSha=Sha "$AgentInst.prev"; [IO.File]::WriteAllText($AgentInst,"}}} not powershell ((`r`n",(New-Object Text.UTF8Encoding($false)))
 [void](Ctl '/control/reset-log'); $rcv=Task-Run; $okRun=$false; for($i=0;$i -lt 20 -and -not $okRun;$i++){ Start-Sleep 2; $okRun=@((State).log | Where-Object { $_.route -eq '/api/device/claim' -and $_.status -eq 200 }).Count -ge 1; if(-not $okRun){ [void](Task-Run) } }
 $l=(Log-Lines | Where-Object { $_ -match 'launcher:' } | Select-Object -Last 2) -join ' | '; Save-Text 'h-r12d.txt' "prevSha=$prevSha nowSha=$(ScriptSha)`n$l`nclaim200AfterRestore=$okRun" | Out-Null
 if((ScriptSha) -eq $prevSha -and $l -match 'rolled_back \(unparsable\)' -and $okRun){ Pass "damaged file replaced by .prev ($l); healthy authenticated claim afterwards" } else { Fail "sha=$((ScriptSha) -eq $prevSha) l=$l claim=$okRun" } }
Step 'H-R12e' 'damaged agent AND no .prev: fails closed (no loop, no claim), reinstall by the installer recovers' {
 Remove-Item "$AgentInst.prev" -Force -ErrorAction SilentlyContinue; [IO.File]::WriteAllText($AgentInst,"}}} not powershell ((`r`n",(New-Object Text.UTF8Encoding($false))); [void](Ctl '/control/reset-log'); $n0=(Log-Lines).Count; $rc=Task-Run; $l=Newlog $n0; $claims=[int](State).counts.'/api/device/claim'
 $failClosed=($l -match 'no_previous') -and $claims -eq 0 -and $rc -ne 0
 $floorNow=[int](Floor); $recBytes=Release-Bytes2 ($floorNow+1) 'none'; $rec="$Work\recovery-agent.ps1"; [IO.File]::WriteAllBytes($rec,$recBytes); $recSha=Sha $rec; Copy-Item $CfgInst "$Work\re.json" -Force
 $old=Inst (InstallArgs "$Work\re.json" (Sha "$Work\re.json")); $refusedOld=($old.out -match 'below_version_floor')   # the shipped v1 package is REFUSED: the downgrade floor also protects the reinstall path
 $ri=Inst @('-Action','install','-AgentSource',$rec,'-ExpectedSha256',$recSha,'-ConfigSource',"$Work\re.json",'-ExpectedConfigSha256',(Sha "$Work\re.json")); $recovered=($ri.out -match '(?m)^installed\s*$') -and ((ScriptSha) -eq $recSha); [void](Ctl '/control/reset-log'); [void](Task-Run); Start-Sleep 3; $claim2=@((State).log | Where-Object { $_.route -eq '/api/device/claim' -and $_.status -eq 200 }).Count -ge 1
 Save-Text 'h-r12e.txt' "taskResult=$rc launcher=$l claims=$claims`nreinstall of the OLD package refused=$refusedOld ($($old.out))`nreinstall=$($ri.out)`nrecovered=$recovered claimAfter=$claim2" | Out-Null
 if($failClosed -and $recovered -and $claim2 -and $refusedOld){ Pass "no previous version: Launcher logged no_previous, task failed (rc=$rc), nothing reached the platform; a re-run of the installer with a package at or above the downgrade floor ($($floorNow+1)) restored service (no token needed, device-id.txt kept); the old v1 package was refused=$refusedOld" } else { Fail "failClosed=$failClosed rc=$rc l=$l claims=$claims recovered=$recovered claimAfter=$claim2 :: $($ri.out)" } }

# ================= W6-5 stronger: swap while SYSTEM run-once tasks (healthy agent) keep starting =================
Step 'W6-5b' 'update swap interleaved with HEALTHY SYSTEM run-once runs: file always parseable, healthy runs on both sides, no rollback' {
 [void](Task-Run); $pre=ScriptSha; $sha=Publish2 6 'none'; [void](Ctl '/control/reset-log'); $n0=(Log-Lines).Count; $samples=@(); $parseBad=0
 Start-ScheduledTask -TaskName 'VeloDesk Device Agent Update'; $sw=[Diagnostics.Stopwatch]::StartNew(); $k=0
 while($sw.Elapsed.TotalSeconds -lt 45){ if(($k % 3) -eq 0){ Start-ScheduledTask -TaskName 'VeloDesk Device Agent' -ErrorAction SilentlyContinue }; $k++
  try{ $fs=[IO.File]::Open($AgentInst,'Open','Read','ReadWrite'); $b=New-Object byte[] $fs.Length; [void]$fs.Read($b,0,$b.Length); $fs.Close(); $h=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)) -replace '-','').ToLowerInvariant(); $samples+=$h; $e=$null;$tk=$null; [void][Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString($b),[ref]$tk,[ref]$e); if($e -and $e.Count -gt 0){$parseBad++} }catch{ $samples+='unreadable' }
  Start-Sleep -Milliseconds 250 }
 Start-Sleep 8; [void](Task-Run); Start-Sleep 2; $st=State; $claims200=@($st.log | Where-Object { $_.route -eq '/api/device/claim' -and $_.status -eq 200 }).Count; $l=Newlog $n0; $mk=Test-Path "$DataDir\update-pending-health.txt"; $uniq=@($samples | Where-Object { $_ -ne 'unreadable' } | Select-Object -Unique)
 $sawOld=$samples -contains $pre; $sawNew=$samples -contains $sha; $unread=@($samples | Where-Object { $_ -eq 'unreadable' }).Count
 Save-Text 'w6-5b.txt' "samples=$($samples.Count) distinctHashes=$($uniq.Count) sawOld=$sawOld sawNew=$sawNew unreadable=$unread parseErrors=$parseBad claim200=$claims200 markerAfter=$mk finalIsManifest=$((ScriptSha) -eq $sha)`nlog=$l" | Out-Null
 if($parseBad -eq 0 -and (ScriptSha) -eq $sha -and $l -match 'update result: installed' -and $l -notmatch 'rolled_back|health_check_failed' -and $claims200 -ge 2 -and -not $mk -and $sawNew){ Pass "$($samples.Count) samples of the agent file during the swap: all parseable (unreadable=$unread), old and new both observed=$($sawOld -and $sawNew); $claims200 healthy authenticated claims; no rollback; marker cleared" } else { Fail "parseErrors=$parseBad final=$((ScriptSha) -eq $sha) claims200=$claims200 marker=$mk sawNew=$sawNew log=$l" } }

# ================= DNS: a REAL, measurable fault; repair proven by independent measurement before/after =================
$upstream=$null
Step 'W7-1b' 'control experiment: dns order while the fault is NOT fixable by a flush (server keeps answering NXDOMAIN): the command succeeds but the agent must NOT report success' {
 $script:upstream=Dns-Start; Dns-Mode 'nx'; Clear-DnsClientCache; $before=Measure-DnsIndependent
 if($before.ok -ge 2 -or $before.rd -ge 2){ return (Blocked "the fault could not be created (independent measurement before: $($before.detail))") }
 $s0=Settled-Count; $q=Ctl '/control/enqueue' @{deviceId=$script:DevId;fixId='dns';ticketNo=21}; if(-not $q.ok){ return (Fail "enqueue refused: $($q.reason)") }; $n0=(Log-Lines).Count; $done=Wait-Settled $s0; $after=Measure-DnsIndependent; $st=State; $s=@($st.settled)[-1]
 Save-Text 'w7-1b.txt' "independent before=$($before.detail) after=$($after.detail)`nsettled=$($s | ConvertTo-Json -Compress)`nlog=$(Newlog $n0)`nfakeDns=$(Dns-Stats)" | Out-Null
 if(-not $done){ return (Fail "no settled result; log=$(Newlog $n0)") }
 if($after.ok -ge 2){ return (Blocked "the fault healed on its own (after=$($after.detail)); the control is not meaningful") }
 if($s.status -ne 'success'){ Pass "the flush command ran, DNS stayed broken (before $($before.ok)/3 -> after $($after.ok)/3, independent); agent status=$($s.status), platform outcome=$($s.outcome): NOT reported as success" } else { Fail "status=success although DNS stayed broken: $($s | ConvertTo-Json -Compress)" } }
function Stale-Fault{ Dns-Mode 'nx'; Clear-DnsClientCache; $null=Measure-DnsIndependent; Dns-Mode 'pass' }   # server answered NXDOMAIN through BOTH APIs, is healthy again, the client still holds the negative entries
function Agent-Dns([int]$Ticket,[int]$MaxIter=60){ $s0=Settled-Count; $q=Ctl '/control/enqueue' @{deviceId=$script:DevId;fixId='dns';ticketNo=$Ticket}; if(-not $q.ok){ return @{err="enqueue refused: $($q.reason)"} }; $n0=(Log-Lines).Count; $done=Wait-Settled $s0 $MaxIter; $st=State; return @{done=$done;settled=@($st.settled)[-1];log=(Newlog $n0);evidence=((Log-Lines | Select-Object -Skip $n0 | Where-Object { $_ -match 'dns_evidence' } | Select-Object -Last 1) -join '')} }
Step 'W7-1d' 'default Windows client: the stale negative entry heals by itself within seconds; the agent must NOT report success for such a self-healing fault (waiting is not a repair)' {
 Stale-Fault; $b=Measure-DnsIndependent; $r=Agent-Dns 24; $after=Measure-DnsIndependent
 Save-Text 'w7-1d.txt' "independent right after the server healed: $($b.detail)`nsettled=$($r.settled | ConvertTo-Json -Compress)`nevidence=$($r.evidence)`nlog=$($r.log)" | Out-Null
 if($r.err){ return (Fail $r.err) }; if(-not $r.done){ return (Fail "no settled result; log=$($r.log)") }
 if($r.settled.status -ne 'success'){ Pass "status=$($r.settled.status) outcome=$($r.settled.outcome) (not success). Agent evidence: $($r.evidence)" } else { Fail "success reported for a self-healing fault: $($r.evidence)" } }
Step 'W7-1c' 'dns repair on a fault that PERSISTS (negative-cache lifetime extended by machine policy): flush cures it; agent reports success ONLY with repair_verified; independent before/after; server re-queried' {
 $pk='HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'; $names='MaxNegativeCacheTtl','NegativeCacheTime','NegativeSOACacheTime'; $keep=@{}; foreach($n in $names){ $keep[$n]=(Get-ItemProperty $pk -Name $n -ErrorAction SilentlyContinue).$n }
 try{
  foreach($n in $names){ Set-ItemProperty $pk -Name $n -Value 900 -Type DWord }; $rs='ok'; try{ Restart-Service Dnscache -Force -ErrorAction Stop }catch{ $rs="restart failed: $($_.Exception.Message)" }; Start-Sleep 5
  Dns-Restore; $script:upstream=Dns-Start
  Stale-Fault; $t=[Diagnostics.Stopwatch]::StartNew(); $exp=$null; while($t.Elapsed.TotalSeconds -lt 45){ $p=Measure-DnsIndependent; if($p.ok -ge 2){ $exp=[math]::Round($t.Elapsed.TotalSeconds,1); break }; Start-Sleep -Milliseconds 700 }
  if($null -ne $exp -and $exp -lt 40){ Save-Text 'w7-1c.txt' "dnscache restart=$rs; the negative entry still expired by itself after $exp s" | Out-Null; return (Blocked "FINDING: the negative-cache lifetime could not be extended on this host (Dnscache restart: $rs; the entry expired by itself after $exp s even with MaxNegativeCacheTtl/NegativeCacheTime/NegativeSOACacheTime=900). A persistent flush-curable fault therefore cannot be created here: a verified-success repair is NOT demonstrated by the Agent end to end.") }
  Stale-Fault; $before=Measure-DnsIndependent; $st0=Dns-Stats; $r=Agent-Dns 22 80; $after=@(1..3 | ForEach-Object { Start-Sleep 2; Measure-DnsIndependent }); $st1=Dns-Stats
  Save-Text 'w7-1c.txt' "dnscache restart=$rs; natural expiry beyond $(if($exp){$exp}else{'45+'}) s`nindependent before=$($before.detail)`nindependent after=$(($after | ForEach-Object { $_.detail }) -join ' || ')`nsettled=$($r.settled | ConvertTo-Json -Compress)`nevidence=$($r.evidence)`nlog=$($r.log)`nfakeDns before=$st0 after=$st1" | Out-Null
  if($r.err){ return (Fail $r.err) }; if(-not $r.done){ return (Fail "no settled result; log=$($r.log) evidence=$($r.evidence)") }
  if($before.ok -ge 2){ return (Blocked "the stale entry was gone before the agent ran ($($before.detail))") }
  $allOk=@($after | Where-Object { $_.ok -ge 2 }).Count -eq 3
  if($r.settled.status -eq 'success' -and $allOk -and $r.evidence -match 'repair_verified=True'){ Pass "persistent fault (independent before $($before.ok)/3) -> flush by the agent -> independent after 3x ok; agent status=success with $($r.evidence)" } else { Fail "status=$($r.settled.status) allOk=$allOk evidence=$($r.evidence) before=$($before.detail) after=$(($after | ForEach-Object { $_.detail }) -join ' || ')" }
 } finally { foreach($n in $names){ if($null -ne $keep[$n]){ Set-ItemProperty $pk -Name $n -Value $keep[$n] -Type DWord } else { Remove-ItemProperty $pk -Name $n -ErrorAction SilentlyContinue } }; try{ Restart-Service Dnscache -Force -ErrorAction Stop }catch{} } }
Dns-Restore

# ================= W7-5: kill the agent mid-run (slow DNS makes the measurement take several seconds) =================
Step 'W7-5' 'agent process killed in the middle of a dns run: never reported as success; what the next start does is recorded' {
 $script:upstream=Dns-Start; Dns-Mode 'slow:4000'; Clear-DnsClientCache; $s0=Settled-Count; $q=Ctl '/control/enqueue' @{deviceId=$script:DevId;fixId='dns';ticketNo=23}; if(-not $q.ok){ Dns-Restore; return (Fail "enqueue refused: $($q.reason)") }
 $n0=(Log-Lines).Count; Start-ScheduledTask -TaskName 'VeloDesk Device Agent'; $started=$false; for($i=0;$i -lt 300 -and -not $started;$i++){ Start-Sleep -Milliseconds 200; $started=(Newlog $n0) -match 'run start' }
 $killed=@(); if($started){ foreach($p in @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'VeloDesk-DeviceAgent\.ps1' -and $_.CommandLine -match 'run-once' -and $_.CommandLine -notmatch 'DeviceLauncher' })){ try{ Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; $killed+=$p.ProcessId }catch{} } }
 Start-Sleep 6; $mid=Newlog $n0; $midState=State; Dns-Restore; Clear-DnsClientCache
 [void](Ctl '/control/reset-log'); $n1=(Log-Lines).Count; [void](Task-Run); Start-Sleep 3; [void](Task-Run); $next=Newlog $n1; $st=State
 $runEnd=$mid -match 'run end'; $succ=@($st.settled | Where-Object { $_.status -eq 'success' -and $_ -ne $null }).Count; $setNew=(@($st.settled).Count -gt $s0)
 Save-Text 'w7-5.txt' "runStarted=$started killedPids=$($killed -join ',')`nlogDuringAndAfterKill=$mid`nsettledAfterKill=$(@($midState.settled).Count -gt $s0)`nnextStartsLog=$next`nsettledNow=$($st.settled | ConvertTo-Json -Compress -Depth 4)`norderStates=$($st.orderStates | ConvertTo-Json -Compress)" | Out-Null
 if(-not $started -or $killed.Count -eq 0){ return (Blocked "could not kill the agent inside the run (started=$started killed=$($killed.Count)); log=$mid") }
 $newSettled=@($st.settled | Select-Object -Skip $s0)
 if(-not $runEnd -and @($newSettled | Where-Object { $_.status -eq 'success' }).Count -eq 0){ Pass "killed (pid $($killed -join ',')) after 'run start': no 'run end', no success settled ($(@($newSettled).Count) new settled records, statuses=$((@($newSettled | ForEach-Object status) -join ',')))); next starts: $next" } else { Fail "runEnd=$runEnd newSettled=$($newSettled | ConvertTo-Json -Compress)" } }

# ================= W7-2 / W7-3b: validly SIGNED orders that the agent must refuse by ITS OWN policy =================
Step 'W7-2' 'signed orders for network/sfc/slow/explorer (approved) and for audio as `automatic`: refused locally, nothing executed' {
 $rows=@(); $bad=@(); $canary='vd-w72-'+[guid]::NewGuid().ToString('N').Substring(0,8); $cases=@(@('network','approved'),@('sfc','approved'),@('slow','approved'),@('explorer','approved'),@('audio','automatic'))
 $starts0=@(Log-Lines | Where-Object { $_ -match 'run start' }).Count
 foreach($c in $cases){ $f=Ctl '/control/forge-order' @{deviceId=$script:DevId;fixId=$c[0];category=$c[1]}; $n0=(Log-Lines).Count; [void](Task-Run); $l=Newlog $n0; $ok=($l -match 'request refused by local policy' -or $l -match 'request refused') -and $l -notmatch "run start run=$([regex]::Escape($f.runId))"; $rows+="$($c[0])/$($c[1]): $l"; if(-not $ok){$bad+=$c[0]} }
 $starts1=@(Log-Lines | Where-Object { $_ -match 'run start' }).Count; Save-Text 'w7-2.txt' ($rows -join "`n") | Out-Null
 if($bad.Count -eq 0 -and $starts1 -eq $starts0){ Pass "all 5 refused by the agent; run-start count unchanged ($starts0): $($rows -join ' || ')" } else { Fail "executed/not refused: $($bad -join ',') starts $starts0->$starts1 :: $($rows -join ' || ')" } }
Step 'W7-3b' 'signed order for ANOTHER device, and an EXPIRED order: refused end-to-end on Windows' {
 $rows=@(); $bad=@(); $starts0=@(Log-Lines | Where-Object { $_ -match 'run start' }).Count
 [void](Ctl '/control/forge-order' @{deviceId=('dv_'+('1'*32));fixId='dns';category='automatic'}); $n0=(Log-Lines).Count; [void](Task-Run); $l=Newlog $n0; $rows+="other device: $l"; if($l -notmatch 'request refused'){$bad+='device'}
 [void](Ctl '/control/forge-order' @{deviceId=$script:DevId;fixId='dns';category='automatic';issuedOffsetMs=-600000;notAfterOffsetMs=-300000}); $n0=(Log-Lines).Count; [void](Task-Run); $l=Newlog $n0; $rows+="expired: $l"; if($l -notmatch 'request refused'){$bad+='expired'}
 $starts1=@(Log-Lines | Where-Object { $_ -match 'run start' }).Count; Save-Text 'w7-3b.txt' ($rows -join "`n") | Out-Null
 if($bad.Count -eq 0 -and $starts1 -eq $starts0){ Pass ($rows -join ' || ') } else { Fail "not refused: $($bad -join ',') starts $starts0->$starts1 :: $($rows -join ' || ')" } }

# ================= machine policy: AllSigned and Constrained Language Mode (EMULATED), fail-closed behaviour =================
Step 'W8-1' 'machine policy AllSigned (GPO-style registry policy, scope MachinePolicy): the unsigned Launcher/Agent do not run; nothing reaches the platform; removing the policy restores service' {
 $pk='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'; $had=Test-Path $pk; New-Item -Path $pk -Force | Out-Null; Set-ItemProperty $pk -Name EnableScripts -Value 1 -Type DWord; Set-ItemProperty $pk -Name ExecutionPolicy -Value 'AllSigned' -Type String
 try{ $pol=(& $PS51 -NoProfile -Command 'Get-ExecutionPolicy -List | Out-String' 2>&1 | Out-String); [void](Ctl '/control/reset-log'); $n0=(Log-Lines).Count; $rc=Task-Run; Start-Sleep 2; $claims=[int](State).counts.'/api/device/claim'; $l=Newlog $n0 }
 finally{ Remove-ItemProperty $pk -Name ExecutionPolicy -ErrorAction SilentlyContinue; Remove-ItemProperty $pk -Name EnableScripts -ErrorAction SilentlyContinue; if(-not $had){ Remove-Item $pk -Force -ErrorAction SilentlyContinue } }
 [void](Ctl '/control/reset-log'); [void](Task-Run); Start-Sleep 3; $back=@((State).log | Where-Object { $_.route -eq '/api/device/claim' -and $_.status -eq 200 }).Count -ge 1
 Save-Text 'w8-1.txt' "$pol`nunderAllSigned: taskResult=$rc claimsReachedPlatform=$claims log=[$l]`nafterRemovingPolicy claim200=$back" | Out-Null
 if($claims -eq 0 -and $back){ Pass "under AllSigned the unsigned scripts were blocked (task result $rc, 0 platform requests, no rollback/crash-loop log: [$l]); service resumed after the policy was removed. LIMITATION: with AllSigned the product needs Authenticode-signed scripts (owner action); until then it fails closed" } else { Fail "claims=$claims back=$back rc=$rc log=[$l]" } }
Step 'W8-2' 'Constrained Language Mode (in-process emulation: the session is switched to ConstrainedLanguage before the script runs; NOT WDAC): agent fails closed' {
 $clm="`$ExecutionContext.SessionState.LanguageMode='ConstrainedLanguage'; "
 [void](Disable-ScheduledTask -TaskName 'VeloDesk Device Agent' -ErrorAction SilentlyContinue); [void](Disable-ScheduledTask -TaskName 'VeloDesk Device Agent Update' -ErrorAction SilentlyContinue); try{ Start-Sleep 3
 $lm=(& $PS51 -NoProfile -Command ($clm+'$ExecutionContext.SessionState.LanguageMode') 2>&1 | Out-String).Trim()
 $r=Run-Proc $PS51 @('-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-Command',($clm+"& '$AgentInst' -Mode self-test -ConfigPath '$CfgInst'")) 60
 [void](Ctl '/control/reset-log'); $r2=Run-Proc $PS51 @('-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-Command',($clm+"& '$AgentInst' -Mode run-once -ConfigPath '$CfgInst'")) 60; $claims=[int](State).counts.'/api/device/claim'
 Save-Text 'w8-2.txt' "languageMode=$lm`nself-test code=$($r.code) out=$($r.out)`nrun-once code=$($r2.code) out=$($r2.out) claimsReachedPlatform=$claims" | Out-Null
 }finally{ [void](Enable-ScheduledTask -TaskName 'VeloDesk Device Agent' -ErrorAction SilentlyContinue); [void](Enable-ScheduledTask -TaskName 'VeloDesk Device Agent Update' -ErrorAction SilentlyContinue) }   # the scheduled SYSTEM tasks are paused so that only THIS process can talk to the platform
 if($lm -ne 'ConstrainedLanguage'){ return (Blocked "the emulation did not produce ConstrainedLanguage (got '$lm')") }
 $ok200=@((State).log | Where-Object { $_.route -eq '/api/device/claim' -and $_.status -eq 200 }).Count; $ranEnd=$r2.out -match 'run end'
 if($r2.code -ne 0 -and $ok200 -eq 0 -and -not $ranEnd){ Pass "in ConstrainedLanguage the agent did not complete anything (self-test code $($r.code), run-once code $($r2.code)$(if($r2.timedOut){' = HUNG until the harness killed it after 60 s'}), authenticated claims=$ok200, platform requests seen=$claims): no work done. FINDING: it does not exit cleanly. IN-PROCESS EMULATION, not a WDAC policy: [$($r2.out.Substring(0,[Math]::Min(160,$r2.out.Length)))]" } else { Fail "run-once under CLM: code=$($r2.code) authenticatedClaims=$ok200 ranToEnd=$ranEnd out=$($r2.out)" } }

# ================= W7-4: non-admin run (standard local user with its OWN enrolled device key) =================
Fresh
Step 'W7-4' 'dns order delivered to a device whose agent runs as a standard user: honest blocked/needs_admin result, flush NOT executed' {
 $pw='Vd-'+[guid]::NewGuid().ToString('N')+'aA1!'; Remove-Item $StdWork -Recurse -Force -ErrorAction SilentlyContinue; & net user $StdUser /delete 2>&1 | Out-Null; $o=(& net user $StdUser $pw /add /y 2>&1 | Out-String)
 if($LASTEXITCODE -ne 0){ return (Blocked "could not create the standard user: $o") }
 try{
  New-Item -ItemType Directory -Force -Path $StdWork | Out-Null; Copy-Item $Agent "$StdWork\agent.ps1" -Force; [void](Cfg-NoId "$StdWork\agent.json"); & icacls $StdWork /grant "${StdUser}:(OI)(CI)M" | Out-Null
  $tok=(Ctl '/control/token').token; [IO.File]::WriteAllText("$StdWork\enroll.token",$tok,[Text.Encoding]::ASCII); & icacls "$StdWork\enroll.token" /grant "${StdUser}:M" | Out-Null
  function Run-AsStd([string]$ArgStr,[int]$Sec=120){ $cred=New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$StdUser",(ConvertTo-SecureString $pw -AsPlainText -Force)); $so="$StdWork\out.txt"; $se="$StdWork\err.txt"; Remove-Item $so,$se -Force -ErrorAction SilentlyContinue
   $p=Start-Process -FilePath $PS51 -ArgumentList $ArgStr -Credential $cred -WorkingDirectory $StdWork -LoadUserProfile -PassThru -WindowStyle Hidden -RedirectStandardOutput $so -RedirectStandardError $se; if(-not $p.WaitForExit($Sec*1000)){ try{$p.Kill()}catch{}; return -1 }; return $p.ExitCode }
  $base="-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$StdWork\agent.ps1`" -ConfigPath `"$StdWork\agent.json`" -KeyName $KeyStd"
  $rcE=Run-AsStd "$base -Mode enroll"; $st=State; $logStd=$(if(Test-Path "$StdWork\agent.log"){ (Get-Content "$StdWork\agent.log" -Tail 6) -join ' | ' } else { 'no agent.log' })+' || stdout/stderr: '+((Get-Content "$StdWork\out.txt","$StdWork\err.txt" -ErrorAction SilentlyContinue) -join ' ')
  if(@($st.enrolled).Count -lt 1){ return (Blocked "the standard user could not enrol (task result $rcE; log: $logStd): W7-4 needs an enrolled key under that account") }
  $id=@($st.enrolled)[-1].deviceId; [void](Resolve-DnsName microsoft.com -Type A -ErrorAction SilentlyContinue); $cacheBefore=@(Get-DnsClientCache -Entry 'microsoft.com' -ErrorAction SilentlyContinue).Count
  $s0=Settled-Count; $q=Ctl '/control/enqueue' @{deviceId=$id;fixId='dns';ticketNo=31}; if(-not $q.ok){ return (Fail "enqueue refused: $($q.reason)") }
  $d=$false; for($i=0;$i -lt 8 -and -not $d;$i++){ [void](Run-AsStd "$base -Mode run-once" 90); $d=(Settled-Count) -gt $s0 }
  $cacheAfter=@(Get-DnsClientCache -Entry 'microsoft.com' -ErrorAction SilentlyContinue).Count; $st=State; $s=@($st.settled)[-1]; $logStd=(Get-Content "$StdWork\agent.log" -Tail 8) -join ' | '
  Save-Text 'w7-4.txt' "enrolAsStandardUser rc=$rcE id=$id`nsettled=$($s | ConvertTo-Json -Compress)`ndnsCacheEntryBefore=$cacheBefore after=$cacheAfter (a flush would have removed it)`nagentLog=$logStd" | Out-Null
  if(-not $d){ return (Fail "no settled result from the standard-user run; log: $logStd") }
  if($s.status -ne 'success' -and $cacheAfter -ge $cacheBefore -and $cacheBefore -ge 1){ Pass "standard user: signed result accepted with status=$($s.status) outcome=$($s.outcome) (not success); the DNS cache canary survived ($cacheBefore -> $cacheAfter), so no flush ran" } elseif($s.status -ne 'success'){ Pass "standard user: honest non-success result status=$($s.status) outcome=$($s.outcome); canary inconclusive (cache before=$cacheBefore after=$cacheAfter)" } else { Fail "reported success from a non-admin run: $($s | ConvertTo-Json -Compress)" }
 } finally { & net user $StdUser /delete 2>&1 | Out-Null; Remove-Item $StdWork -Recurse -Force -ErrorAction SilentlyContinue; DeleteKey $KeyStd } }

# ================= W4-5 TPM: only if a TPM really exists on this host =================
Step 'W4-5' 'TPM-backed key (-Tpm)' { $t=$null; try{$t=Get-Tpm}catch{}; Save-Text 'w4-5.txt' ($t | Out-String) | Out-Null
 if($t -and $t.TpmPresent -and $t.TpmReady){ return (Blocked "a TPM IS present here ($($t.ManufacturerIdTxt)) but this runner script does not yet exercise -Tpm; run tools/win-vm-test/Test-Tpm-Owner.ps1") }
 Blocked 'no TPM / vTPM on this host (Get-Tpm: TpmPresent=False): the -Tpm path was NOT exercised. Owner action: run tools/win-vm-test/Test-Tpm-Owner.ps1 on a VM with vTPM or on hardware' }
Step 'W8-3' 'WDAC, EDR products, domain-joined machine (GPO from a domain)' { NotRun 'no isolated environment with those components is available to this run (a hosted runner is neither domain-joined nor has WDAC/EDR): Not Tested. AllSigned and CLM were exercised only as emulations (W8-1, W8-2)' }

# ---------------- cleanup (always) ----------------
Dns-Restore; Stop-Platform; Reset-Install; DeleteKey $KeyAgent
Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $caThumb } | Remove-Item -Force -ErrorAction SilentlyContinue
Save-Text 'results.json' ($script:Results | ConvertTo-Json -Depth 4) | Out-Null
$md=@('| ID | result | step | evidence |','|---|---|---|---|'); foreach($r in $script:Results){ $md+="| $($r.id) | $($r.result) | $($r.desc) | $(($r.evidence -replace '\|','/' -replace '\r?\n',' ').Substring(0,[Math]::Min(400,$r.evidence.Length))) |" }
Save-Text 'results.md' ($md -join "`n") | Out-Null; $script:Results | Format-Table id,result,desc -AutoSize | Out-String | Write-Host
$f=@($script:Results | Where-Object { $_.result -eq 'FAIL' }).Count; Write-Host "FAIL=$f. Evidence folder: $Evidence"; exit $(if($f -gt 0){1}else{0})
