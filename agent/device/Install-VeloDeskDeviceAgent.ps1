<#
 VeloDesk Device Agent installer (Windows PowerShell 5.1 / 7, run elevated).  STATUS: written and logic-tested on Linux (pwsh 7) ONLY.
 The Windows actions (icacls, Register-ScheduledTask, SYSTEM task runs) have NOT been run on a Windows machine.

 What it does, in this order, and refuses to continue on any failure:
   1. refuses a non-elevated run and any install path that a standard user could write to (a SYSTEM task that runs a user-writable script is a privilege-escalation hole)
   2. verifies the agent file against -ExpectedSha256 (the owner's value from the signed release) BEFORE touching the disk
   3. creates the install and data directories and sets their ACL FIRST (inheritance removed; only SYSTEM + Administrators; no Users, no Everyone), then copies the files into them
   4. reads the ACL back and fails if anything else has access
   5. copies the owner-prepared config (platformUrl, tenantId, deviceId, PINNED public exec/release keys; it never contains a private key) and runs the agent's own self-test
   6. optionally enrols AS SYSTEM (the device key is created in the SYSTEM account's key store, the same account that later runs the task) with a short-lived single-use token
   7. registers two scheduled tasks as SYSTEM: run-once every minute (no overlapping runs, 10 min limit) and a daily update check
 It never generates or contains production keys, never disables TLS validation, never bypasses the execution policy, and never deletes the old Endpoint Agent.
#>
param(
 [ValidateSet('plan','install','uninstall')][string]$Action='plan',
 [string]$AgentSource,[string]$ExpectedSha256,[string]$ConfigSource,[string]$EnrollmentToken,[switch]$Tpm,
 [string]$InstallDir,[string]$DataDir,[string]$TaskName='VeloDesk Device Agent',[switch]$RemoveData
)
$ErrorActionPreference='Stop'
$SidSystem='S-1-5-18'; $SidAdmins='S-1-5-32-544'; $SidTrustedInstaller='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$AllowedAclSids=@($SidSystem,$SidAdmins,$SidTrustedInstaller)
$UnsafeSegments=@('\Users\','\Temp\','\AppData\','\Downloads\','\Desktop\','\Public\','\Documents\')

function Get-VdDefaultDirs{ $pf=$env:ProgramFiles; $pd=$env:ProgramData; if(-not $pf){$pf='C:\Program Files'}; if(-not $pd){$pd='C:\ProgramData'}; return @{install=($pf.TrimEnd('\')+'\VeloDesk\DeviceAgent');data=($pd.TrimEnd('\')+'\VeloDesk\device')} }
# a path is acceptable only if it is absolute, has no traversal, is not UNC, and is not in a user-writable place
function Test-VdSafeInstallPath([string]$Path){
 if([string]::IsNullOrWhiteSpace($Path)){return 'empty_path'}
 if($Path -match '(^|[\\/])\.\.([\\/]|$)'){return 'path_traversal'}
 if($Path -match '^\\\\'){return 'unc_path'}
 if($Path -notmatch '^[A-Za-z]:\\[^<>"|?*]+$'){return 'not_an_absolute_local_path'}
 $p=($Path.TrimEnd('\')+'\')
 foreach($u in $UnsafeSegments){ if($p.IndexOf($u,[StringComparison]::OrdinalIgnoreCase) -ge 0){return 'user_writable_location'} }
 return $null
}
# ACL entries as @{sid=..;write=$true/$false}; safe = only the allowed SIDs may hold ANY right, and nothing may be granted to Users/Everyone/Authenticated Users
function Test-VdAclSafe($Entries){
 if($null -eq $Entries -or @($Entries).Count -eq 0){return 'empty_acl'}
 foreach($e in @($Entries)){ if($AllowedAclSids -cnotcontains [string]$e.sid){return "unexpected_principal:$($e.sid)"} }
 $hasSys=$false; foreach($e in @($Entries)){ if([string]$e.sid -ceq $SidSystem){$hasSys=$true} }; if(-not $hasSys){return 'system_missing'}
 return $null
}
function Get-VdTaskPlan([string]$Name,[string]$AgentPath,[string]$ConfigPath){
 $ps='%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe'
 $common='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$AgentPath+'"'
 return @(
  @{name=$Name;execute=$ps;arguments=($common+' -Mode run-once -ConfigPath "'+$ConfigPath+'"');trigger=@{kind='repeat';everyMinutes=1};principal=@{sid=$SidSystem;runLevel='Highest'};settings=@{multipleInstances='IgnoreNew';executionTimeLimitMinutes=10;startWhenAvailable=$true;allowOnBatteries=$true}},
  @{name=($Name+' Update');execute=$ps;arguments=($common+' -Mode update -ConfigPath "'+$ConfigPath+'"');trigger=@{kind='daily';at='03:30'};principal=@{sid=$SidSystem;runLevel='Highest'};settings=@{multipleInstances='IgnoreNew';executionTimeLimitMinutes=10;startWhenAvailable=$true;allowOnBatteries=$true}}
 )
}
function Get-VdInstallPlan([string]$InstallDir,[string]$DataDir,[string]$TaskName){
 $d=Get-VdDefaultDirs; if(-not $InstallDir){$InstallDir=$d.install}; if(-not $DataDir){$DataDir=$d.data}
 foreach($x in @($InstallDir,$DataDir)){ $p=Test-VdSafeInstallPath $x; if($p){ return @{ok=$false;reason="$p`:$x"} } }
 if($InstallDir.TrimEnd('\') -ieq $DataDir.TrimEnd('\')){return @{ok=$false;reason='install_and_data_must_differ'}}
 $agent=$InstallDir.TrimEnd('\')+'\VeloDesk-DeviceAgent.ps1'; $cfg=$DataDir.TrimEnd('\')+'\agent.json'
 $acl=@{inheritance='removed';grants=@(@{sid=$SidSystem;rights='FullControl'},@{sid=$SidAdmins;rights='FullControl'})}
 return @{ok=$true;installDir=$InstallDir;dataDir=$DataDir;agentPath=$agent;configPath=$cfg;acl=$acl;tasks=(Get-VdTaskPlan $TaskName $agent $cfg)}
}
if($MyInvocation.InvocationName -eq '.'){return}   # dot-sourced by the tests: functions only

# =========================== actions (Windows only; NOT verified on Windows) ===========================
function Test-IsAdminNow{ ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Get-Sha256HexOfFile([string]$P){ $h=[System.Security.Cryptography.SHA256]::Create(); try{ $s=[IO.File]::OpenRead($P); try{ return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant() } finally{$s.Dispose()} } finally{$h.Dispose()} }
function Set-VdLockedAcl([string]$Dir){
 New-Item -ItemType Directory -Force -Path $Dir | Out-Null
 & icacls.exe $Dir /inheritance:r /grant:r "*$($SidSystem):(OI)(CI)F" "*$($SidAdmins):(OI)(CI)F" | Out-Null; if($LASTEXITCODE -ne 0){throw "icacls failed on $Dir"}
 $acl=Get-Acl -LiteralPath $Dir; $entries=@(); foreach($r in $acl.Access){ if($r.AccessControlType -eq 'Allow'){ $entries+=@{sid=$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value} } }
 $bad=Test-VdAclSafe $entries; if($bad){throw "ACL check failed on $Dir`: $bad"}
}
$plan=Get-VdInstallPlan $InstallDir $DataDir $TaskName
if(-not $plan.ok){ Write-Output ("refused: "+$plan.reason); exit 1 }
if($Action -eq 'plan'){ $plan | ConvertTo-Json -Depth 8; exit 0 }
if(-not (Test-IsAdminNow)){ Write-Output 'refused: run from an elevated session'; exit 1 }
if($Action -eq 'uninstall'){
 foreach($t in @($TaskName,($TaskName+' Update'))){ try{ Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction Stop }catch{} }
 if($RemoveData){ foreach($d in @($plan.installDir,$plan.dataDir)){ if(Test-Path -LiteralPath $d){ Remove-Item -LiteralPath $d -Recurse -Force } } }
 Write-Output 'uninstalled (the device key and the old Endpoint Agent are left untouched)'; exit 0
}
# ---- install ----
if(-not $AgentSource -or -not (Test-Path -LiteralPath $AgentSource)){Write-Output 'refused: -AgentSource missing'; exit 1}
if($ExpectedSha256 -cnotmatch '^[0-9a-f]{64}$'){Write-Output 'refused: -ExpectedSha256 (64 lowercase hex) is required'; exit 1}
if((Get-Sha256HexOfFile $AgentSource) -cne $ExpectedSha256){Write-Output 'refused: agent hash does not match'; exit 1}
if(-not $ConfigSource -or -not (Test-Path -LiteralPath $ConfigSource)){Write-Output 'refused: -ConfigSource missing'; exit 1}
try{
 Set-VdLockedAcl $plan.installDir; Set-VdLockedAcl $plan.dataDir          # ACL first, files after: there is never a window where the files are writable by others
 Copy-Item -LiteralPath $AgentSource -Destination $plan.agentPath -Force
 if((Get-Sha256HexOfFile $plan.agentPath) -cne $ExpectedSha256){throw 'copied agent hash differs'}
 Copy-Item -LiteralPath $ConfigSource -Destination $plan.configPath -Force
 $ps="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
 & $ps -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $plan.agentPath -Mode self-test -ConfigPath $plan.configPath | Out-Null; if($LASTEXITCODE -ne 0){throw 'agent self-test failed (config or pinned keys invalid)'}
 if($EnrollmentToken){
  # enrol AS SYSTEM so the key lives in the account that runs the task; a one-shot task, removed at once. The token is single-use and short-lived; it is visible to local administrators only while that task exists.
  $enrollArgs="-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$($plan.agentPath)`" -Mode enroll -ConfigPath `"$($plan.configPath)`" -EnrollmentToken $EnrollmentToken"+$(if($Tpm){' -Tpm'}else{''})
  $a=New-ScheduledTaskAction -Execute $ps -Argument $enrollArgs; $p=New-ScheduledTaskPrincipal -UserId $SidSystem -RunLevel Highest; $tn=$TaskName+' Enroll'
  try{ Register-ScheduledTask -TaskName $tn -Action $a -Principal $p -Force | Out-Null; Start-ScheduledTask -TaskName $tn; $w=0; while((Get-ScheduledTask -TaskName $tn).State -eq 'Running' -and $w -lt 60){Start-Sleep -Seconds 1;$w++}; $info=Get-ScheduledTaskInfo -TaskName $tn; if($info.LastTaskResult -ne 0){throw "enrolment failed (task result $($info.LastTaskResult))"} } finally{ try{Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue}catch{} }
 }
 foreach($t in $plan.tasks){
  $a=New-ScheduledTaskAction -Execute $t.execute -Argument $t.arguments; $p=New-ScheduledTaskPrincipal -UserId $t.principal.sid -RunLevel Highest
  $trg=if($t.trigger.kind -eq 'repeat'){ New-ScheduledTaskTrigger -Once -At ([DateTime]::Now.AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes $t.trigger.everyMinutes) } else { New-ScheduledTaskTrigger -Daily -At $t.trigger.at }
  $s=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes $t.settings.executionTimeLimitMinutes) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask -TaskName $t.name -Action $a -Trigger $trg -Principal $p -Settings $s -Force | Out-Null
 }
 Write-Output 'installed'; exit 0
}catch{
 foreach($t in @($TaskName,($TaskName+' Update'),($TaskName+' Enroll'))){ try{Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue}catch{} }
 Write-Output ("install failed: "+$_.Exception.Message); exit 1
}
