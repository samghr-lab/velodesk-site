<#
 VeloDesk Device Agent installer (Windows PowerShell 5.1 / 7, run elevated).  STATUS: written and logic-tested on Linux (pwsh 7) ONLY.
 The Windows actions (icacls, Register-ScheduledTask, SYSTEM task runs) have NOT been run on a Windows machine.

 What it does, in this order, and refuses to continue on any failure:
   1. refuses a non-elevated run and any install path that a standard user could write to (a SYSTEM task that runs a user-writable script is a privilege-escalation hole)
   2. verifies the agent file against -ExpectedSha256 (the owner's value from the signed release) BEFORE touching the disk
   3. creates the install and data directories and sets their ACL FIRST (inheritance removed; only SYSTEM + Administrators; no Users, no Everyone), then copies the files into them
   4. reads the ACL back and fails if anything else has access
   5. copies the owner-prepared config (platformUrl, tenantId, deviceId, PINNED public exec/release keys; it never contains a private key) and runs the agent's own self-test
   6. optionally enrols AS SYSTEM (the device key is created in the SYSTEM account's key store, the same account that later runs the task). The token is NEVER a command-line argument: it comes in as a SecureString (or a hidden prompt),
    is written to enroll.token inside the locked data directory, is read and WIPED (zero-overwrite + delete) by the Agent before it contacts the platform, and is wiped by this installer again in a finally block; if it cannot be removed the install fails loudly
   7. registers two scheduled tasks as SYSTEM: run-once every minute (no overlapping runs, 10 min limit) and a daily update check
 It never generates or contains production keys, never disables TLS validation, never bypasses the execution policy, and never deletes the old Endpoint Agent.
#>
param(
 [ValidateSet('plan','install','uninstall')][string]$Action='plan',
 [string]$AgentSource,[string]$ExpectedSha256,[string]$ConfigSource,[string]$ExpectedConfigSha256,[securestring]$EnrollmentTokenSecure,[switch]$PromptForToken,[switch]$Tpm,
 [string]$InstallDir,[string]$DataDir,[string]$TaskName='VeloDesk Device Agent',[switch]$RemoveData
)
$ErrorActionPreference='Stop'
$SidSystem='S-1-5-18'; $SidAdmins='S-1-5-32-544'; $SidTrustedInstaller='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$AllowedAclSids=@($SidSystem,$SidAdmins,$SidTrustedInstaller)
$UnsafeSegments=@('\Users\','\Temp\','\AppData\','\Downloads\','\Desktop\','\Public\','\Documents\')

function Get-VdDefaultDirs{ $pf=$env:ProgramFiles; $pd=$env:ProgramData; if(-not $pf){$pf='C:\Program Files'}; if(-not $pd){$pd='C:\ProgramData'}; return @{install=($pf.TrimEnd('\')+'\VeloDesk\DeviceAgent');data=($pd.TrimEnd('\')+'\VeloDesk\device')} }
# a path is acceptable only if it is absolute, has no traversal, is not UNC, is not in a user-writable place AND is inside Program Files / Program Files (x86) / ProgramData.
# (Elsewhere, e.g. C:\Tools, the PARENT directory usually lets standard users create and delete entries, so they could rename the install directory away and put their own in its place.)
function Get-VdSafeRoots{ $r=@(); foreach($v in @($env:ProgramFiles,${env:ProgramFiles(x86)},$env:ProgramData)){ if($v){$r+=$v.TrimEnd('\')} }; if($r.Count -eq 0){ $r=@('C:\Program Files','C:\Program Files (x86)','C:\ProgramData') }; return $r }
function Test-VdSafeInstallPath([string]$Path,$Roots=$null){
 if([string]::IsNullOrWhiteSpace($Path)){return 'empty_path'}
 if($Path -match '(^|[\\/])\.\.([\\/]|$)'){return 'path_traversal'}
 if($Path -match '^\\\\'){return 'unc_path'}
 if($Path -notmatch '^[A-Za-z]:\\[^<>"|?*]+$'){return 'not_an_absolute_local_path'}
 $p=($Path.TrimEnd('\')+'\')
 foreach($u in $UnsafeSegments){ if($p.IndexOf($u,[StringComparison]::OrdinalIgnoreCase) -ge 0){return 'user_writable_location'} }
 if($null -eq $Roots){$Roots=Get-VdSafeRoots}; $inside=$false; foreach($r in @($Roots)){ $rr=([string]$r).TrimEnd('\')+'\'; if($p.Length -gt $rr.Length -and $p.StartsWith($rr,[StringComparison]::OrdinalIgnoreCase)){$inside=$true} }   # strictly BELOW a root, never the root itself
 if(-not $inside){return 'outside_program_files_or_programdata'}
 return $null
}
# ACL entries as @{sid=..}; safe = only the allowed SIDs may hold ANY right, SYSTEM present, inheritance removed, owner is SYSTEM/Administrators/TrustedInstaller
# (an owner can always rewrite the ACL, so a standard-user owner defeats a correct-looking ACL)
function Test-VdAclSafe($Entries,[bool]$Protected=$true,[string]$OwnerSid=''){
 if($null -eq $Entries -or @($Entries).Count -eq 0){return 'empty_acl'}
 foreach($e in @($Entries)){ if($AllowedAclSids -cnotcontains [string]$e.sid){return "unexpected_principal:$($e.sid)"} }
 $hasSys=$false; foreach($e in @($Entries)){ if([string]$e.sid -ceq $SidSystem){$hasSys=$true} }; if(-not $hasSys){return 'system_missing'}
 if(-not $Protected){return 'inheritance_not_removed'}
 if($OwnerSid -and ($AllowedAclSids -cnotcontains $OwnerSid)){return "unexpected_owner:$OwnerSid"}
 return $null
}
# PARENT chain (security review 2026-12-11): locking only the leaf is not enough when a parent below ProgramData/Program Files was created by a standard user (they own it, can grant themselves DELETE_CHILD, rename the leaf away and plant their own). Every ancestor strictly BELOW a safe root must be owned by SYSTEM/Administrators/TrustedInstaller and carry no write-class ACE for anyone else; a missing ancestor is created and locked by us.
$VdWriteMask=(0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)   # WriteData/AppendData/WriteEA/DeleteChild/WriteAttr/Delete/WriteDAC/WriteOwner/GenericAll/GenericWrite
function Get-VdParentChain([string]$Dir,$Roots=$null){   # ancestors of $Dir strictly below the nearest safe root, TOP-DOWN (never the root itself, never $Dir)
 if($null -eq $Roots){$Roots=Get-VdSafeRoots}; $chain=@(); $p=$Dir.TrimEnd('\'); 
 while($true){ $k=$p.LastIndexOf('\'); if($k -lt 3){break}; $p=$p.Substring(0,$k); $pp=$p+'\'; $isRoot=$false; foreach($r in @($Roots)){ if($pp -ieq (([string]$r).TrimEnd('\')+'\')){$isRoot=$true} }; if($isRoot){break}; $chain=,$p+$chain }   # string split on purpose: platform independent and testable
 return @($chain)
}
function Test-VdParentRows($Rows,[string]$OwnerSid){   # $Rows: @{sid; rights(int); type='Allow'|'Deny'}; returns $null if trusted, else a reason
 if($OwnerSid -and ($AllowedAclSids -cnotcontains $OwnerSid)){return "parent_unexpected_owner:$OwnerSid"}
 foreach($r in @($Rows)){ if([string]$r.type -ne 'Allow'){continue}; if($AllowedAclSids -cnotcontains [string]$r.sid){ if(([int64]$r.rights -band $VdWriteMask) -ne 0){return "parent_foreign_write_access:$($r.sid)"} } }
 return $null
}
function Assert-VdParentsTrusted([string]$Dir){
 foreach($a in @(Get-VdParentChain $Dir)){
  if(-not (Test-Path -LiteralPath $a)){ Set-VdLockedAcl $a; continue }                       # we create it, so we own and lock it
  $i=Get-Item -LiteralPath $a -Force; if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "reparse point in parent chain: $a"}
  $acl=Get-Acl -LiteralPath $a; $rows=@(); foreach($r in $acl.Access){ $rows+=@{sid=$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;rights=[int64]([int]$r.FileSystemRights);type="$($r.AccessControlType)"} }
  $bad=Test-VdParentRows $rows ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value); if($bad){throw "untrusted parent directory $a`: $bad (remove it as an administrator or fix its ACL, then run the installer again)"}
 }
}
function Get-VdSourceVersion([byte[]]$Bytes){ $m=[regex]::Match((New-Object System.Text.UTF8Encoding($false)).GetString($Bytes),'(?m)^\$AgentVersion\s*=\s*(\d{1,9})\s*$'); if($m.Success){return [int]$m.Groups[1].Value}; return -1 }
# never install an agent older than the highest version this machine ever ran (the Agent's own version floor) or than the one installed now
function Test-VdVersionAllowed([int]$SourceVersion,[int]$Floor,[int]$Installed){
 if($SourceVersion -lt 1){return 'source_has_no_version'}
 if($SourceVersion -lt $Floor){return 'below_version_floor'}
 if($Installed -gt 0 -and $SourceVersion -lt $Installed){return 'downgrade_refused'}
 return $null
}
function Get-VdTaskPlan([string]$Name,[string]$AgentPath,[string]$ConfigPath,[string]$LauncherPath){
 $ps='%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe'
 $common='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$LauncherPath+'"'   # R-12: the tasks run the stable Launcher, which runs the Agent as a child (crash-loop rollback without the Agent's help)
 return @(
  @{name=$Name;execute=$ps;arguments=($common+' -Mode run-once -AgentPath "'+$AgentPath+'" -ConfigPath "'+$ConfigPath+'"');trigger=@{kind='repeat';everyMinutes=1};principal=@{sid=$SidSystem;runLevel='Highest'};settings=@{multipleInstances='IgnoreNew';executionTimeLimitMinutes=10;startWhenAvailable=$true;allowOnBatteries=$true}},
  @{name=($Name+' Update');execute=$ps;arguments=($common+' -Mode update -AgentPath "'+$AgentPath+'" -ConfigPath "'+$ConfigPath+'"');trigger=@{kind='daily';at='03:30'};principal=@{sid=$SidSystem;runLevel='Highest'};settings=@{multipleInstances='IgnoreNew';executionTimeLimitMinutes=10;startWhenAvailable=$true;allowOnBatteries=$true}}
 )
}
function Get-VdInstallPlan([string]$InstallDir,[string]$DataDir,[string]$TaskName){
 $d=Get-VdDefaultDirs; if(-not $InstallDir){$InstallDir=$d.install}; if(-not $DataDir){$DataDir=$d.data}
 foreach($x in @($InstallDir,$DataDir)){ $p=Test-VdSafeInstallPath $x; if($p){ return @{ok=$false;reason="$p`:$x"} } }
 if($InstallDir.TrimEnd('\') -ieq $DataDir.TrimEnd('\')){return @{ok=$false;reason='install_and_data_must_differ'}}
 $agent=$InstallDir.TrimEnd('\')+'\VeloDesk-DeviceAgent.ps1'; $launcher=$InstallDir.TrimEnd('\')+'\VeloDesk-DeviceLauncher.ps1'; $cfg=$DataDir.TrimEnd('\')+'\agent.json'
 $acl=@{inheritance='removed';grants=@(@{sid=$SidSystem;rights='FullControl'},@{sid=$SidAdmins;rights='FullControl'})}
 return @{ok=$true;installDir=$InstallDir;dataDir=$DataDir;agentPath=$agent;launcherPath=$launcher;configPath=$cfg;acl=$acl;tasks=(Get-VdTaskPlan $TaskName $agent $cfg $launcher)}
}
if($MyInvocation.InvocationName -eq '.'){return}   # dot-sourced by the tests: functions only

# =========================== actions (Windows only; NOT verified on Windows) ===========================
function Test-IsAdminNow{ ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Get-Sha256HexOfBytes([byte[]]$B){ $h=[System.Security.Cryptography.SHA256]::Create(); try{ return ([BitConverter]::ToString($h.ComputeHash($B))).Replace('-','').ToLowerInvariant() } finally{$h.Dispose()} }
function Get-FileBytesOnce([string]$P){ [System.IO.File]::ReadAllBytes($P) }   # read ONCE: the bytes that are hashed are the bytes that are written (no check-then-use gap on a source file someone else may modify)
function Test-NoReparsePointInPath([string]$Path){   # a junction/symlink anywhere in the path could redirect the install to a place a user controls
 $p=$Path.TrimEnd('\'); while($p -and $p.Length -gt 3){ if(Test-Path -LiteralPath $p){ $i=Get-Item -LiteralPath $p -Force; if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){return $false} }; $p=Split-Path -Parent $p }; return $true
}
function Assert-VdTreeAcl([string]$Dir){   # the directory AND everything already inside it (children inherit from the protected root by design: only the ROOT must have inheritance removed)
 foreach($item in @(Get-Item -LiteralPath $Dir -Force)+@(Get-ChildItem -LiteralPath $Dir -Recurse -Force -ErrorAction Stop)){
  if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "reparse point inside $Dir`: $($item.FullName)"}
  $acl=Get-Acl -LiteralPath $item.FullName; $entries=@(); foreach($r in $acl.Access){ if($r.AccessControlType -eq 'Allow'){ $entries+=@{sid=$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value} } }
  $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  $isRoot=($item.FullName.TrimEnd('\') -ieq $Dir.TrimEnd('\')); $bad=Test-VdAclSafe $entries ([bool]($acl.AreAccessRulesProtected -or -not $isRoot)) $owner; if($bad){throw "ACL check failed on $($item.FullName)`: $bad"}
 }
}
function Set-VdLockedAcl([string]$Dir){
 if(-not (Test-NoReparsePointInPath $Dir)){throw "reparse point in the path of $Dir"}
 New-Item -ItemType Directory -Force -Path $Dir | Out-Null
 foreach($c in @(Get-ChildItem -LiteralPath $Dir -Recurse -Force -ErrorAction Stop)){ if(($c.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "reparse point inside $Dir`: $($c.FullName)"} }   # BEFORE any icacls /T could follow it
 & icacls.exe $Dir /setowner "*$SidAdmins" /T /C | Out-Null; if($LASTEXITCODE -ne 0){throw "icacls setowner failed on $Dir"}
 & icacls.exe $Dir /grant:r "*$($SidSystem):(OI)(CI)F" "*$($SidAdmins):(OI)(CI)F" | Out-Null; if($LASTEXITCODE -ne 0){throw "icacls grant failed on $Dir"}   # ROOT only: explicit grants FIRST, removing inheritance first leaves an empty DACL
 & icacls.exe $Dir /inheritance:r | Out-Null; if($LASTEXITCODE -ne 0){throw "icacls inheritance failed on $Dir"}
 foreach($c in @(Get-ChildItem -LiteralPath $Dir -Recurse -Force -ErrorAction Stop)){ & icacls.exe $c.FullName /reset /C | Out-Null; if($LASTEXITCODE -ne 0){throw "icacls reset failed on $($c.FullName)"} }   # every existing child: drop ALL explicit ACEs (empty DACLs, Users:Modify...) and inherit from the locked root
 foreach($r in @((Get-Acl -LiteralPath $Dir).Access)){ $sid=$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value; if($AllowedAclSids -cnotcontains $sid){ & icacls.exe $Dir /remove:g "*$sid" | Out-Null } }   # leftovers from a pre-existing directory root
 Assert-VdTreeAcl $Dir
}
function Register-VdDeleteAtReboot([string]$Path){   # R-13 fallback for a file that stays locked: the OS removes it at the next boot (needs administrator rights). Not a secure erase.
 try{ if(-not ('VdNative.Mv' -as [type])){ Add-Type -Namespace VdNative -Name Mv -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll",SetLastError=true,CharSet=System.Runtime.InteropServices.CharSet.Unicode)] public static extern bool MoveFileEx(string a,System.IntPtr b,int f);' }; return [VdNative.Mv]::MoveFileEx($Path,[System.IntPtr]::Zero,4) }catch{ return $false }
}
function Clear-SecretFile([string]$Path){
 if(-not (Test-Path -LiteralPath $Path)){return}
 $last=$null; for($i=0;$i -lt 5;$i++){   # a short-lived holder (scanner, backup agent) gets a few seconds to let go
  try{ if(-not (Test-Path -LiteralPath $Path)){return}; $len=(Get-Item -LiteralPath $Path).Length; $fs=[System.IO.File]::Open($Path,[System.IO.FileMode]::Open,[System.IO.FileAccess]::Write,[System.IO.FileShare]::None); try{ $z=New-Object byte[] ([int][Math]::Max($len,1)); $fs.Write($z,0,$z.Length); $fs.Flush() } finally{ $fs.Dispose() }; Remove-Item -LiteralPath $Path -Force; if(-not (Test-Path -LiteralPath $Path)){return} }catch{ $last=$_.Exception.Message }
  Start-Sleep -Seconds 1 }
 $sched=Register-VdDeleteAtReboot $Path
 throw ('the enrolment token file could not be removed (deletion at next boot '+$(if($sched){'scheduled'}else{'NOT scheduled'})+'); revoke the token and delete '+$Path+' once the handle is released'+$(if($last){" [$last]"}else{''}))
}
function Get-TokenPlain{
 $ss=$EnrollmentTokenSecure; if($null -eq $ss -and $PromptForToken){ $ss=Read-Host -AsSecureString -Prompt 'Enrolment token' }; if($null -eq $ss){return $null}
 $b=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss); try{ return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally{ [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}
$plan=Get-VdInstallPlan $InstallDir $DataDir $TaskName
if(-not $plan.ok){ Write-Output ("refused: "+$plan.reason); exit 1 }
if($Action -eq 'plan'){ $plan | ConvertTo-Json -Depth 8; exit 0 }
if(-not (Test-IsAdminNow)){ Write-Output 'refused: run from an elevated session'; exit 1 }
if($Action -eq 'uninstall'){
 foreach($t in @($TaskName,($TaskName+' Update'),($TaskName+' Enroll'))){ try{ Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction Stop }catch{} }
 if($RemoveData){ foreach($d in @($plan.installDir,$plan.dataDir)){ if(Test-Path -LiteralPath $d){ & icacls.exe $d /setowner "*$SidAdmins" /T /C | Out-Null; & icacls.exe $d /grant:r "*$($SidAdmins):(OI)(CI)F" | Out-Null; foreach($c in @(Get-ChildItem -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue)){ & icacls.exe $c.FullName /reset /C | Out-Null }; Remove-Item -LiteralPath $d -Recurse -Force } } }
 Write-Output 'uninstalled (the device key and the old Endpoint Agent are left untouched)'; exit 0
}
# ---- install ----
if(-not $AgentSource -or -not (Test-Path -LiteralPath $AgentSource)){Write-Output 'refused: -AgentSource missing'; exit 1}
if($ExpectedSha256 -cnotmatch '^[0-9a-f]{64}$'){Write-Output 'refused: -ExpectedSha256 (64 lowercase hex) is required'; exit 1}
if(-not $ConfigSource -or -not (Test-Path -LiteralPath $ConfigSource)){Write-Output 'refused: -ConfigSource missing'; exit 1}
if($ExpectedConfigSha256 -cnotmatch '^[0-9a-f]{64}$'){Write-Output 'refused: -ExpectedConfigSha256 (64 lowercase hex) is required: the config carries the pinned keys, it is the root of trust'; exit 1}
$agentBytes=Get-FileBytesOnce $AgentSource; if((Get-Sha256HexOfBytes $agentBytes) -cne $ExpectedSha256){Write-Output 'refused: agent hash does not match'; exit 1}
$cfgBytes=Get-FileBytesOnce $ConfigSource; if((Get-Sha256HexOfBytes $cfgBytes) -cne $ExpectedConfigSha256){Write-Output 'refused: config hash does not match'; exit 1}
$floor=0; $ff=$plan.dataDir.TrimEnd('\')+'\version-floor.txt'; if(Test-Path -LiteralPath $ff){ $l=[string](Get-Content -LiteralPath $ff -TotalCount 1); if($l -match '^\d{1,9}$'){$floor=[int]$l} }
$installed=0; if(Test-Path -LiteralPath $plan.agentPath){ $installed=Get-VdSourceVersion (Get-FileBytesOnce $plan.agentPath) }
$vp=Test-VdVersionAllowed (Get-VdSourceVersion $agentBytes) $floor $installed; if($vp){Write-Output "refused: $vp"; exit 1}
$launcherSrc=Join-Path $PSScriptRoot 'VeloDesk-DeviceLauncher.ps1'; if(-not (Test-Path -LiteralPath $launcherSrc)){Write-Output 'refused: VeloDesk-DeviceLauncher.ps1 must sit next to this installer'; exit 1}; $launcherBytes=Get-FileBytesOnce $launcherSrc; $launcherSha=Get-Sha256HexOfBytes $launcherBytes   # read once, like the agent
$preTasks=@(); foreach($n in @($TaskName,($TaskName+' Update'))){ if(Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue){$preTasks+=$n} }   # tasks of an earlier working install must survive a failed upgrade
$ps="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; $tokenFile=$plan.dataDir.TrimEnd('\')+'\enroll.token'; $bak=$plan.installDir.TrimEnd('\')+'\.install-backup'; $hadAgent=Test-Path -LiteralPath $plan.agentPath; $hadLauncher=Test-Path -LiteralPath $plan.launcherPath; $hadCfg=Test-Path -LiteralPath $plan.configPath
try{
 Assert-VdParentsTrusted $plan.installDir; Assert-VdParentsTrusted $plan.dataDir          # parents first: a leaf lock is worthless under a parent the user controls
 Set-VdLockedAcl $plan.installDir; Set-VdLockedAcl $plan.dataDir          # ACL first, files after: there is never a window where the files are writable by others
 New-Item -ItemType Directory -Force -Path $bak | Out-Null   # rollback copy of what is installed now (inside the locked directory)
 if($hadAgent){ Copy-Item -LiteralPath $plan.agentPath -Destination ($bak+'\agent.ps1') -Force }; if($hadLauncher){ Copy-Item -LiteralPath $plan.launcherPath -Destination ($bak+'\launcher.ps1') -Force }; if($hadCfg){ Copy-Item -LiteralPath $plan.configPath -Destination ($bak+'\agent.json') -Force }
 [System.IO.File]::WriteAllBytes($plan.agentPath,$agentBytes); if((Get-Sha256HexOfBytes ([System.IO.File]::ReadAllBytes($plan.agentPath))) -cne $ExpectedSha256){throw 'written agent hash differs'}
 [System.IO.File]::WriteAllBytes($plan.launcherPath,$launcherBytes); if((Get-Sha256HexOfBytes ([System.IO.File]::ReadAllBytes($plan.launcherPath))) -cne $launcherSha){throw 'written launcher hash differs'}
[System.IO.File]::WriteAllBytes($plan.configPath,$cfgBytes); if((Get-Sha256HexOfBytes ([System.IO.File]::ReadAllBytes($plan.configPath))) -cne $ExpectedConfigSha256){throw 'written config hash differs'}
 Assert-VdTreeAcl $plan.installDir; Assert-VdTreeAcl $plan.dataDir
 & $ps -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $plan.agentPath -Mode self-test -ConfigPath $plan.configPath | Out-Null; if($LASTEXITCODE -ne 0){throw 'agent self-test failed (config or pinned keys invalid)'}
 $plain=Get-TokenPlain
 if($plain){
  if($plain -cnotmatch '^[A-Za-z0-9_-]{43}$'){throw 'the enrolment token has an invalid format'}
  [System.IO.File]::WriteAllBytes($tokenFile,[System.Text.Encoding]::ASCII.GetBytes($plain)); $plain=$null; Assert-VdTreeAcl $plan.dataDir
  $a=New-ScheduledTaskAction -Execute $ps -Argument ("-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$($plan.agentPath)`" -Mode enroll -ConfigPath `"$($plan.configPath)`""+$(if($Tpm){' -Tpm'}else{''}))   # NO token in the arguments
  $p=New-ScheduledTaskPrincipal -UserId $SidSystem -RunLevel Highest; $tn=$TaskName+' Enroll'
  try{ Register-ScheduledTask -TaskName $tn -Action $a -Principal $p -Force | Out-Null; Start-ScheduledTask -TaskName $tn; $w=0; while((Get-ScheduledTask -TaskName $tn).State -eq 'Running' -and $w -lt 60){Start-Sleep -Seconds 1;$w++}; $info=Get-ScheduledTaskInfo -TaskName $tn; if($info.LastTaskResult -ne 0){throw "enrolment failed (task result $($info.LastTaskResult))"} } finally{ try{Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue}catch{}; Clear-SecretFile $tokenFile }
 }
 foreach($t in $plan.tasks){
  $a=New-ScheduledTaskAction -Execute $t.execute -Argument $t.arguments; $p=New-ScheduledTaskPrincipal -UserId $t.principal.sid -RunLevel Highest
  $trg=if($t.trigger.kind -eq 'repeat'){ New-ScheduledTaskTrigger -Once -At ([DateTime]::Now.AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes $t.trigger.everyMinutes) -RepetitionDuration (New-TimeSpan -Days 3650) } else { New-ScheduledTaskTrigger -Daily -At $t.trigger.at }
  $s=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes $t.settings.executionTimeLimitMinutes) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask -TaskName $t.name -Action $a -Trigger $trg -Principal $p -Settings $s -Force | Out-Null
 }
 Remove-Item -LiteralPath $bak -Recurse -Force -ErrorAction SilentlyContinue
 Write-Output 'installed'; exit 0
}catch{
 $msg=$_.Exception.Message
 foreach($t in @($TaskName,($TaskName+' Update'),($TaskName+' Enroll'))){ if($preTasks -contains $t){continue}; try{Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue}catch{} }   # only what THIS run created
 try{ Clear-SecretFile $tokenFile }catch{ $msg+=' | WARNING: the enrolment token file may still exist: '+$tokenFile }
 try{   # roll back to what was installed before (or remove what this run created)
  if($hadAgent -and (Test-Path -LiteralPath ($bak+'\agent.ps1'))){ Copy-Item -LiteralPath ($bak+'\agent.ps1') -Destination $plan.agentPath -Force } elseif(-not $hadAgent){ Remove-Item -LiteralPath $plan.agentPath -Force -ErrorAction SilentlyContinue }
  if($hadLauncher -and (Test-Path -LiteralPath ($bak+'\launcher.ps1'))){ Copy-Item -LiteralPath ($bak+'\launcher.ps1') -Destination $plan.launcherPath -Force } elseif(-not $hadLauncher){ Remove-Item -LiteralPath $plan.launcherPath -Force -ErrorAction SilentlyContinue }
  if($hadCfg -and (Test-Path -LiteralPath ($bak+'\agent.json'))){ Copy-Item -LiteralPath ($bak+'\agent.json') -Destination $plan.configPath -Force } elseif(-not $hadCfg){ Remove-Item -LiteralPath $plan.configPath -Force -ErrorAction SilentlyContinue }
  Remove-Item -LiteralPath $bak -Recurse -Force -ErrorAction SilentlyContinue
 }catch{ $msg+=' | WARNING: rollback incomplete' }
 Write-Output ("install failed: "+$msg); exit 1
}
