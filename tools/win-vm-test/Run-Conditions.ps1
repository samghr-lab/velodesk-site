<#
 Real-condition matrix for the enterprise playbooks (Windows PowerShell 5.1, hosted runner or lab VM). TEST ONLY, throwaway machine: it changes a machine policy key and stops/starts the Spooler service, then restores both.
 It RECORDS what Windows really does; it never reports a condition as passed that it did not observe. Output: <Evidence>\conditions.json
 Conditions: C1 environment facts | C2 plan of all 16 playbooks, default policy | C3 same under a machine-policy ExecutionPolicy=AllSigned (what a domain GPO does; -ExecutionPolicy Bypass on the command line must NOT win)
             C4 plan inside ConstrainedLanguage | C5 plan as a NON-admin local user | C6 fault injection: stop Spooler, run the spooler_device playbook (-Apply -AllowUnsigned, lab only), measure.
 NOT covered (needs a real domain): a domain GPO pushed by a Domain Controller, AppLocker/WDAC rules, a proxy, no-internet. Their local-policy approximations here are not the same thing.
#>
param([Parameter(Mandatory=$true)][string]$Evidence)
$ErrorActionPreference='Continue'
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$root=(Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$pb=Join-Path $root 'agent\enterprise\VeloDesk-Playbooks.ps1'
$ids=@('dns','apipa_dhcp','proxy_hosts_autoip','wlan_vpn','spooler_device','print_stuck_job','outlook_offline_outbox','outlook_creds_ost','onedrive_sync','teams_cache','teams_audio_mic','time_sync','tuntrust','wu_reset','disk_smart','startup_pending_reboot')
$out=[ordered]@{}
function Run-Plans([string]$Prefix,[string[]]$Args2){
 $res=@{}
 foreach($id in $ids){
  $cmd='. "' + $pb + '"; (Invoke-VdPlaybook -Id ' + $id + ') | ConvertTo-Json -Compress -Depth 4'
  $o=& powershell.exe -NoProfile @Args2 -Command $cmd 2>&1 | Out-String
  $res[$id]=@{ exit=$LASTEXITCODE; text=$o.Trim().Substring(0,[Math]::Min(400,$o.Trim().Length)) }
 }
 return $res
}
$out.C1=@{ psVersion=$PSVersionTable.PSVersion.ToString(); languageMode=[string]$ExecutionContext.SessionState.LanguageMode; admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); os=(Get-CimInstance Win32_OperatingSystem).Caption; executionPolicy=(Get-ExecutionPolicy -List | Out-String).Trim() }
$out.C2=Run-Plans 'C2' @('-ExecutionPolicy','Bypass')
# C3: machine policy AllSigned, written where a GPO writes it
$key='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'; $had=Test-Path $key
try{
 New-Item -Path $key -Force | Out-Null; Set-ItemProperty -Path $key -Name EnableScripts -Value 1 -Type DWord; Set-ItemProperty -Path $key -Name ExecutionPolicy -Value 'AllSigned' -Type String
 $out.C3=@{ effectiveMachinePolicy=[string](Get-ExecutionPolicy -Scope MachinePolicy); plans=(Run-Plans 'C3' @('-ExecutionPolicy','Bypass')) }
}finally{ if($had){ Remove-ItemProperty -Path $key -Name ExecutionPolicy,EnableScripts -ErrorAction SilentlyContinue } else { Remove-Item -Path $key -Recurse -Force -ErrorAction SilentlyContinue } }
# C4: ConstrainedLanguage
$c4=@{}
foreach($id in $ids){ $cmd='$ExecutionContext.SessionState.LanguageMode=''ConstrainedLanguage''; . "' + $pb + '"; (Invoke-VdPlaybook -Id ' + $id + ') | ConvertTo-Json -Compress -Depth 4'; $o=& powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $cmd 2>&1 | Out-String; $c4[$id]=@{ exit=$LASTEXITCODE; text=$o.Trim().Substring(0,[Math]::Min(400,$o.Trim().Length)) } }
$out.C4=$c4
# C5: non-admin local user (throwaway password, user removed afterwards)
$u='vdtest'+(Get-Random -Maximum 99999); $pw=([Guid]::NewGuid().ToString('N')+'Aa1!'); $c5=@{}
try{
 net user $u $pw /add | Out-Null
 $sec=ConvertTo-SecureString $pw -AsPlainText -Force; $cred=New-Object System.Management.Automation.PSCredential($u,$sec)
 $tmp=Join-Path $env:RUNNER_TEMP 'c5.txt'; if(-not $env:RUNNER_TEMP){ $tmp=Join-Path $env:TEMP 'c5.txt' }
 $p=Start-Process powershell.exe -Credential $cred -WorkingDirectory $env:SystemRoot -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-Command','. "' + $pb + '"; (Invoke-VdPlaybook -Id spooler_device) | ConvertTo-Json -Compress -Depth 4 | Out-File -Encoding ascii ''' + $tmp + '''') -Wait -PassThru -WindowStyle Hidden
 $c5=@{ exit=$p.ExitCode; text=$(if(Test-Path $tmp){ (Get-Content -Raw $tmp) } else { 'no output (the user could not read the repository or run it)' }) }
}catch{ $c5=@{ error=$_.Exception.Message } } finally { net user $u /delete 2>&1 | Out-Null }
$out.C5=$c5
# C6: fault injection on the Spooler
$c6=@{}
try{
 Set-Service Spooler -StartupType Manual -ErrorAction SilentlyContinue; Stop-Service Spooler -Force -ErrorAction Stop; $c6.before=(Get-Service Spooler).Status.ToString()
 . $pb; $r=Invoke-VdPlaybook -Id spooler_device -Apply -AllowUnsigned; $c6.result=($r | ConvertTo-Json -Compress -Depth 4); $c6.after=(Get-Service Spooler).Status.ToString()
}catch{ $c6.error=$_.Exception.Message } finally { Start-Service Spooler -ErrorAction SilentlyContinue }
$out.C6=$c6
($out | ConvertTo-Json -Depth 8) | Out-File -Encoding utf8 (Join-Path $Evidence 'conditions.json')
Write-Output ($out | ConvertTo-Json -Depth 3)
