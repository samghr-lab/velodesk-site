# startup_pending_reboot: a restart with a warning, only after the employee agreed. It never disables a startup entry by itself.
@{ scope='device'; restorePoint=$false; summary='restart the device in 5 minutes (cancel with shutdown /a)'
 preconditions={ param($p) if(-not (Test-VdePendingReboot)){'no_pending_reboot'}; if($p.workSaved -ne $true -or $p.employeeAgreed -ne $true){'confirm_saved_and_agreed'} }
 snapshot={ param($p) @{ lastBoot=(Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToString('o') } }
 apply={ param($p,$s) & shutdown.exe /r /t 300 /c 'VeloDesk: restart agreed with support'; if($LASTEXITCODE -ne 0){throw 'shutdown_refused'} }
 verify={ param($p,$s) $null }   # proven only after the restart
 rollback={ param($p,$s) & shutdown.exe /a | Out-Null } }
