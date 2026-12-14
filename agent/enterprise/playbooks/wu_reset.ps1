# wu_reset: restore point, stop the update services, rename SoftwareDistribution (kept), start the services.
@{ scope='device'; restorePoint=$true; summary='reset the Windows Update download store (old folder kept)'
 preconditions={ param($p)
  if((Get-VdeDiskPercent) -lt 10){'not_enough_free_space'}
  if(Test-VdePendingReboot){'restart_first'}
  if(Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'){ if($p.updatesNotBlockedByPolicy -ne $true){'confirm_updates_not_blocked_by_policy'} } }
 snapshot={ param($p) $d=Join-Path $env:windir 'SoftwareDistribution'; @{ path=$d; kept=($d + '.velodesk-' + (Get-Date -Format 'yyyyMMddHHmmss')) } }
 apply={ param($p,$s) Stop-Service -Name wuauserv,bits -Force -ErrorAction Stop; Rename-Item -LiteralPath $s.path -NewName (Split-Path -Leaf $s.kept) -ErrorAction Stop; Start-Service -Name bits,wuauserv -ErrorAction Stop }
 verify={ param($p,$s) if((Get-Service wuauserv).Status -ne 'Running'){$false}else{$null} }   # the update finishing is the proof
 rollback={ param($p,$s) Stop-Service -Name wuauserv,bits -Force -ErrorAction SilentlyContinue; if(Test-Path -LiteralPath $s.kept){ if(Test-Path -LiteralPath $s.path){ Rename-Item -LiteralPath $s.path -NewName ((Split-Path -Leaf $s.kept) + '.new') }; Rename-Item -LiteralPath $s.kept -NewName (Split-Path -Leaf $s.path) }; Start-Service -Name bits,wuauserv } }
