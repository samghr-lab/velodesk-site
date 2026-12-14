# onedrive_sync: restart the client (Params.action='resume') or reset it (Params.action='reset' with Params.confirmReset=$true). Run in the employee's own session. Local files are not deleted.
@{ scope='device'; restorePoint=$false; summary='restart OneDrive, or reset its sync state after explicit confirmation'
 preconditions={ param($p)
  if([Environment]::UserName -eq 'SYSTEM'){'run_in_employee_session'}
  if(@('resume','reset') -cnotcontains [string]$p.action){'action_required'}
  if($p.action -eq 'reset' -and ($p.confirmReset -ne $true -or $p.localChangesSafe -ne $true)){'confirm_reset_and_local_changes'}
  if(-not (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'Microsoft\OneDrive\OneDrive.exe'))){'onedrive_not_found'} }
 snapshot={ param($p) @{ exe=(Join-Path $env:LOCALAPPDATA 'Microsoft\OneDrive\OneDrive.exe') } }
 apply={ param($p,$s)
  if($p.action -eq 'reset'){ Start-Process -FilePath $s.exe -ArgumentList '/reset' -Wait -ErrorAction Stop; Start-Sleep -Seconds 10 } else { Get-Process -Name OneDrive -ErrorAction SilentlyContinue | Stop-Process -Force }
  if(@(Get-Process -Name OneDrive -ErrorAction SilentlyContinue).Count -eq 0){ Start-Process -FilePath $s.exe -ErrorAction Stop } }
 verify={ param($p,$s) Start-Sleep -Seconds 5; if(@(Get-Process -Name OneDrive -ErrorAction SilentlyContinue).Count -eq 0){$false}else{$null} }   # a test file reaching the web is the proof
 rollback={ param($p,$s) if(@(Get-Process -Name OneDrive -ErrorAction SilentlyContinue).Count -eq 0){ Start-Process -FilePath $s.exe } } }
