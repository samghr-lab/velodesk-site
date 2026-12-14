# teams_cache: rename (not delete) the Teams cache folder of the signed-in user. Params.notInMeeting must be true.
@{ scope='device'; restorePoint=$false; summary='close Teams and set its cache aside'
 preconditions={ param($p)
  if([Environment]::UserName -eq 'SYSTEM'){'run_in_employee_session'}
  if($p.notInMeeting -ne $true){'confirm_not_in_meeting'}
  if(-not (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams'))){'teams_cache_not_found'} }
 snapshot={ param($p) $d=Join-Path $env:LOCALAPPDATA 'Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams'; @{ path=$d; kept=($d + '.velodesk-' + (Get-Date -Format 'yyyyMMddHHmmss')) } }
 apply={ param($p,$s) Get-Process -Name ms-teams -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Seconds 2; Rename-Item -LiteralPath $s.path -NewName (Split-Path -Leaf $s.kept) -ErrorAction Stop }
 verify={ param($p,$s) if(-not (Test-Path -LiteralPath $s.kept)){$false}else{$null} }   # sign-in and a test call are the proof
 rollback={ param($p,$s) if(-not (Test-Path -LiteralPath $s.path)){ Rename-Item -LiteralPath $s.kept -NewName (Split-Path -Leaf $s.path) } } }
