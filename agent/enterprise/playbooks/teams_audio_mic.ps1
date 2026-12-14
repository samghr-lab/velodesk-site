# teams_audio_mic: allow the microphone for desktop apps of the signed-in user. The default device and the app device are chosen by the employee in Settings and in Teams
# (no supported command sets the default audio device).
@{ scope='device'; restorePoint=$false; summary='allow microphone access for desktop apps'
 preconditions={ param($p)
  if([Environment]::UserName -eq 'SYSTEM'){'run_in_employee_session'}
  $m=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone' -ErrorAction SilentlyContinue; if($m -and $m.Value -eq 'Deny'){'blocked_by_machine_policy'}
  $u=Get-ItemProperty -LiteralPath 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone' -ErrorAction SilentlyContinue; if(-not $u -or $u.Value -ne 'Deny'){'microphone_not_blocked'} }
 snapshot={ param($p) @{ key='HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone'; value='Deny' } }
 apply={ param($p,$s) Set-ItemProperty -LiteralPath $s.key -Name Value -Value 'Allow' -ErrorAction Stop }
 verify={ param($p,$s) if((Get-ItemProperty -LiteralPath $s.key).Value -ne 'Allow'){$false}else{$null} }   # the other side hearing the employee is the proof
 rollback={ param($p,$s) Set-ItemProperty -LiteralPath $s.key -Name Value -Value $s.value } }
