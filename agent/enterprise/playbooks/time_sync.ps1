# time_sync: resynchronise with the configured source; the source is not changed.
@{ scope='device'; restorePoint=$false; summary='start the time service and resynchronise'
 preconditions={ param($p) $o=Get-VdeClockOffsetSeconds; if($null -eq $o){'time_source_not_reachable'}elseif($o -le 60){'clock_within_limit'} }
 snapshot={ param($p) @{ offset=(Get-VdeClockOffsetSeconds); service=(Get-VdeServiceWord 'W32Time') } }
 apply={ param($p,$s) if($s.service -ne 'running'){ Start-Service -Name W32Time -ErrorAction Stop }; & w32tm.exe /resync /force | Out-Null; if($LASTEXITCODE -ne 0){throw 'resync_failed'} }
 verify={ param($p,$s) Start-Sleep -Seconds 3; $o=Get-VdeClockOffsetSeconds; if($null -eq $o){$null}else{[bool]($o -le 60)} }
 rollback={ param($p,$s) if($s.service -eq 'stopped'){ Stop-Service -Name W32Time -ErrorAction SilentlyContinue } } }
