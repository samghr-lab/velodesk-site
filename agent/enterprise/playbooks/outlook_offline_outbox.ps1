# outlook_offline_outbox: close a HUNG Outlook so the employee can reopen it (and turn Work Offline off by hand: it is not safely changeable from outside).
# Nothing in the Outbox is ever deleted.
@{ scope='device'; restorePoint=$false; summary='stop an Outlook process that does not respond; no message is deleted'
 preconditions={ param($p) if(@(Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue).Count -eq 0){'outlook_not_running'}; if($p.draftsSaved -ne $true){'confirm_drafts_saved'}; if($p.hung -ne $true -and @(Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue | Where-Object{-not $_.Responding}).Count -eq 0){'outlook_is_responding'} }
 snapshot={ param($p) @{ ids=@(Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue | ForEach-Object{$_.Id}) } }
 apply={ param($p,$s) foreach($i in $s.ids){ Stop-Process -Id $i -Force -ErrorAction Stop } }
 verify={ param($p,$s) if(@(Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue | Where-Object{ $s.ids -contains $_.Id }).Count -gt 0){$false}else{$null} }   # sending a test message is the proof
 rollback=$null }
