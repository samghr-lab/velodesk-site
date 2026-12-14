# outlook_creds_ost: rename ONE OST file so Outlook rebuilds it from the server. PST files, WAM / AAD broker folders and token caches are NEVER touched.
# Stored Office credentials are removed by the employee in Credential Manager (not from here).
@{ scope='device'; restorePoint=$false; summary='rename the OST so it is rebuilt from the server (old file kept)'
 preconditions={ param($p)
  if([string]$p.ostPath -notmatch '\\Microsoft\\Outlook\\[^\\]+\.ost$' -or -not (Test-Path -LiteralPath $p.ostPath)){'ost_path_required'}
  if($p.mailboxCompleteOnServer -ne $true){'confirm_mailbox_complete_on_server'}
  if($p.localArchivesBackedUp -ne $true){'confirm_local_archives_backed_up'}
  if(@(Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue).Count -gt 0){'close_outlook_first'} }
 snapshot={ param($p) @{ path=[string]$p.ostPath; kept=([string]$p.ostPath + '.velodesk-' + (Get-Date -Format 'yyyyMMddHHmmss') + '.old') } }
 apply={ param($p,$s) Rename-Item -LiteralPath $s.path -NewName (Split-Path -Leaf $s.kept) -ErrorAction Stop }
 verify={ param($p,$s) if(-not (Test-Path -LiteralPath $s.kept)){$false}else{$null} }   # the client opening and sending is the proof
 rollback={ param($p,$s) if(-not (Test-Path -LiteralPath $s.path)){ Rename-Item -LiteralPath $s.kept -NewName (Split-Path -Leaf $s.path) } } }
