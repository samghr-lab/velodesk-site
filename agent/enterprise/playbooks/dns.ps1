# dns: clear the resolver cache. Nothing to restore.
@{ scope='device'; restorePoint=$false; summary='flush the DNS resolver cache'
 preconditions={ param($p) if(-not (Get-VdeNameFail)){'names_resolve_or_no_ip_connectivity'} }
 snapshot={ param($p) @{} }
 apply={ param($p,$s) Clear-DnsClientCache -ErrorAction Stop }
 verify={ param($p,$s) -not (Get-VdeNameFail) }
 rollback=$null }
