# proxy_hosts_autoip: Params.target = 'proxy' | 'hosts'. The previous value is recorded and restored if the site still does not open. Params.testUrl is required (the blocked site).
@{ scope='device'; restorePoint=$false; summary='turn off a manual proxy, or remove extra hosts lines, keeping a backup'
 preconditions={ param($p)
  if(@('proxy','hosts') -cnotcontains [string]$p.target){'target_required'}
  if([string]$p.testUrl -notmatch '^https?://'){'test_url_required'}
  if($p.policyImposed -ne $false){'confirm_not_imposed_by_policy'} }
 snapshot={ param($p)
  if($p.target -eq 'proxy'){ @{ proxies=@(foreach($sid in @(Get-VdeUserHives)){ $k='Registry::HKEY_USERS\' + $sid + '\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; $v=Get-ItemProperty -Path $k -ErrorAction SilentlyContinue; if($v -and $v.ProxyEnable -eq 1){ @{ key=$k; server=[string]$v.ProxyServer } } }) } }
  else { @{ backup=((Get-VdeHostsPath) + '.velodesk-' + (Get-Date -Format 'yyyyMMddHHmmss') + '.bak') } } }
 apply={ param($p,$s)
  if($p.target -eq 'proxy'){ foreach($x in $s.proxies){ Set-ItemProperty -Path $x.key -Name ProxyEnable -Value 0 -ErrorAction Stop } }
  else { Copy-Item -LiteralPath (Get-VdeHostsPath) -Destination $s.backup -ErrorAction Stop
   $keep=@(Get-Content -LiteralPath (Get-VdeHostsPath) | Where-Object{ $t=($_ -replace '#.*$','').Trim(); (-not $t) -or ($t -match '^(127\.0\.0\.1|::1)\s+localhost\s*$') })
   Set-Content -LiteralPath (Get-VdeHostsPath) -Value $keep -Encoding ASCII -ErrorAction Stop } }
 verify={ param($p,$s) try{ $r=Invoke-WebRequest -Uri $p.testUrl -UseBasicParsing -TimeoutSec 8 -ErrorAction Stop; [bool]($r.StatusCode -lt 400) }catch{ $false } }
 rollback={ param($p,$s)
  if($p.target -eq 'proxy'){ foreach($x in $s.proxies){ Set-ItemProperty -Path $x.key -Name ProxyEnable -Value 1 } }
  else { Copy-Item -LiteralPath $s.backup -Destination (Get-VdeHostsPath) -Force } } }
