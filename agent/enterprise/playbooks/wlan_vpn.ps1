# wlan_vpn: start the WLAN AutoConfig service (Params.target='wlan') or restart a named VPN client service (Params.target='vpn', Params.serviceName).
@{ scope='device'; restorePoint=$false; summary='start the WLAN service, or restart the company VPN client service'
 preconditions={ param($p)
  if($p.target -eq 'wlan'){ if((Get-VdeServiceWord 'WlanSvc') -eq 'running'){'wlan_service_already_running'} }
  elseif($p.target -eq 'vpn'){ if([string]$p.serviceName -notmatch '^[A-Za-z0-9_.$-]{1,80}$' -or -not (Get-Service -Name $p.serviceName -ErrorAction SilentlyContinue)){'vpn_service_name_required'}; if($p.notRemoteSession -ne $true){'confirm_not_on_remote_session'} }
  else {'target_required'} }
 snapshot={ param($p) $n=$(if($p.target -eq 'wlan'){'WlanSvc'}else{$p.serviceName}); $c=Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $n + "'"); @{ name=$n; startMode=[string]$c.StartMode; state=[string]$c.State } }
 apply={ param($p,$s)
  if($p.target -eq 'wlan'){ Set-Service -Name $s.name -StartupType Automatic -ErrorAction Stop; Start-Service -Name $s.name -ErrorAction Stop } else { Restart-Service -Name $s.name -ErrorAction Stop } }
 verify={ param($p,$s) Start-Sleep -Seconds 3; [bool]((Get-Service -Name $s.name).Status -eq 'Running') }
 rollback={ param($p,$s) if($s.state -ne 'Running'){ Stop-Service -Name $s.name -ErrorAction SilentlyContinue }; if($s.startMode -eq 'Disabled'){ Set-Service -Name $s.name -StartupType Disabled } } }
