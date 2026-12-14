# apipa_dhcp: renew the lease of the adapters that hold a 169.254 address. Static adapters are never touched.
@{ scope='device'; restorePoint=$false; summary='enable DHCP client if stopped, then renew the lease on self-assigned adapters'
 preconditions={ param($p)
  if((Get-VdeApipa) -ne $true){'no_self_assigned_address'}
  elseif(@(Get-NetAdapter -Physical | Where-Object{$_.Status -eq 'Up'} | Where-Object{ (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).Dhcp -eq 'Enabled' }).Count -eq 0){'static_address_adapter'} }
 snapshot={ param($p) @{ dhcpService=(Get-VdeServiceWord 'Dhcp') } }
 apply={ param($p,$s)
  if($s.dhcpService -ne 'running'){ Set-Service -Name Dhcp -StartupType Automatic -ErrorAction Stop; Start-Service -Name Dhcp -ErrorAction Stop }
  & ipconfig.exe /release | Out-Null; & ipconfig.exe /renew | Out-Null }
 verify={ param($p,$s) Start-Sleep -Seconds 5; $v=Get-VdeApipa; if($null -eq $v){$null}else{ -not $v } }
 rollback={ param($p,$s) & ipconfig.exe /renew | Out-Null } }
