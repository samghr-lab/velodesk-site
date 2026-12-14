<#
 VeloDesk Enterprise read-only probes (Windows PowerShell 5.1). Plain ASCII, no dynamic code evaluation, nothing is changed on the machine.
 STATUS: CLASSIFIED / SIMULATED. Written without Windows; not yet run on a real Windows device.
 Contract: fact names and types = lib/business/probe-contract.mjs (a test keeps both in step). A value that cannot be measured is OMITTED, never guessed.
 Dot-source this file; it defines functions only.
#>
function Get-VdeServiceWord([string]$Name){
 $s=Get-Service -Name $Name -ErrorAction SilentlyContinue; if(-not $s){return $null}
 $m=Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $Name + "'") -ErrorAction SilentlyContinue
 if($m -and $m.StartMode -eq 'Disabled'){return 'disabled'}
 if($s.Status -eq 'Running'){return 'running'}; if($s.Status -eq 'Stopped'){return 'stopped'}; return $null
}
function Get-VdeApipa{
 $up=@(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object{$_.Status -eq 'Up'}); if($up.Count -eq 0){return $null}
 $ips=@(); foreach($a in $up){ $ips+=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object{$_.AddressState -eq 'Preferred'}) }
 if($ips.Count -eq 0){return $null}
 $good=@($ips | Where-Object{$_.IPAddress -notlike '169.254.*'}); return [bool]($good.Count -eq 0)
}
function Test-VdeTcp([string]$Address,[int]$Port){
 $c=New-Object System.Net.Sockets.TcpClient
 try{ $t=$c.ConnectAsync($Address,$Port); if(-not $t.Wait(3000)){return $false}; return [bool]$c.Connected }catch{ return $false }finally{ $c.Close() }
}
function Get-VdeNameFail{
 if(-not (Test-VdeTcp '1.1.1.1' 443)){return $false}
 $ok=0; foreach($n in @('www.msftconnecttest.com','www.cloudflare.com')){ try{ if(@([System.Net.Dns]::GetHostAddresses($n)).Count -gt 0){$ok++} }catch{} }
 return [bool]($ok -eq 0)
}
function Get-VdeUserHives{ @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object{$_.PSChildName -match '^S-1-(5-21|12-1)-[0-9-]+$'} | ForEach-Object{$_.PSChildName}) }
function Get-VdeProxyManual{
 $sids=@(Get-VdeUserHives); if($sids.Count -eq 0){return $null}
 foreach($sid in $sids){ $v=Get-ItemProperty -Path ('Registry::HKEY_USERS\' + $sid + '\Software\Microsoft\Windows\CurrentVersion\Internet Settings') -ErrorAction SilentlyContinue; if($v -and $v.ProxyEnable -eq 1){return $true} }
 return $false
}
function Get-VdeHostsPath{ Join-Path $env:windir 'System32\drivers\etc\hosts' }
function Get-VdeHostsExtra{
 $lines=Get-Content -LiteralPath (Get-VdeHostsPath) -ErrorAction Stop
 @($lines | ForEach-Object{ ($_ -replace '#.*$','').Trim() } | Where-Object{ $_ -and $_ -notmatch '^(127\.0\.0\.1|::1)\s+localhost\s*$' })
}
function Get-VdeSpoolerFacts{
 $f=@{}; $w=Get-VdeServiceWord 'Spooler'; if($null -eq $w){return $f}
 $f['spooler']=$(if($w -eq 'running'){'running'}else{'stopped'})
 $svc=Get-CimInstance -ClassName Win32_Service -Filter "Name='Spooler'" -ErrorAction SilentlyContinue
 if($svc){ $f['spooler_start_type']=$(switch($svc.StartMode){'Auto'{'automatic'}'Disabled'{'disabled'}default{'manual'}}) }
 $os=Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
 $shared=@(Get-CimInstance -ClassName Win32_Printer -ErrorAction SilentlyContinue | Where-Object{$_.Shared}).Count
 if($os){ $f['scope']=$(if($os.ProductType -ne 1 -or $shared -gt 0){'server'}else{'device'}) }
 if($w -eq 'running'){ $f['queue_jobs']=[int]@(Get-CimInstance -ClassName Win32_PrintJob -ErrorAction SilentlyContinue).Count }
 return $f
}
function Get-VdeStuckJobs{
 $limit=(Get-Date).AddMinutes(-10)
 @(Get-CimInstance -ClassName Win32_PrintJob -ErrorAction Stop | Where-Object{ ([string]$_.JobStatus -match 'Error|Blocked') -or ($_.TimeSubmitted -and $_.TimeSubmitted -lt $limit) })
}
function Get-VdeDiskPercent{
 $d=Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='" + $env:SystemDrive + "'") -ErrorAction Stop
 if(-not $d -or -not $d.Size){return $null}; return [int][Math]::Floor(100.0 * $d.FreeSpace / $d.Size)
}
function Get-VdeSmart{
 $disks=@(Get-PhysicalDisk -ErrorAction Stop); if($disks.Count -eq 0){return $null}
 if(@($disks | Where-Object{ [string]$_.HealthStatus -ne 'Healthy' }).Count -gt 0){return 'bad'}
 $p=@(Get-CimInstance -Namespace 'root\wmi' -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction SilentlyContinue)
 if(@($p | Where-Object{$_.PredictFailure}).Count -gt 0){return 'bad'}; return 'ok'
}
function Test-VdePendingReboot{
 if(Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'){return $true}
 if(Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'){return $true}
 $s=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
 return [bool]($s -and $s.PendingFileRenameOperations)
}
function Get-VdeClockOffsetSeconds{
 $out=& w32tm.exe /stripchart /computer:time.windows.com /samples:1 /dataonly 2>&1
 foreach($l in @($out)){ if([string]$l -match ',\s*([+-]?\d+(\.\d+)?)s\s*$'){ return [Math]::Abs([double]::Parse($Matches[1],[System.Globalization.CultureInfo]::InvariantCulture)) } }
 return $null
}
function Get-VdeTeamViewerId{
 foreach($k in @('HKLM:\SOFTWARE\TeamViewer','HKLM:\SOFTWARE\WOW6432Node\TeamViewer')){ $v=Get-ItemProperty -LiteralPath $k -Name ClientID -ErrorAction SilentlyContinue; if($v -and ([string]$v.ClientID) -match '^\d{6,12}$'){return [string]$v.ClientID} }
 return $null
}
# $Options: @{ tunTrustServiceName = '<name set by the company>' }. The middleware service name is never guessed.
function Get-VdeProbeFacts([string[]]$Ids,$Options){
 $f=@{}
 foreach($id in @($Ids)){
  try{
   switch($id){
    'ip_apipa'{ $v=Get-VdeApipa; if($null -ne $v){$f['ip_apipa']=$v} }
    'dhcp_client'{ $v=Get-VdeServiceWord 'Dhcp'; if($v){$f['dhcp_client']=$v} }
    'name_resolution'{ $f['ip_ok_name_fail']=Get-VdeNameFail }
    'wlan_service'{ $v=Get-VdeServiceWord 'WlanSvc'; if($v){$f['wlan_service']=$v} }
    'proxy_manual'{ $v=Get-VdeProxyManual; if($null -ne $v){$f['proxy_manual']=$v} }
    'hosts_polluted'{ $f['hosts_polluted']=[bool](@(Get-VdeHostsExtra).Count -gt 0) }
    'spooler_status'{ $s=Get-VdeSpoolerFacts; foreach($k in $s.Keys){$f[$k]=$s[$k]} }
    'stuck_job'{ $f['one_stuck_job']=[bool](@(Get-VdeStuckJobs).Count -eq 1) }
    'outlook_work_offline'{ }  # not reliably readable from the SYSTEM account: omitted on purpose
    'outlook_process'{ if(@(Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue).Count -eq 0){$f['stuck_outlook_process']=$false} }  # a running process may or may not be stuck: unknown
    'onedrive_status'{ $f['sync_client_running']=[bool](@(Get-Process -Name OneDrive -ErrorAction SilentlyContinue).Count -gt 0) }
    'disk_free'{ $v=Get-VdeDiskPercent; if($null -ne $v){$f['disk_free_percent']=$v; $f['disk_full']=[bool]($v -lt 10)} }
    'smart_health'{ $v=Get-VdeSmart; if($v){$f['smart']=$v} }
    'pending_reboot'{ $f['pending_reboot']=[bool](Test-VdePendingReboot); $os=Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop; $f['uptime_days_high']=[bool](((Get-Date)-$os.LastBootUpTime).TotalDays -gt 14) }
    'clock_skew'{ $v=Get-VdeClockOffsetSeconds; if($null -ne $v){$f['clock_skew']=[bool]($v -gt 60); $f['clock_skew_over_policy']=[bool]($v -gt 300)} }
    'wu_service'{ $bad=$false; foreach($n in @('wuauserv','bits')){ $s=Get-Service -Name $n -ErrorAction Stop; if([string]$s.Status -match 'Pending'){$bad=$true}; if((Get-VdeServiceWord $n) -eq 'disabled'){$bad=$true} }; $f['wu_services_stuck']=$bad }
    'tuntrust_middleware'{ $n=[string]$Options.tunTrustServiceName; if($n){ $v=Get-VdeServiceWord $n; if($v){$f['tuntrust_middleware_down']=[bool]($v -ne 'running')} } }
    'teamviewer_client_id'{ $v=Get-VdeTeamViewerId; if($v){$f['teamviewer_client_id']=$v} }
   }
  }catch{ }   # unmeasured stays unmeasured
 }
 return $f
}
