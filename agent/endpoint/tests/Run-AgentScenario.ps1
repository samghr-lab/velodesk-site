<# Runs the REAL main flow of VeloDesk-EndpointAgent.ps1 against a simulated Windows machine (agent/endpoint/tests/windows-card.json) for one scenario.
   What is replaced, and nothing else (declared): (1) Get-DeviceKey -> a software P-256 key (no CNG on Linux); (2) IsAdmin -> the scenario's flag; (3) the Desktop folder -> OutDir.
   Windows cmdlets (Checkpoint-Computer, Get-ComputerRestorePoint, Get-Service, Start/Stop/Restart-Service, Remove-Item, Stop-Process, Get-Process, Read-Host, Set-Clipboard, Start-Sleep) and native tools
   (ipconfig, netsh, sfc) are PowerShell functions that obey the card and log a trace. Evidence label: محاكاة تنفيذ. Run with PowerShell 7 or 5.1. #>
param([Parameter(Mandatory)][string]$Id,[Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference='Stop'
$here=Split-Path -Parent $MyInvocation.MyCommand.Path
$card=Get-Content -Raw -Encoding UTF8 (Join-Path $here 'windows-card.json') | ConvertFrom-Json
$all=Get-Content -Raw -Encoding UTF8 (Join-Path $here 'scenarios.json') | ConvertFrom-Json   # Windows PowerShell 5.1 passes a JSON array down the pipe as ONE object; foreach unrolls it in 5.1 and 7 alike
$sc=$null; foreach($x in $all){ if($x.id -eq $Id){ $sc=$x; break } }
if(-not $sc){throw "unknown scenario $Id"}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$enc=New-Object System.Text.UTF8Encoding($false)
# ---- the test copy of the Agent: exactly three substitutions, each asserted ----
$src=[IO.File]::ReadAllText((Join-Path $here '..\VeloDesk-EndpointAgent.ps1'))
$a=$src.IndexOf('function Get-DeviceKey'); $b=$src.IndexOf('# ---------- decisions')
if($a -lt 0 -or $b -lt $a){throw 'substitution 1 not found'}
$src=$src.Substring(0,$a)+'function Get-DeviceKey([string]$Name,[bool]$UseTpm){ return $global:VDT.key }'+"`n`n"+$src.Substring($b)
$n=[regex]::Matches($src,'(?m)^function IsAdmin\{.*\}\s*$').Count; if($n -ne 1){throw 'substitution 2 not found'}
$src=[regex]::Replace($src,'(?m)^function IsAdmin\{.*\}\s*$','function IsAdmin{ return [bool]$global:VDT.admin }')
$d="[Environment]::GetFolderPath('Desktop')"; if(-not $src.Contains($d)){throw 'substitution 3 not found'}
$src=$src.Replace($d,"'"+$OutDir.Replace("'","''")+"'")
# (4) DECLARED, added with the S5 application-path DNS measurement and asserted like the three above: the single function that calls System.Net.Dns (getaddrinfo) is replaced by a simulated resolver (Mock-AppResolveSet below).
#     Everything else of the new measurement (pairing, persistence probes, after-runs, gate) runs unmodified.
$n=[regex]::Matches($src,'(?m)^function Get-VdAppResolveSet\(.*$').Count; if($n -ne 1){throw 'substitution 4 not found'}
$src=[regex]::Replace($src,'(?m)^function Get-VdAppResolveSet\(.*$','function Get-VdAppResolveSet([string[]]$Names,[int]$TimeoutMs){ return (Mock-AppResolveSet $Names) }')
$copy=Join-Path $OutDir 'agent-under-test.ps1'; [IO.File]::WriteAllText($copy,$src,$enc)
# ---- the simulated machine ----
$svc=@{}; foreach($p in $card.services.PSObject.Properties){$svc[$p.Name]=[string]$p.Value}
if($sc.services){foreach($p in $sc.services.PSObject.Properties){$svc[$p.Name]=[string]$p.Value}}
$exits=@{ipconfig=0;netsh=0;sfc=0;dism=0}; if($sc.exits){foreach($p in $sc.exits.PSObject.Properties){$exits[$p.Name]=[int]$p.Value}}
$global:VDT=@{ admin=[bool]$sc.admin; answer=[string]$sc.answer; svc=$svc; points=@(); trace=(New-Object System.Collections.ArrayList); explorerUp=$true; explorerPolls=0
 key=[System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256')); sc=$sc; card=$card; exits=$exits
 tempCount=$(if($null -ne $sc.tempBefore){[int]$sc.tempBefore}else{0}) }
# Phase 2: the slow fix measures first-level items in %TEMP% (read-only). The simulated folder holds tempBefore items; Remove-Item leaves tempAfter of them. tempUnmeasurable = the listing fails.
$env:TEMP=$(if($sc.tempUnmeasurable){''}else{$OutDir})
# Phase 3: simulated measurable state. Every measurement has a "before" and an "after" value; the phase flips to "after" the first time a step-type command runs (the Agent measures BEFORE the steps and AFTER them).
$env:windir=(Join-Path $OutDir 'Windows')   # a plain path: Join-Path on Linux has no C: drive
$global:VDT.phase=0; $global:VDT.pid=1000; $global:VDT.sid=[System.Diagnostics.Process]::GetCurrentProcess().SessionId
function global:Pair($name,$d0,$d1){ $v=$global:VDT.sc.$name; if($null -ne $v){ return $v[$global:VDT.phase] }; if($global:VDT.phase -eq 0){$d0}else{$d1} }
function global:T($what){[void]$global:VDT.trace.Add($what); if($what -match '^(ipconfig|netsh|sfc|dism|Stop-Service|Start-Service|Restart-Service|Remove-Item|Stop-Process)'){$global:VDT.phase=1}}
function global:Get-Command{param($Name,$ErrorAction) if($Name -eq 'Resolve-DnsName' -and $global:VDT.sc.dnsUnmeasurable){return $null}; Microsoft.PowerShell.Core\Get-Command @PSBoundParameters}
function global:Resolve-DnsName{[CmdletBinding()]param($Name,$Type,[switch]$DnsOnly) if($global:VDT.sc.interruptAtMeasure -and $global:VDT.phase -eq 1){throw (New-Object System.Management.Automation.PipelineStoppedException)}; $i=[array]::IndexOf(@('microsoft.com','cloudflare.com','wikipedia.org'),[string]$Name); if($i -ge 0 -and $i -lt [int](Pair 'dns' 0 3)){ return (New-Object PSObject -Property @{Name=$Name;Type='A'}) }; throw "DNS name does not exist: $Name"}
# application-path DNS (getaddrinfo) simulation. dnsApp=[before,after] counts (default: the same pair as `dns`), dnsAppSeq = counts for the successive calls BEFORE the fix (before probe, then the persistence probes),
# dnsAppAfterSeq = counts for the successive after-runs, appUnmeasurable = the resolver cannot be used.
$global:VDT.appBefore=0; $global:VDT.appAfter=0
function global:Mock-AppResolveSet($Names){ $sc=$global:VDT.sc; if($sc.appUnmeasurable){throw 'no resolver'}; $c=$null
 if($global:VDT.phase -eq 0){ $k=$global:VDT.appBefore; $global:VDT.appBefore++; if($null -ne $sc.dnsAppSeq -and $k -lt @($sc.dnsAppSeq).Count){ $c=[int]@($sc.dnsAppSeq)[$k] } elseif($null -ne $sc.dnsApp){ $c=[int]$sc.dnsApp[0] } else { $c=[int](Pair 'dns' 0 3) } }
 else { $k=$global:VDT.appAfter; $global:VDT.appAfter++; if($null -ne $sc.dnsAppAfterSeq -and $k -lt @($sc.dnsAppAfterSeq).Count){ $c=[int]@($sc.dnsAppAfterSeq)[$k] } elseif($null -ne $sc.dnsApp){ $c=[int]$sc.dnsApp[1] } else { $c=[int](Pair 'dns' 0 3) } }
 $o=@(); for($i=0;$i -lt @($Names).Count;$i++){ if($i -lt $c){$o+='ok'}else{$o+='fail'} }; return $o }
function global:Get-NetRoute{[CmdletBinding()]param($DestinationPrefix) if($global:VDT.sc.gwUnmeasurable){throw 'no network stack'}; if((Pair 'gw' 'answers' 'answers') -eq 'none'){ $er=New-Object System.Management.Automation.ErrorRecord((New-Object System.Exception "No MSFT_NetRoute objects found with property 'DestinationPrefix' equal to '0.0.0.0/0'"),'CmdletizationQuery_NotFound_DestinationPrefix',[System.Management.Automation.ErrorCategory]::ObjectNotFound,'0.0.0.0/0'); $PSCmdlet.ThrowTerminatingError($er) }; New-Object PSObject -Property @{NextHop='192.168.1.1';RouteMetric=25}}
function global:Test-Connection{[CmdletBinding()]param($ComputerName,$Count,[switch]$Quiet) return ((Pair 'gw' 'answers' 'answers') -eq 'answers' -and -not $global:VDT.sc.icmpBlocked)}
function global:Get-NetNeighbor{[CmdletBinding()]param($IPAddress) if((Pair 'gw' 'answers' 'answers') -eq 'answers' -and $global:VDT.sc.icmpBlocked){return (New-Object PSObject -Property @{State='Reachable'})}; throw 'no neighbour entry'}
function global:Invoke-WebRequest{[CmdletBinding()]param($Uri,[switch]$UseBasicParsing,$TimeoutSec) $w=[int](Pair 'web' 0 2)
 if($Uri -like 'http://*'){ if($global:VDT.sc.webCaptive){return (New-Object PSObject -Property @{StatusCode=200;Content='<html>Please sign in to the hotspot</html>'})}; if($w -ge 1){return (New-Object PSObject -Property @{StatusCode=200;Content="Microsoft Connect Test`n"})}; throw 'timeout' }
 if($w -ge $(if($global:VDT.sc.webCaptive){1}else{2})){return (New-Object PSObject -Property @{StatusCode=200;Content='fl=1'})}; throw 'timeout'}
function global:Read-Host{param($Prompt) T 'prompt'; return $global:VDT.answer}
function global:Set-Clipboard{param($Value) T 'clipboard'}
function global:Start-Sleep{param($Milliseconds,$Seconds)}
function global:Checkpoint-Computer{[CmdletBinding()]param($Description,$RestorePointType)
 T 'Checkpoint-Computer'; $mode=[string]$global:VDT.sc.restore
 if($mode -eq 'ok'){$global:VDT.points+=,@{Description=$Description}; return}
 if($mode -eq 'throttled'){Write-Warning "A new system restore point cannot be created because one has already been created within the past $($global:VDT.card.systemRestore.frequencyLimitMinutes) minutes."; return}
 if($mode -eq 'disabled'){throw 'System Restore is turned off on this computer.'}
 throw 'The restore point could not be created.'
}
function global:Get-ComputerRestorePoint{[CmdletBinding()]param() T 'Get-ComputerRestorePoint'; foreach($p in $global:VDT.points){New-Object PSObject -Property @{Description=$p.Description}}}
function global:Get-Service{[CmdletBinding()]param($Name) $s=$global:VDT.svc[$Name]; if(-not $s){return $null}; New-Object PSObject -Property @{Name=$Name;Status=$s}}
function global:Stop-Service{[CmdletBinding()]param($Name,[switch]$Force) T "Stop-Service $Name"; $global:VDT.svc[$Name]='Stopped'}
function global:Start-Service{[CmdletBinding()]param($Name) T "Start-Service $Name"; if($global:VDT.sc.startNoop){return}; if($global:VDT.sc.startFails){Write-Error "Cannot start service $Name"; return}; $global:VDT.svc[$Name]='Running'}
function global:Restart-Service{[CmdletBinding()]param($Name,[switch]$Force) T "Restart-Service $Name"; if($global:VDT.sc.restartFails){$global:VDT.svc[$Name]='Stopped'; Write-Error "Failed to start service $Name"; return}; $global:VDT.svc[$Name]='Running'}
function global:Get-ChildItem{[CmdletBinding()]param($LiteralPath,[switch]$Force) T 'Get-ChildItem'; if([string]$LiteralPath -like '*spool*'){ if($global:VDT.sc.spoolUnmeasurable){throw 'cannot list the spool folder'}; $n=[int](Pair 'spool' 3 0); for($i=0;$i -lt $n;$i++){New-Object PSObject -Property @{Name="j$i"}}; return }; if($global:VDT.sc.tempUnmeasurable){throw 'cannot list the folder'}; $n=[int]$global:VDT.tempCount; for($i=0;$i -lt $n;$i++){New-Object PSObject -Property @{Name="f$i"}}}
function global:Remove-Item{[CmdletBinding()]param($Path,[switch]$Recurse,[switch]$Force) T 'Remove-Item'; if($null -ne $global:VDT.sc.tempAfter){$global:VDT.tempCount=[int]$global:VDT.sc.tempAfter}
 if($global:VDT.sc.interruptAt -eq 'Remove-Item'){throw (New-Object System.Management.Automation.PipelineStoppedException)}
 if($global:VDT.sc.removeFails){Write-Error 'The process cannot access the file because it is being used by another process.'}}
function global:Stop-Process{[CmdletBinding()]param($Name,[switch]$Force) T "Stop-Process $Name"; if($global:VDT.sc.explorerSurvives){return}; $global:VDT.explorerUp=$false; $global:VDT.explorerPolls=0}
function global:Get-Process{[CmdletBinding()]param($Name)
 if($global:VDT.explorerUp){return (New-Object PSObject -Property @{Name='explorer';Id=$global:VDT.pid;SessionId=$global:VDT.sid})}
 $global:VDT.explorerPolls++
 if($global:VDT.sc.explorerBack -and $global:VDT.explorerPolls -gt $global:VDT.card.explorer.respawnPolls){$global:VDT.explorerUp=$true; $global:VDT.pid++; return (New-Object PSObject -Property @{Name='explorer';Id=$global:VDT.pid;SessionId=$global:VDT.sid})}
 return $null}
function global:ipconfig{T "ipconfig $args"; if($global:VDT.sc.interruptAt -eq 'ipconfig'){throw (New-Object System.Management.Automation.PipelineStoppedException)}; $global:LASTEXITCODE=$global:VDT.exits.ipconfig}
function global:netsh{T "netsh $args"; $global:LASTEXITCODE=$global:VDT.exits.netsh}
function global:sfc{T "sfc $args"; $global:LASTEXITCODE=$global:VDT.exits.sfc}
# ---- run the real script ----
$resultFile=Join-Path $OutDir 'result.json'
$params=@{Mode=[string]$sc.mode;RestoreRule=[string]$sc.rule;OutFile=$resultFile;KeyName='scenario'}
if($sc.mode -ne 'enroll'){$params.RunId='rn_'+('c'*32);$params.Nonce=('M'*43);$params.DeviceId='dv_'+('d'*32)}
$global:LASTEXITCODE=0
try{ & $copy @params *>&1 | Out-File (Join-Path $OutDir 'console.txt') -Encoding utf8 }
catch{ T ("harness-caught: "+$_.Exception.GetType().Name) }
finally{   # runs even when the scenario ends in a stop signal (S17), which also ends this harness
 $code=$LASTEXITCODE
 $null=. $copy   # dot-sourced: loads the functions only (the Agent returns before main), so the public key is exported with the Agent's own function
 [IO.File]::WriteAllText((Join-Path $OutDir 'pub.pem'),(Get-PublicKeyPem $global:VDT.key),$enc)
 $sv=@(); foreach($k in ($global:VDT.svc.Keys|Sort-Object)){$sv+=,@{name=[string]$k;state=[string]$global:VDT.svc[$k]}}
 $summary=@{id=$Id;exitCode=[int]$code;trace=@($global:VDT.trace);services=$sv;resultExists=(Test-Path $resultFile)}
 [IO.File]::WriteAllText((Join-Path $OutDir 'summary.json'),(ConvertTo-Json $summary -Depth 6 -Compress),$enc)
 Write-Host "scenario $Id exit=$code"
}
