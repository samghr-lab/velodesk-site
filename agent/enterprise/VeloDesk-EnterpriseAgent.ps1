<#
 VeloDesk Enterprise Agent (Windows PowerShell 5.1). Sits beside agent/device/VeloDesk-DeviceAgent.ps1 (dot-sourced, unchanged): one invocation = one cycle.
 STATUS: CLASSIFIED / SIMULATED. Not run on Windows.
   1. signed orders, exactly as the device agent does them;
   2. read-only probes the platform asked for (fixed ids, never a command);
   3. four light watchers: self-assigned address, disk (SMART or free space < 10%), local spooler stopped, TunTrust service down. A report is sent only when a state changes;
   4. offline APIPA self-heal: OFF unless agent.json has "apipaSelfHeal": true. It runs the apipa_dhcp playbook (which needs a signed file) when the platform is unreachable.
#>
param([ValidateSet('cycle','self-test')][string]$EnterpriseMode='cycle',[string]$Config,[switch]$UseTpm,[string]$Key='VeloDesk-Device-P256')
$vdeMode=$EnterpriseMode; $vdeConfig=$Config; $vdeTpm=[bool]$UseTpm; $vdeKey=$Key; $vdeDotted=($MyInvocation.InvocationName -eq '.')
. (Join-Path $PSScriptRoot '..\device\VeloDesk-DeviceAgent.ps1') -ConfigPath $vdeConfig -KeyName $vdeKey -Tpm:$vdeTpm
. (Join-Path $PSScriptRoot 'VeloDesk-Playbooks.ps1')

function Read-VdeJson([string]$Path){ try{ return (Get-Content -Raw -Encoding UTF8 -LiteralPath $Path -ErrorAction Stop | ConvertFrom-Json) }catch{ return $null } }
function Save-VdeText([string]$Path,[string]$Text){ $tmp=$Path + '.tmp'; [System.IO.File]::WriteAllText($tmp,$Text,(New-Object System.Text.UTF8Encoding($false))); Move-Item -LiteralPath $tmp -Destination $Path -Force }
function Get-VdeWatchState($Options){
 $f=Get-VdeProbeFacts @('ip_apipa','disk_free','smart_health','spooler_status','tuntrust_middleware') $Options
 return @{ apipa=[bool]($f['ip_apipa'] -eq $true); disk_low=[bool]($f['disk_full'] -eq $true); smart_bad=[bool]($f['smart'] -eq 'bad'); spooler_stopped=[bool]($f['spooler'] -eq 'stopped' -and $f['spooler_start_type'] -ne 'disabled'); tuntrust_down=[bool]($f['tuntrust_middleware_down'] -eq $true) }
}
# new problems only: compares with the last state and appends to the offline queue
function Add-VdeFindings([string]$Dir,$State){
 $last=Read-VdeJson (Join-Path $Dir 'watch-state.json'); $queue=@(Read-VdeJson (Join-Path $Dir 'watch-queue.json') | Where-Object{$_})
 $at=(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
 foreach($k in @($State.Keys)){ if($State[$k] -and -not ($last -and $last.$k)){ $queue+=,@{ kind=$k; at=$at; result='detected' } } }
 Save-VdeText (Join-Path $Dir 'watch-state.json') (ConvertTo-Canonical $State)
 Save-VdeQueue $Dir $queue
}
function Save-VdeQueue([string]$Dir,$Queue){
 $q=@($Queue | Where-Object{$_} | Select-Object -Last 20 | ForEach-Object{ @{ kind=[string]$_.kind; at=[string]$_.at; result=[string]$_.result } })
 Save-VdeText (Join-Path $Dir 'watch-queue.json') (ConvertTo-Canonical $q)
}
function Send-VdeFindings($Cfg,$Key,[string]$Dir){
 $q=@(Read-VdeJson (Join-Path $Dir 'watch-queue.json') | Where-Object{$_}); if($q.Count -eq 0){return}
 $list=@($q | ForEach-Object{ @{ kind=[string]$_.kind; at=[string]$_.at; result=[string]$_.result } })
 $r=Invoke-VdApi $Cfg $Key '/api/device/watch/report' @{ findings=$list }
 if($r.ok){ Save-VdeQueue $Dir @() }
}
function Invoke-VdeProbeTurn($Cfg,$Key){
 $c=Invoke-VdApi $Cfg $Key '/api/device/probe/claim' @{}; if(-not $c.ok -or $null -eq $c.json -or $null -eq $c.json.request){return 'no_probe'}
 $facts=Get-VdeProbeFacts @($c.json.request.probes) $Cfg
 $r=Invoke-VdApi $Cfg $Key '/api/device/probe/result' @{ requestId=[string]$c.json.request.requestId; facts=$facts }
 return $(if($r.ok){'probe_sent'}else{'probe_refused'})
}
function Invoke-VdeSelfHeal($Cfg,[string]$Dir){
 if($Cfg.apipaSelfHeal -ne $true){return 'self_heal_off'}
 if((Get-VdeApipa) -ne $true){return 'no_apipa'}
 $r=Invoke-VdPlaybook -Id apipa_dhcp -Apply
 $res=$(if($r.status -eq 'success'){'healed'}else{'not_healed'})
 $q=@(Read-VdeJson (Join-Path $Dir 'watch-queue.json') | Where-Object{$_}); $q+=,@{ kind='apipa_self_heal'; at=$r.at; result=$res }; Save-VdeQueue $Dir $q
 Write-VdLog $Dir ('apipa self-heal: ' + $r.status + ' ' + ($r.reasons -join ','))
 return $res
}
function Invoke-VdeCycle([string]$ConfigFile,[string]$ScriptPath){
 $dir=Split-Path -Parent $ConfigFile; if(Test-Path -LiteralPath (Join-Path $dir 'disabled')){return 'disabled'}
 $orders=Invoke-VdCycle $ConfigFile $ScriptPath
 $rc=Read-VdConfig $ConfigFile; if(-not $rc.ok){return "$orders;bad_config"}; $cfg=$rc.config
 $di=Resolve-VdDeviceId $cfg $dir; if(-not $di.ok){return "$orders;not_enrolled"}; $cfg | Add-Member -NotePropertyName deviceId -NotePropertyValue $di.id -Force
 $heal='n/a'; if($orders -eq 'claim_failed'){ $heal=Invoke-VdeSelfHeal $cfg $dir }
 Add-VdeFindings $dir (Get-VdeWatchState $cfg)
 if($orders -eq 'claim_failed'){ return "$orders;offline;$heal" }
 $k=Get-DeviceKey $KeyName ([bool]$Tpm)
 Send-VdeFindings $cfg $k $dir
 return "$orders;$(Invoke-VdeProbeTurn $cfg $k)"
}

if($vdeDotted){return}
$base=if($env:ProgramData){Join-Path $env:ProgramData 'VeloDesk\device'}else{Join-Path ([IO.Path]::GetTempPath()) 'VeloDesk-device'}
if(-not $vdeConfig){$vdeConfig=Join-Path $base 'agent.json'}
if($vdeMode -eq 'self-test'){ Write-Output (ConvertTo-Canonical @{ playbooks=@($VdePlaybookIds).Count; psVersion=[string]$PSVersionTable.PSVersion }); exit 0 }
$lock=Enter-VdLock (Split-Path -Parent $vdeConfig) 0; if($null -eq $lock){Write-Output 'busy';exit 0}
Write-Output (Invoke-VdeCycle $vdeConfig (Join-Path $PSScriptRoot '..\device\VeloDesk-DeviceAgent.ps1'))
