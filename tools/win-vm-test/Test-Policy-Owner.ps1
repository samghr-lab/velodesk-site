<#
 OWNER SCRIPT for W8-3 (WDAC / AppLocker / EDR / domain, TEST ONLY): run ELEVATED in Windows PowerShell 5.1 on the owner's VM (take a Snapshot first; for domain/EDR use a pilot machine the owner controls).
 It is READ-ONLY on the system: it changes no policy, installs nothing, adds no exclusion. It inventories the controls that decide whether the agent may run, then runs the agent's harmless `self-test`
 mode (no network, no repair) from a path you give it, three ways: as-is, via the machine's effective execution policy, and (if a signed copy is given) the signed copy. Everything lands in <Evidence>.
 usage: .\Test-Policy-Owner.ps1 -AgentPath <VeloDesk-DeviceAgent.ps1> [-SignedAgentPath <dist\agent\VeloDesk-DeviceAgent.ps1>] -Evidence <dir>
 RESULT RULE: this script never prints PASS for W8-3. It prints OBSERVED lines; the owner records the W8-3 verdict (Passed / Failed / Blocked by policy) from them. A blocked run is a valid, honest result.
#>
param([Parameter(Mandatory)][string]$AgentPath,[string]$SignedAgentPath,[Parameter(Mandatory)][string]$Evidence)
$ErrorActionPreference='Continue'; New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
function Save($n,$v){ ($v|Out-String) | Set-Content (Join-Path $Evidence $n) }
$o=[ordered]@{ computer=$env:COMPUTERNAME; os=(Get-CimInstance Win32_OperatingSystem).Caption; build=(Get-CimInstance Win32_OperatingSystem).BuildNumber }
$cs=Get-CimInstance Win32_ComputerSystem; $o.partOfDomain=$cs.PartOfDomain; $o.domain=$cs.Domain
$o.azureAdJoined=[bool]((dsregcmd /status 2>$null) -match 'AzureAdJoined\s*:\s*YES')
Save 'execution-policy.txt' (Get-ExecutionPolicy -List); $o.effectiveExecutionPolicy="$(Get-ExecutionPolicy)"
$o.languageMode=$ExecutionContext.SessionState.LanguageMode
# WDAC / Device Guard (read-only)
try{ $dg=Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop; Save 'deviceguard.txt' $dg; $o.wdacUserModeEnforcement=$dg.UsermodeCodeIntegrityPolicyEnforcementStatus; $o.wdacKernel=$dg.CodeIntegrityPolicyEnforcementStatus }catch{ $o.wdacUserModeEnforcement='unavailable' }
try{ $ev=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational';Id=3076,3077,3089} -MaxEvents 20 -ErrorAction Stop; Save 'codeintegrity-events.txt' ($ev|Select-Object TimeCreated,Id,Message|Format-List); $o.codeIntegrityBlockOrAuditEvents=@($ev).Count }catch{ $o.codeIntegrityBlockOrAuditEvents=0 }
# AppLocker
try{ $al=Get-AppLockerPolicy -Effective -ErrorAction Stop; Save 'applocker.xml' ($al|Select-Object -ExpandProperty RuleCollections|Out-String); $o.appLockerRuleCollections=@($al.RuleCollections).Count }catch{ $o.appLockerRuleCollections='unavailable' }
# Security products / EDR (names only)
try{ $av=Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop|Select-Object -ExpandProperty displayName; $o.securityProducts=@($av) }catch{ $o.securityProducts='unavailable (server SKU or no Security Center)' }
try{ $mp=Get-MpComputerStatus -ErrorAction Stop; $o.defender=@{realtime=$mp.RealTimeProtectionEnabled;tamper=$mp.IsTamperProtected;asrRules=@((Get-MpPreference).AttackSurfaceReductionRules_Ids).Count} }catch{ $o.defender='unavailable' }
$o.sentinelOrOtherEdrServices=@(Get-Service|Where-Object{$_.DisplayName -match 'SentinelAgent|CrowdStrike|CSFalcon|Sense|Carbon Black|Cylance|Cortex|SentinelOne'}|ForEach-Object{$_.DisplayName})
# GPO: execution policy / script block logging as applied
foreach($k in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell','HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'){ if(Test-Path $k){ Save ('gpo-'+($k -replace '[\\:]','_')+'.txt') (Get-ItemProperty $k) } }
# Probes: harmless self-test, 3 ways
$ps="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; $cfg=Join-Path $Evidence 'no-config.json'
function Probe($label,$path,$policyArg){ $a=@('-NoProfile','-NonInteractive'); if($policyArg){$a+=@('-ExecutionPolicy',$policyArg)}; $a+=@('-File',$path,'-Mode','self-test','-ConfigPath',$cfg)
  $out=& $ps @a 2>&1|Out-String; $code=$LASTEXITCODE; Save "probe-$label.txt" $out
  $ran=($out -match 'agentVersion'); $blocked=(-not $ran) -and ($out -match 'not digitally signed|cannot be loaded|blocked|AppLocker|Code Integrity|Constrained|virus|malicious')
  "OBSERVED probe $label : ran=$ran blockedByPolicyOrAv=$blocked exit=$code" }
$lines=@(); $lines+=Probe 'as-is-machine-policy' $AgentPath $null; $lines+=Probe 'bypass-requested' $AgentPath 'Bypass'
if($SignedAgentPath){ $lines+=Probe 'signed-copy' $SignedAgentPath $null; $s=Get-AuthenticodeSignature $SignedAgentPath; $o.signedCopyStatus="$($s.Status)"; $o.signedBy=$s.SignerCertificate.Subject }
$o.probes=$lines; $o|ConvertTo-Json -Depth 5|Set-Content (Join-Path $Evidence 'inventory.json'); $lines|ForEach-Object{$_}
'OBSERVED inventory written to inventory.json. This script gives no PASS: record W8-3 by hand (Passed / Failed / Blocked by policy) and attach this folder.'
