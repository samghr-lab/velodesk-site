<# Tests for the PURE parts of VeloDesk-EndpointAgent.ps1: they run on any OS with PowerShell 5.1 or 7 (a software ECDsa key stands in for the CNG key).
   They do NOT prove anything about Windows-only behaviour (CNG, restore points, services): see Test-AgentWindows.ps1.
   Output: <OutDir>\canonical.json, decisions.json, signed-*.json, pub.pem. The Node test (tests/endpoint-agent.test.mjs) compares them with the server's own code. #>
param([Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference='Stop'
$here=Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $here '..\VeloDesk-EndpointAgent.ps1')
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$enc=New-Object System.Text.UTF8Encoding($false)
# NOTE: PowerShell variable names are case-insensitive: never name a loop variable $f (it would overwrite $F, the fix table).
# 1. canonical JSON of the shared vectors
$vec=Get-Content -Raw -Encoding UTF8 (Join-Path $here 'vectors.json') | ConvertFrom-Json
$rows=@(); foreach($v in $vec){$rows+=,@{name=[string]$v.name;canonical=(ConvertTo-Canonical $v.value)}}
# lone surrogates cannot travel through ConvertFrom-Json (the parser replaces them), so they are built here
$rows+=,@{name='lone surrogates (constructed)';canonical=(ConvertTo-Canonical @{hi=([string][char]0xD800+'x');lo=('y'+[string][char]0xDC00);pair=([string][char]0xD83D+[char]0xDE00)})}
[IO.File]::WriteAllText((Join-Path $OutDir 'canonical.json'),(ConvertTo-Canonical $rows),$enc)
# 2. decisions over a grid (the Node test recomputes the same grid from lib/fix/*.mjs)
$d=@()
foreach($t in @('dism','chkdsk','sfc','ipconfig','netsh','powershell','nope','constructor')){ foreach($c in @(0,1,2,3,3010,-1,259)){ $d+=,@{kind='exit';tool=$t;code=$c;result=(Get-ExitClass $t $c)} } }
foreach($fx in @($F.Keys)+@('nope')){ foreach($s in @('created','failed','skipped_throttled','not_attempted','not_required')){ foreach($r in @('block','log_override')){ $x=Get-RestoreDecision $fx $s $r; $d+=,@{kind='restore';fix=$fx;status=$s;rule=$r;proceed=[bool]$x.proceed;via=$(if($x.via){[string]$x.via}else{''})} } } }
foreach($fx in $F.Keys){ foreach($st in ($F[$fx].c -split '; ')){ $tool=Get-StepTool $st; $d+=,@{kind='tool';step=$st;result=$(if($tool){[string]$tool}else{''})} } }
$stepSets=@{none=@();ok=@(@{tool='sfc';exitCode=0});reboot=@(@{tool='dism';exitCode=3010});fail=@(@{tool='sfc';exitCode=1});both=@(@{tool='dism';exitCode=3010},@{tool='sfc';exitCode=1})}
$svcSets=@{none=@();good=@(@{name='Spooler';originalState='running';finalState='running'});bad=@(@{name='Spooler';originalState='running';finalState='stopped'});stoppedBefore=@(@{name='Spooler';originalState='stopped';finalState='stopped'})}
foreach($stt in @('done','failed','interrupted')){ foreach($sk in @($stepSets.Keys)){ foreach($vk in @($svcSets.Keys)){ $d+=,@{kind='outcome';state=$stt;steps=$sk;services=$vk;result=(Get-Outcome $stt $stepSets[$sk] $svcSets[$vk])} } } }
foreach($o in @('completed','error','cancelled','needs_admin','blocked_restore_point','needs_reboot','interrupted','weird')){ $d+=,@{kind='procexit';outcome=$o;result=[int](Get-ProcessExitCode $o)} }
# Phase 2: the unified status computed by the Agent (Get-ResultStatus) over a grid; the Node test recomputes it with the SERVER's assessResult4 from lib/fix/result-v4.mjs
$st4=@{none=@();ok=@(@{tool='sfc';exitCode=0});reboot=@(@{tool='dism';exitCode=3010});fail=@(@{tool='sfc';exitCode=1});psok=@(@{tool='powershell';exitCode=0});psfail=@(@{tool='powershell';exitCode=1});both=@(@{tool='dism';exitCode=3010},@{tool='sfc';exitCode=1})}
$sv4=@{none=@();good=@(@{name='Spooler';originalState='running';finalState='running';restartAttempted=$true});bad=@(@{name='Spooler';originalState='running';finalState='stopped';restartAttempted=$false});startOk=@(@{name='Spooler';originalState='stopped';finalState='running';restartAttempted=$true});startFail=@(@{name='Spooler';originalState='stopped';finalState='stopped';restartAttempted=$true})}
$vf4=@{none=@();prog=@(@{check='temp_cleanup';before=12;after=3});noprog=@(@{check='temp_cleanup';before=12;after=12});zero=@(@{check='temp_cleanup';before=0;after=0})}
foreach($m4 in @('slow','sfc','printer')){ foreach($stt in @('done','failed','interrupted')){ foreach($sk in @($st4.Keys)){
 $svKeys=$(if($m4 -eq 'printer'){@($sv4.Keys)}else{@('none')}); $vfKeys=$(if($m4 -eq 'slow'){@($vf4.Keys)}else{@('none')})
 foreach($vk in $svKeys){ foreach($fk in $vfKeys){ $d+=,@{kind='status';mode=$m4;state=$stt;steps=$sk;services=$vk;verification=$fk;result=(Get-ResultStatus $m4 $stt $st4[$sk] $sv4[$vk] $vf4[$fk])} } } } } }
$d+=,@{kind='tool';step='Invoke-Expression x';result=$(if(Get-StepTool 'Invoke-Expression x'){'mapped'}else{''})}
[IO.File]::WriteAllText((Join-Path $OutDir 'decisions.json'),(ConvertTo-Canonical $d),$enc)
# 3. signed results made by the Agent's own functions, with a software P-256 key
$key=[System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
[IO.File]::WriteAllText((Join-Path $OutDir 'pub.pem'),(Get-PublicKeyPem $key),$enc)
$base=@{mode='sfc';status='inconclusive';verification=@();admin=$true;command=$F['sfc'].c;started='2026-11-23T08:00:00Z';steps=@(@{tool='sfc';exitCode=0});rp=@{status='created';at=1800000000000};services=@();changes=$true;after=@('Exit class sfc: ok');runId='rn_'+('a'*32);nonce=('N'*43);deviceId='dv_'+('b'*32)}
function Merge($a,$b){$h=$a.Clone(); foreach($k in $b.Keys){$h[$k]=$b[$k]}; return $h}
$cases=@{
 ok=$base
 reboot=(Merge $base @{mode='update';command=$F['update'].c;status='inconclusive';steps=@(@{tool='dism';exitCode=3010});after=@()})
 blocked=(Merge $base @{status='blocked';blockedBy='restore_point';steps=@();changes=$false;rp=@{status='failed'};after=@()})
 override=(Merge $base @{rp=@{status='failed';override=$true}})
 svc=(Merge $base @{mode='printer';command=$F['printer'].c;steps=@(@{tool='powershell';exitCode=0});services=@(@{name='Spooler';originalState='running';finalState='running';restartAttempted=$true});after=@('Service Spooler : Running')})
 slowok=(Merge $base @{mode='slow';command=$F['slow'].c;status='success';steps=@(@{tool='powershell';exitCode=0});verification=@(@{check='temp_cleanup';before=12;after=0});after=@('TEMP items: 12 -> 0')})
 slowpartial=(Merge $base @{mode='slow';command=$F['slow'].c;status='partial';steps=@(@{tool='powershell';exitCode=1});verification=@(@{check='temp_cleanup';before=12;after=3});after=@('TEMP items: 12 -> 3')})
 slowover=(Merge $base @{mode='slow';command=$F['slow'].c;status='success';steps=@(@{tool='powershell';exitCode=0});verification=@();after=@()})
 cancelled=(Merge $base @{mode='dns';command=$F['dns'].c;status='cancelled';steps=@();changes=$false;rp=@{status='not_attempted'};after=@()})
}
foreach($k in $cases.Keys){ $r=New-ResultObject $cases[$k]; [IO.File]::WriteAllText((Join-Path $OutDir "signed-$k.json"),(ConvertTo-Canonical (Get-SignedResult $r $key)),$enc) }
# signing an already-signed result must replace the signature, never sign over the old one
$once=Get-SignedResult (New-ResultObject $base) $key; [IO.File]::WriteAllText((Join-Path $OutDir 'signed-resigned.json'),(ConvertTo-Canonical (Get-SignedResult $once $key)),$enc)
Write-Host "core tests wrote their outputs to $OutDir (PowerShell $($PSVersionTable.PSVersion), $([Environment]::OSVersion.Platform))"
