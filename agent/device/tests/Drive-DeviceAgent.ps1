# Test driver (pure logic only; NOT a Windows test). Reads a JSON case file, dot-sources the agent (functions only), prints one JSON result.
# PowerShell variable names are case-insensitive and the dot-sourced agent shares this scope, so every driver variable carries a t_ prefix.
param([Parameter(Mandatory)][string]$CasePath)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\VeloDesk-DeviceAgent.ps1')
$t_case=Get-Content -Raw -Encoding UTF8 -LiteralPath $CasePath | ConvertFrom-Json
$t_out=@{}
switch($t_case.op){
 'exec' { if($t_case.seen){ foreach($t_r in $t_case.seen){ Add-VdRunSeen $t_case.stateDir $t_r } }
   $t_res=@(); foreach($t_x in $t_case.cases){ $t_v=Test-VdExecRequest $t_x.req $t_case.cfg ([long]$t_x.nowMs) $t_case.stateDir; $t_res+=,@{ok=$t_v.ok;reason=$t_v.reason;policy=(Get-VdLocalPolicyProblem $t_x.req)} }; $t_out.results=$t_res }
 'release' { $t_res=@(); foreach($t_x in $t_case.cases){ $t_v=Test-VdRelease $t_x.rel $t_case.cfg ([int]$t_x.cur) ([int]$t_x.floor) ([long]$t_x.nowMs); $t_res+=,@{ok=$t_v.ok;reason=$t_v.reason} }; $t_out.results=$t_res }
 'config' { $t_res=@(); foreach($t_x in $t_case.cases){ $t_p=Test-VdConfig $t_x; $t_res+=,@{problem=$t_p} }; $t_out.results=$t_res }
 'policy' { $t_res=@(); foreach($t_fix in $t_case.fixIds){ $t_res+=,@{fixId=$t_fix;auto=(Get-VdLocalPolicyProblem ([pscustomobject]@{fixId=$t_fix;category='automatic'}));approved=(Get-VdLocalPolicyProblem ([pscustomobject]@{fixId=$t_fix;category='approved'}))} }; $t_out.results=$t_res }
 'auth' { $t_key=[System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
   $t_out.headers=(Get-VdAuthHeaders 'POST' $t_case.path $t_case.body $t_key $t_case.deviceId ([long]$t_case.nowMs) $null); $t_out.publicKeyPem=(Get-PublicKeyPem $t_key) }
 'install' { $t_res=@(); $t_script=Join-Path $t_case.dir 'agent.ps1'
   foreach($t_x in $t_case.cases){ $t_b=[Convert]::FromBase64String($t_x.bytesB64); $t_h=$null; if($t_x.health -eq 'fail'){$t_h={ param($p) $false }} elseif($t_x.health -eq 'pass'){$t_h={ param($p) $true }} elseif($t_x.health -eq 'throw'){$t_h={ param($p) throw 'x' }}
     $t_v=Install-VdUpdate $t_script $t_b $t_x.manifest $t_case.state $t_h; $t_mk=Join-Path $t_case.state 'update-pending-health.txt'
     $t_res+=,@{ok=$t_v.ok;reason=$t_v.reason;floor=(Get-VdVersionFloor $t_case.state);prev=(Test-Path -LiteralPath ($t_script+'.prev'));marker=$(if(Test-Path -LiteralPath $t_mk){(Get-Content -LiteralPath $t_mk -Raw).Trim()}else{$null});sha=(Get-VdSha256Hex ([IO.File]::ReadAllBytes($t_script)))} }; $t_out.results=$t_res }
 'gate' { $t_script=Join-Path $t_case.dir 'agent.ps1'; $t_res=@(); for($t_i=0;$t_i -lt [int]$t_case.times;$t_i++){ $t_res+=,(Invoke-VdHealthGate $t_case.state $t_script) }; $t_out.results=$t_res; $t_out.scriptSha=(Get-VdSha256Hex ([IO.File]::ReadAllBytes($t_script))); $t_out.marker=(Test-Path -LiteralPath (Join-Path $t_case.state 'update-pending-health.txt')) }
 'lock' { $t_a=Enter-VdLock $t_case.dir 0; $t_b2=Enter-VdLock $t_case.dir 0; $t_out.first=($null -ne $t_a); $t_out.second=($null -ne $t_b2); $t_a.Dispose(); $t_c=Enter-VdLock $t_case.dir 0; $t_out.afterRelease=($null -ne $t_c); if($t_c){$t_c.Dispose()} }
 'token' { $t_res=@(); foreach($t_x in $t_case.cases){ $t_d=Join-Path $t_case.dir ([guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Force -Path $t_d | Out-Null; $t_f=Join-Path $t_d 'enroll.token'; if($null -ne $t_x.file){ [IO.File]::WriteAllText($t_f,[string]$t_x.file) }
     $t_tok=Get-VdEnrollmentToken $t_d $t_x.param; $t_res+=,@{token=$t_tok;fileLeft=(Test-Path -LiteralPath $t_f)} }; $t_out.results=$t_res }
 'http' { $t_res=@(); foreach($t_x in $t_case.cases){ $t_sw=[Diagnostics.Stopwatch]::StartNew(); $t_r=Send-VdHttp ([string]$t_x.url) ([string]$t_x.body) @{'x-test'='1'} ([int]$t_x.cap) ([int]$t_x.deadlineMs); $t_res+=,@{status=$t_r.status;reason=$t_r.reason;detail=$t_r.detail;len=$(if($t_r.text){$t_r.text.Length}else{0});ms=$t_sw.ElapsedMilliseconds} }; $t_out.results=$t_res }
 'devid' { $t_res=@(); foreach($t_x in $t_case.cases){ $t_d=Join-Path $t_case.dir ([guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Force -Path $t_d | Out-Null
     if($null -ne $t_x.stateFile){ [System.IO.File]::WriteAllBytes((Join-Path $t_d 'device-id.txt'),[System.Text.Encoding]::ASCII.GetBytes([string]$t_x.stateFile)) }
     $t_c=[pscustomobject]@{deviceId=$t_x.cfgDeviceId}; $t_v=Resolve-VdDeviceId $t_c $t_d; $t_res+=,@{ok=$t_v.ok;id=$t_v.id;reason=$t_v.reason} }; $t_out.results=$t_res }
 'savedev' { $t_d=Join-Path $t_case.dir ([guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Force -Path $t_d | Out-Null; $t_res=@(); foreach($t_id in $t_case.ids){ $t_s=Save-VdDeviceId $t_d $t_id; $t_g=Get-VdStoredDeviceId $t_d; $t_res+=,@{saved=$t_s;stored=$t_g.id;ok=$t_g.ok;leftover=(Test-Path -LiteralPath (Join-Path $t_d 'device-id.txt.tmp'))} }; $t_out.results=$t_res }
 default { throw 'bad op' }
}
$t_out | ConvertTo-Json -Depth 8 -Compress
