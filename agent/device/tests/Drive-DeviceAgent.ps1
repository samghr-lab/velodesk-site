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
   foreach($t_x in $t_case.cases){ $t_b=[Convert]::FromBase64String($t_x.bytesB64); $t_v=Install-VdUpdate $t_script $t_b $t_x.manifest $t_case.state; $t_res+=,@{ok=$t_v.ok;reason=$t_v.reason;floor=(Get-VdVersionFloor $t_case.state);prev=(Test-Path -LiteralPath ($t_script+'.prev'))} }; $t_out.results=$t_res }
 default { throw 'bad op' }
}
$t_out | ConvertTo-Json -Depth 8 -Compress
