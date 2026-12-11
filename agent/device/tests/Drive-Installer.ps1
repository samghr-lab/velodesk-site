# Test driver for the installer's pure functions (NOT a Windows test). All driver variables carry a t_ prefix (PowerShell is case-insensitive and the dot-sourced file shares this scope).
param([Parameter(Mandatory)][string]$CasePath)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\Install-VeloDeskDeviceAgent.ps1')
$t_case=Get-Content -Raw -Encoding UTF8 -LiteralPath $CasePath | ConvertFrom-Json; $t_out=@{}
switch($t_case.op){
 'paths' { $t_r=@(); foreach($t_p in $t_case.paths){ $t_r+=,@{problem=(Test-VdSafeInstallPath $t_p)} }; $t_out.results=$t_r }
 'acl' { $t_r=@(); foreach($t_e in $t_case.sets){ $t_r+=,@{problem=(Test-VdAclSafe @($t_e | ForEach-Object { @{sid=$_} }))} }; $t_out.results=$t_r }
 'acl2' { $t_r=@(); foreach($t_x in $t_case.cases){ $t_r+=,@{problem=(Test-VdAclSafe @($t_x.sids | ForEach-Object { @{sid=$_} }) ([bool]$t_x.protected) ([string]$t_x.owner))} }; $t_out.results=$t_r }
 'version' { $t_r=@(); foreach($t_x in $t_case.cases){ $t_r+=,@{problem=(Test-VdVersionAllowed ([int]$t_x.source) ([int]$t_x.floor) ([int]$t_x.installed))} }; $t_out.results=$t_r; $t_out.parsed=@(foreach($t_s in $t_case.sources){ Get-VdSourceVersion ([Text.Encoding]::UTF8.GetBytes($t_s)) }) }
 'parents' { $t_r=@(); foreach($t_x in $t_case.cases){ $t_r+=,@{chain=@(Get-VdParentChain ([string]$t_x.dir) @($t_x.roots))} }; $t_out.results=$t_r }
 'parentacl' { $t_r=@(); foreach($t_x in $t_case.cases){ $t_r+=,@{problem=(Test-VdParentRows @($t_x.rows | ForEach-Object { @{sid=[string]$_.sid;rights=[int64]$_.rights;type=[string]$_.type} }) ([string]$t_x.owner))} }; $t_out.results=$t_r }
 'plan' { $t_out.plan=(Get-VdInstallPlan $t_case.install $t_case.data 'VeloDesk Device Agent') }
 default { throw 'bad op' }
}
$t_out | ConvertTo-Json -Depth 10 -Compress
