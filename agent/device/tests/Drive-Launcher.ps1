# Test driver for the Launcher (pure file logic; NOT a Windows test).
param([Parameter(Mandatory)][string]$CasePath)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\VeloDesk-DeviceLauncher.ps1')
$t_case=Get-Content -Raw -Encoding UTF8 -LiteralPath $CasePath | ConvertFrom-Json; $t_out=@{}
switch($t_case.op){
 'checks' { $t_a=Join-Path $t_case.dir 'agent.ps1'; $t_res=@()
   if($null -ne $t_case.agent){ [System.IO.File]::WriteAllBytes($t_a,[System.Text.Encoding]::UTF8.GetBytes([string]$t_case.agent)) }; if($null -ne $t_case.prev){ [System.IO.File]::WriteAllBytes($t_a+'.prev',[System.Text.Encoding]::UTF8.GetBytes([string]$t_case.prev)) }
   if($null -ne $t_case.marker){ Set-Content -LiteralPath (Join-Path $t_case.dir 'update-pending-health.txt') -Value ([string]$t_case.marker) -Encoding ASCII }
   for($t_i=0;$t_i -lt [int]$t_case.times;$t_i++){ $t_v=Invoke-VdLaunchChecks $t_case.mode $t_a $t_case.dir; $t_mk=Join-Path $t_case.dir 'update-pending-health.txt'
     $t_res+=,@{verdict=$t_v;agent=$(if(Test-Path -LiteralPath $t_a){[System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($t_a))}else{$null});marker=$(if(Test-Path -LiteralPath $t_mk){(Get-Content -LiteralPath $t_mk -Encoding ASCII | Select-Object -First 1)}else{$null});leftovers=@(Get-ChildItem -LiteralPath $t_case.dir -Force | Where-Object { $_.Name -like '*.restore-*' } | ForEach-Object Name).Count} }
   $t_out.results=$t_res; $t_out.log=$(if(Test-Path -LiteralPath (Join-Path $t_case.dir 'agent.log')){ Get-Content -Raw -LiteralPath (Join-Path $t_case.dir 'agent.log') } else { '' }) }
 default { throw 'bad op' }
}
$t_out | ConvertTo-Json -Depth 8 -Compress
