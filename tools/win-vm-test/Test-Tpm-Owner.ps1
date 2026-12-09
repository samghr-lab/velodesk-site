<#
 OWNER SCRIPT for W4-5 (TEST ONLY): run ELEVATED in Windows PowerShell 5.1 on a VM WITH vTPM (take a snapshot first) or on hardware. Uses throwaway keys only; deletes them at the end.
 It checks: Get-Tpm ready, a P-256 key created in "Microsoft Platform Crypto Provider" through the agent's -Tpm path, the key listed in that provider, a signature made with it, and the enrolment record keyStorage=tpm / keyStorageAttested=false against the test platform.
 usage: .\Test-Tpm-Owner.ps1 -Inputs <inputs.json> -Pki <pki dir> -Evidence <dir>
#>
param([Parameter(Mandatory)][string]$Inputs,[Parameter(Mandatory)][string]$Pki,[Parameter(Mandatory)][string]$Evidence)
$ErrorActionPreference='Continue'; New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$t=Get-Tpm; $t | Out-String | Set-Content (Join-Path $Evidence 'tpm.txt')
if(-not ($t.TpmPresent -and $t.TpmReady)){ 'BLOCKED: no ready TPM on this machine'; exit 3 }
$in=Get-Content -Raw $Inputs | ConvertFrom-Json; $PkiInfo=Get-Content -Raw (Join-Path $Pki 'pki.json') | ConvertFrom-Json; $pass=(Get-Content -Raw (Join-Path $Pki 'pfx.pass')).Trim()
$work=Join-Path $Evidence 'work'; New-Item -ItemType Directory -Force -Path $work | Out-Null; $ready=Join-Path $work 'ready.json'; $key='VeloDesk-TEST-TPM'; $csp='Microsoft Platform Crypto Provider'
Import-Certificate -FilePath (Join-Path $Pki 'ca.cer') -CertStoreLocation Cert:\LocalMachine\Root | Out-Null; $env:VELODESK_TEST_PLATFORM='1'
$p=Start-Process node -ArgumentList @("`"$($in.repoRoot)\tools\win-vm-test\test-platform.mjs`"",'--dir',"`"$(Split-Path -Parent $in.configPath)`"",'--pfx',"`"$Pki\server.pfx`"",'--pass',$pass,'--hostname',$env:COMPUTERNAME.ToLowerInvariant(),'--port','8443','--control','8444','--ready',"`"$ready`"") -PassThru -WindowStyle Hidden
for($i=0;$i -lt 100 -and -not (Test-Path $ready);$i++){ Start-Sleep -Milliseconds 200 }; $info=Get-Content -Raw $ready | ConvertFrom-Json
function Ctl($path,$b=@{}){ Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$($info.control)$path" -Headers @{'x-test-control'=$info.secret} -ContentType 'application/json' -Body ($b|ConvertTo-Json -Compress) }
try{
 $c=Get-Content -Raw $in.configPath | ConvertFrom-Json; [void]$c.PSObject.Properties.Remove('deviceId'); $cfg="$work\agent.json"; [IO.File]::WriteAllText($cfg,($c|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
 [IO.File]::WriteAllText("$work\enroll.token",(Ctl '/control/token').token,[Text.Encoding]::ASCII)
 $o=& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File $in.agentPath -Mode enroll -ConfigPath $cfg -KeyName $key -Tpm 2>&1 | Out-String
 $st=Ctl '/control/state'; $keys=(certutil -user -csp $csp -key 2>&1 | Out-String); $rec=@($st.records)[-1]
 "agent output:`n$o`nplatform record:`n$($rec|ConvertTo-Json -Compress)`nPlatform Crypto Provider keys:`n$keys" | Set-Content (Join-Path $Evidence 'tpm-enroll.txt')
 $inTpm=$keys -match [regex]::Escape($key); $ok=$inTpm -and $rec -and "$($rec.keyStorage)" -eq 'tpm' -and "$($rec.keyStorageAttested)" -eq 'False'
 if($ok){ 'PASS: key present in the Platform Crypto Provider, platform record keyStorage=tpm keyStorageAttested=false (self-reported, NOT attested)' } else { "FAIL: inTpmProvider=$inTpm record=$($rec|ConvertTo-Json -Compress)" }
}finally{ certutil -user -csp $csp -delkey $key 2>&1 | Out-Null; try{ Ctl '/control/shutdown' | Out-Null }catch{}; if(-not $p.HasExited){ $p.Kill() }; Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $PkiInfo.caThumbprint } | Remove-Item -Force }
