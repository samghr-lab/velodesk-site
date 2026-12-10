<#
 ONE owner session for everything that needs YOUR machine (TEST ONLY): W4-5 (TPM) + W8-3 (WDAC / AppLocker / EDR / domain inventory and probes). Run ELEVATED in Windows PowerShell 5.1 on your VM.
 BEFORE: take a Snapshot / checkpoint. Requirements: Node 22 on the VM, this repo checked out. Optional: a signed agent copy (dist\agent\VeloDesk-DeviceAgent.ps1 from Sign-VeloDesk.ps1) to probe signed-code policies.
 It uses throwaway keys/certificates only (removed at the end), changes no policy, installs nothing, adds no AV/EDR exclusion. Takes ~10 minutes.
 usage: .\Run-Owner-Session.ps1 -Repo C:\velodesk-site -Work C:\vdtest -SnapshotTaken [-SignedAgentPath <path>]
 OUTPUT: <Work>\evidence\SUMMARY.txt (what was OBSERVED) + folders per test. Send me SUMMARY.txt (and, if you wish, the folder). This script NEVER declares S5 closed and never prints PASS for W8-3.
#>
param([Parameter(Mandatory)][string]$Repo,[Parameter(Mandatory)][string]$Work,[switch]$SnapshotTaken,[string]$SignedAgentPath)
$ErrorActionPreference='Continue'
if(-not $SnapshotTaken){ 'Refused: take a Snapshot first and re-run with -SnapshotTaken.'; exit 2 }
$id=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent(); if(-not $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){ 'Refused: run elevated.'; exit 2 }
if($PSVersionTable.PSVersion.Major -ne 5){ 'Refused: use Windows PowerShell 5.1 (powershell.exe).'; exit 2 }
if(-not (Get-Command node -ErrorAction SilentlyContinue)){ 'Refused: Node is required.'; exit 2 }
$ev=Join-Path $Work 'evidence'; $cfg=Join-Path $Work 'cfg'; $pki=Join-Path $Work 'pki'; New-Item -ItemType Directory -Force -Path $ev,$cfg,$pki | Out-Null
$sum=New-Object System.Collections.ArrayList; function S($t){ [void]$sum.Add($t); Write-Host $t }
S ("session {0} on {1} ({2})" -f (Get-Date -Format s),$env:COMPUTERNAME,(Get-CimInstance Win32_OperatingSystem).Caption)
$agent=Join-Path $Repo 'agent\device\VeloDesk-DeviceAgent.ps1'
# 1) TPM
try{ $t=Get-Tpm; S ("TPM: present={0} ready={1} (W4-5 needs both)" -f $t.TpmPresent,$t.TpmReady) }catch{ S 'TPM: Get-Tpm failed' }
& (Join-Path $Repo 'tools\win-vm-test\New-TestPki.ps1') -OutDir $pki | Out-Null
node (Join-Path $Repo 'tools\win-vm-test\make-test-config.mjs') $cfg | Out-Null
$r=& (Join-Path $Repo 'tools\win-vm-test\Test-Tpm-Owner.ps1') -Inputs (Join-Path $cfg 'inputs.json') -Pki $pki -Evidence (Join-Path $ev 'w4-5-tpm') 2>&1 | Out-String
S ('W4-5 OBSERVED: ' + ((($r.Trim() -split "`r?`n") | Select-Object -Last 3) -join ' | '))
# 2) W8-3
$args2=@{AgentPath=$agent;Evidence=(Join-Path $ev 'w8-3-policy')}; if($SignedAgentPath){ $args2.SignedAgentPath=$SignedAgentPath }
$r2=& (Join-Path $Repo 'tools\win-vm-test\Test-Policy-Owner.ps1') @args2 2>&1 | Out-String; S $r2.Trim()
# cleanup of throwaway material (keys/certs): the evidence keeps only logs
Remove-Item -Recurse -Force $pki,$cfg -ErrorAction SilentlyContinue
S 'cleanup: throwaway PKI and test keys deleted. Record verdicts BY HAND: W4-5 (Passed/Failed/Blocked), W8-3 (Passed/Failed/Blocked by policy). S5 stays open until the owner closes it.'
$sum | Set-Content (Join-Path $ev 'SUMMARY.txt'); "Done. Send $ev\SUMMARY.txt"
