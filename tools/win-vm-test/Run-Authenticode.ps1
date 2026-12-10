<#
 Authenticode evidence for the Device Agent family (TEST ONLY). Throwaway root + leaf, trusted ONLY inside this run and removed afterwards. No owner key, no secrets.
 What it proves on a real Windows machine: signing copies of Endpoint/Device Agent/Launcher/Installer works; under machine-style policy AllSigned the SIGNED agent runs (self-test), the UNSIGNED source, a TAMPERED signed copy
 and a copy from an UNTRUSTED publisher are refused; sources stay byte-identical. What it does NOT prove: a real CA chain, timestamping, EDR/WDAC behaviour, a hardware token.
#>
param([Parameter(Mandatory)][string]$Repo,[Parameter(Mandatory)][string]$Evidence)
$ErrorActionPreference='Stop'; New-Item -ItemType Directory -Force $Evidence | Out-Null
$res=New-Object System.Collections.ArrayList
function Rec($id,$ok,$note){ [void]$res.Add([pscustomobject]@{id=$id;result=$(if($ok){'PASS'}else{'FAIL'});note=$note}); Write-Host ("{0,-8} {1,-5} {2}" -f $id,$(if($ok){'PASS'}else{'FAIL'}),$note) }
$ps=(Get-Command powershell.exe).Source
function RunScript($path,$extra){ # AllSigned in a child process, non-interactive; returns exit code + text
  $ErrorActionPreference='Continue'; $o=& $ps -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File $path @extra 2>&1 | Out-String; return @{code=$LASTEXITCODE;out=$o} }
$src=@('agent\endpoint\VeloDesk-EndpointAgent.ps1','agent\device\VeloDesk-DeviceAgent.ps1','agent\device\VeloDesk-DeviceLauncher.ps1','agent\device\Install-VeloDeskDeviceAgent.ps1')
$before=@{}; foreach($r in $src){ $before[$r]=(Get-FileHash (Join-Path $Repo $r) -Algorithm SHA256).Hash }
$root=New-SelfSignedCertificate -Subject 'CN=VD Authenticode Root' -KeyUsage CertSign,CRLSign -TextExtension @('2.5.29.19={text}CA=true','2.5.29.37={text}1.3.6.1.5.5.7.3.3') -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(3)
$leaf=New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=VD Authenticode Owner' -Signer $root -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(40)
$rogueRoot=New-SelfSignedCertificate -Subject 'CN=VD Rogue Root' -KeyUsage CertSign,CRLSign -TextExtension @('2.5.29.19={text}CA=true','2.5.29.37={text}1.3.6.1.5.5.7.3.3') -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(3)
$rogue=New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=VD Rogue Publisher' -Signer $rogueRoot -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(40)
$cer=Join-Path $Evidence 'root.cer'; Export-Certificate -Cert $root -FilePath $cer | Out-Null; $lcer=Join-Path $Evidence 'leaf.cer'; Export-Certificate -Cert $leaf -FilePath $lcer | Out-Null
$rcer=Join-Path $Evidence 'rogue-root.cer'; Export-Certificate -Cert $rogueRoot -FilePath $rcer | Out-Null
# trust ONLY the owner-like chain (the rogue root is trusted as a chain root but its publisher is NOT in TrustedPublisher: AllSigned must still refuse)
Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath $rcer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath $lcer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
try {
  Push-Location $Repo
  $global:LASTEXITCODE=0
  & .\tools\Sign-VeloDesk.ps1 -Release -Thumbprint $leaf.Thumbprint -IncludeAgent -TimestampServer '' *> (Join-Path $Evidence 'sign.txt')
  $signCode=$LASTEXITCODE; Pop-Location
  Rec 'AS-1' ($signCode -eq 0) "Sign-VeloDesk -Release -IncludeAgent exit=$signCode"
  $same=$true; foreach($r in $src){ if((Get-FileHash (Join-Path $Repo $r) -Algorithm SHA256).Hash -ne $before[$r]){$same=$false} }
  Rec 'AS-2' $same 'the four SOURCE files are byte-identical after signing (only dist\agent copies are signed)'
  $d=Join-Path $Repo 'dist\agent'; $names=$src|ForEach-Object{Split-Path $_ -Leaf}
  $allOk=$true; $det=@(); foreach($n in $names){ $s=Get-AuthenticodeSignature (Join-Path $d $n); $det+="$n=$($s.Status)"; if("$($s.Status)" -in 'HashMismatch','NotSigned','NotSupportedFileFormat' -or $s.SignerCertificate.Thumbprint -ne $leaf.Thumbprint){$allOk=$false} }
  $ch=New-Object Security.Cryptography.X509Certificates.X509Chain; $ch.ChainPolicy.RevocationMode='NoCheck'; [void]$ch.Build($leaf); $chs=@($ch.ChainStatus|ForEach-Object{"$($_.Status)"}) -join ','
  $s0=Get-AuthenticodeSignature (Join-Path $d 'VeloDesk-DeviceAgent.ps1'); Write-Host ('--- AS-3 diag: status='+$s0.Status+' msg='+$s0.StatusMessage); $ch2=New-Object Security.Cryptography.X509Certificates.X509Chain; $ch2.ChainPolicy.RevocationMode='Online'; $ch2.ChainPolicy.ApplicationPolicy.Add((New-Object Security.Cryptography.Oid('1.3.6.1.5.5.7.3.3'))); [void]$ch2.Build($s0.SignerCertificate); Write-Host ('--- chain(online, codesign EKU): '+(@($ch2.ChainStatus|%{$_.Status+': '+$_.StatusInformation.Trim()}) -join ' | ')+' elements='+$ch2.ChainElements.Count+' inRoot='+[bool](Get-ChildItem Cert:\LocalMachine\Root|?{$_.Thumbprint -eq $root.Thumbprint})+' inTP='+[bool](Get-ChildItem Cert:\LocalMachine\TrustedPublisher|?{$_.Thumbprint -eq $leaf.Thumbprint}))
  Rec 'AS-3' $allOk ("all four copies carry the test leaf signature, none NotSigned/HashMismatch (a throwaway chain may show UnknownError; the AllSigned runs below are the real trust test); chain(no revocation)=[$chs]: "+($det -join ', '))
  $cfg=Join-Path $Evidence 'cfg.json'
  $r1=RunScript (Join-Path $d 'VeloDesk-DeviceAgent.ps1') @('-Mode','self-test','-ConfigPath',$cfg)
  $r1.out | Set-Content (Join-Path $Evidence 'signed-selftest.txt')
  Write-Host ('--- AS-4 output: ' + $r1.out.Substring(0,[Math]::Min(700,$r1.out.Length)))
  Rec 'AS-4' ($r1.out -match 'agentVersion') "SIGNED device agent EXECUTES under AllSigned (self-test printed its version; exit=$($r1.code) because the test config is absent)"
  $r2=RunScript (Join-Path $Repo 'agent\device\VeloDesk-DeviceAgent.ps1') @('-Mode','self-test','-ConfigPath',$cfg)
  $r2.out | Set-Content (Join-Path $Evidence 'unsigned-selftest.txt')
  Rec 'AS-5' ($r2.code -ne 0 -and $r2.out -notmatch 'agentVersion' -and $r2.out -match 'not digitally signed|cannot be loaded|AllSigned|signature') "UNSIGNED source is refused under AllSigned (exit=$($r2.code))"
  $t=Join-Path $Evidence 'tampered.ps1'; $txt=[IO.File]::ReadAllText((Join-Path $d 'VeloDesk-DeviceAgent.ps1')); [IO.File]::WriteAllText($t,$txt.Replace("Modes: enroll","Modes: ENROLL"),(New-Object Text.UTF8Encoding($true)))
  $r3=RunScript $t @('-Mode','self-test','-ConfigPath',$cfg)
  Rec 'AS-6' ($r3.code -ne 0 -and $r3.out -notmatch 'agentVersion') "signed copy modified by ONE character is refused (exit=$($r3.code); status $((Get-AuthenticodeSignature $t).Status))"
  # rogue publisher: sign a copy with the untrusted-publisher leaf
  $u=Join-Path $Evidence 'rogue.ps1'; Copy-Item (Join-Path $Repo 'agent\device\VeloDesk-DeviceAgent.ps1') $u
  $x=[IO.File]::ReadAllText($u); [IO.File]::WriteAllText($u,$x.TrimEnd()+"`r`n",(New-Object Text.UTF8Encoding($true)))
  Set-AuthenticodeSignature -FilePath $u -Certificate $rogue -HashAlgorithm SHA256 | Out-Null
  $r4=RunScript $u @('-Mode','self-test','-ConfigPath',$cfg)
  Rec 'AS-7' ($r4.code -ne 0 -and $r4.out -notmatch 'agentVersion') "signed by a publisher that is NOT in TrustedPublisher is refused non-interactively (exit=$($r4.code))"
  # launcher: signed launcher + signed agent under AllSigned must at least parse and refuse cleanly without a config (no crash from the signature layer)
  $r5=RunScript (Join-Path $d 'VeloDesk-DeviceLauncher.ps1') @('-Mode','run-once','-AgentPath',(Join-Path $d 'VeloDesk-DeviceAgent.ps1'),'-ConfigPath',$cfg)
  $r5.out | Set-Content (Join-Path $Evidence 'launcher-signed.txt')
  Write-Host ('--- AS-8 output: ' + $r5.out.Substring(0,[Math]::Min(700,$r5.out.Length)))
  Rec 'AS-8' ($r5.out -notmatch 'not digitally signed|cannot be loaded because') "signed launcher is NOT blocked by AllSigned (it then fails on the missing test config, exit=$($r5.code))"
} finally {
  if((Get-Location).Path -eq $Repo){Pop-Location}
  foreach($c in @($root,$leaf,$rogueRoot,$rogue)){ Get-ChildItem Cert:\CurrentUser\My | ?{$_.Thumbprint -eq $c.Thumbprint} | Remove-Item -Force }
  foreach($st in 'Root','TrustedPublisher'){ Get-ChildItem "Cert:\LocalMachine\$st" | ?{ $_.Subject -like 'CN=VD Authenticode*' -or $_.Subject -like 'CN=VD Rogue*' } | Remove-Item -Force }
}
$res | ConvertTo-Json | Set-Content (Join-Path $Evidence 'results.json')
$fail=@($res|?{$_.result -eq 'FAIL'}).Count; Write-Host "FAIL=$fail"; if($fail){exit 1}; exit 0
