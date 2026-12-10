<#
 Sign-VeloDesk.ps1 - run on YOUR Windows PC (PowerShell 5.1+), from the project root.
 Two modes:
  A) Default (as before, for the demo / first run): creates a self-signed "VeloDesk IT" code-signing certificate once and signs the downloadable .ps1 files under public\.
  B) -Release (owner decision 2026-11-25): signs with YOUR OWN certificate and refuses to create or fall back to a self-signed one.
       Where the key comes from (never from the repository, never as a command-line secret):
         -Thumbprint <40 hex>   or env VD_SIGNING_THUMBPRINT   a certificate already in Cert:\CurrentUser\My (hardware token / non-exportable key: preferred)
         -PfxPath <file>        or env VD_SIGNING_PFX           a .pfx OUTSIDE the project folder; its password ONLY from env VD_SIGNING_PFX_PASSWORD
       The certificate must: have a private key, carry the Code Signing EKU (1.3.6.1.5.5.7.3.3), be valid now and for at least 30 more days. Anything else = refusal, nothing is signed.
       -IncludeAgent also signs a COPY of agent\endpoint\VeloDesk-EndpointAgent.ps1 into dist\agent\ (the source file is never modified: its generated block is drift-checked).
       After signing, every file is re-read and the signer thumbprint + hash status are checked; a mismatch fails the run.
 Common: -TimestampServer (default http://timestamp.digicert.com), -WhatIf-style rehearsal is NOT provided: use the workflow's throwaway certificate for rehearsals.
 Then re-deploy the site. NEXT (sign-then-hash): node tools\seal.mjs  (set VD_SIGNING_KEY to also sign the manifest), then node tools\seal.mjs --check. Never publish a .pfx.
 Usage:  powershell -ExecutionPolicy Bypass -File .\tools\Sign-VeloDesk.ps1 [-Release -Thumbprint <hex>] [-IncludeAgent]
 STATUS: the refusal logic is tested under PowerShell 7 on Linux (tests/sign-script.test.mjs). Real Authenticode signing has NOT been run by anyone yet: the first proof is the rehearsal job in .github/workflows/windows-package.yml (throwaway certificate) and then your first release.
#>
param([switch]$Release,[string]$Thumbprint,[string]$PfxPath,[switch]$IncludeAgent,[string]$TimestampServer='http://timestamp.digicert.com',[string]$Root)
$ErrorActionPreference = "Stop"
$CodeSigningEku = '1.3.6.1.5.5.7.3.3'

# Returns @{ok;reason}. Pure: takes the certificate and a clock.
function Test-VdSigningCert($Cert,[datetime]$Now,[bool]$ReleaseMode=$false,[int]$MinDaysLeft=30){
  if($null -eq $Cert){return @{ok=$false;reason='no_certificate'}}
  if(-not $Cert.HasPrivateKey){return @{ok=$false;reason='no_private_key'}}
  $eku=@(); foreach($e in $Cert.Extensions){ if($e.Oid.Value -eq '2.5.29.37'){ foreach($o in $e.EnhancedKeyUsages){$eku+=$o.Value} } }
  if($eku -notcontains $CodeSigningEku){return @{ok=$false;reason='not_a_code_signing_certificate'}}
  $Now=$Now.ToUniversalTime(); $nb=$Cert.NotBefore.ToUniversalTime(); $na=$Cert.NotAfter.ToUniversalTime()   # compare instants: X509 dates are Local kind, callers may pass UTC
  if($nb -gt $Now){return @{ok=$false;reason='not_yet_valid'}}
  if($na -le $Now){return @{ok=$false;reason='expired'}}
  if($na -lt $Now.AddDays($MinDaysLeft)){return @{ok=$false;reason='expires_too_soon'}}
  # a self-signed certificate (subject = issuer) is not an owner release certificate
  if($Cert.Subject -eq $Cert.Issuer -and $ReleaseMode){return @{ok=$false;reason='self_signed_not_allowed_in_release'}}
  return @{ok=$true;reason='ok'}
}
# Validates the key-source arguments without touching any certificate store. Returns @{ok;reason;source}.
# F7: who may hold a .pfx. Entries = objects with Sid and Type ('Allow'|'Deny'), read from the file's real NTFS ACL (Get-VdAclEntries). Allowed: the current user, SYSTEM, Administrators.
# Any other Allow entry (Users, Authenticated Users, Everyone, another account) refuses. When the ACL cannot be read the answer is refuse (fail closed).
function Test-VdPfxAcl([object[]]$Entries,[string]$CurrentSid){
  if(-not $CurrentSid -or $null -eq $Entries -or $Entries.Count -eq 0){return @{ok=$false;reason='pfx_acl_unverifiable'}}
  $allowed=@($CurrentSid,'S-1-5-18','S-1-5-32-544'); $foreign=@()
  foreach($e in $Entries){ if([string]$e.Type -eq 'Allow' -and ($allowed -notcontains [string]$e.Sid)){ $foreign+=[string]$e.Sid } }
  if($foreign.Count){return @{ok=$false;reason='pfx_acl_too_open';foreign=($foreign -join ',')}}
  return @{ok=$true;reason='ok'}
}
function Get-VdAclEntries([string]$Path){
  try{ $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop; $out=@()
    foreach($a in $acl.Access){ try{$sid=$a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value}catch{$sid='?'}; $out+=[pscustomobject]@{Sid=$sid;Type=[string]$a.AccessControlType} }
    return ,$out }catch{ return $null }
}
function Test-VdKeySource([bool]$Release,[string]$Thumbprint,[string]$PfxPath,[string]$EnvThumbprint,[string]$EnvPfx,[string]$EnvPfxPassword,[string]$ProjectRoot,[bool]$CheckAcl=$false,[object[]]$AclEntries=$null,[string]$CurrentSid=''){
  if(-not $Release){return @{ok=$true;reason='ok';source='default'}}
  $tp=if($Thumbprint){$Thumbprint}else{$EnvThumbprint}; $pfx=if($PfxPath){$PfxPath}else{$EnvPfx}
  if($tp -and $pfx){return @{ok=$false;reason='ambiguous_key_source'}}
  if(-not $tp -and -not $pfx){return @{ok=$false;reason='no_key_source'}}
  if($tp){ if($tp -notmatch '^[0-9A-Fa-f]{40}$'){return @{ok=$false;reason='bad_thumbprint'}}; return @{ok=$true;reason='ok';source='store'} }
  if($pfx -notmatch '\.pfx$|\.p12$'){return @{ok=$false;reason='pfx_wrong_extension'}}
  if(-not (Test-Path -LiteralPath $pfx -PathType Leaf)){return @{ok=$false;reason='pfx_not_found'}}
  $full=[IO.Path]::GetFullPath($pfx); $rootFull=[IO.Path]::GetFullPath($ProjectRoot).TrimEnd('\','/')
  if($full.StartsWith($rootFull+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){return @{ok=$false;reason='pfx_inside_project'}}
  if([string]::IsNullOrEmpty($EnvPfxPassword)){return @{ok=$false;reason='pfx_password_missing'}}
  if($CheckAcl){ $a=Test-VdPfxAcl $AclEntries $CurrentSid; if(-not $a.ok){return @{ok=$false;reason=$a.reason;foreign=$a.foreign}} }
  return @{ok=$true;reason='ok';source='pfx'}
}
# After signing: the file must carry a signature by the expected certificate whose hash matches the content.
function Test-VdSignedFile([string]$Path,[string]$ExpectedThumbprint){
  $s=Get-AuthenticodeSignature -FilePath $Path
  if($null -eq $s.SignerCertificate){return @{ok=$false;reason="not_signed:$($s.Status)"}}
  if($s.SignerCertificate.Thumbprint -ne $ExpectedThumbprint){return @{ok=$false;reason='wrong_signer'}}
  if("$($s.Status)" -in @('HashMismatch','NotSigned','NotSupportedFileFormat','Incompatible')){return @{ok=$false;reason="bad_status:$($s.Status)"}}
  return @{ok=$true;reason='ok';status="$($s.Status)"}
}

if($MyInvocation.InvocationName -eq '.'){return}   # dot-sourced by the tests: functions only, nothing runs

$root = if($Root){$Root}else{Split-Path -Parent $PSScriptRoot}
$files = @("public\health\Collect-VeloDesk.ps1","public\audit\VeloDesk-Export.ps1","public\fix\VeloDesk-Agent.ps1") | ForEach-Object { Join-Path $root $_ } | Where-Object { Test-Path $_ }

$onWin = ($env:OS -eq 'Windows_NT'); $pfxNow = if($PfxPath){$PfxPath}else{$env:VD_SIGNING_PFX}
$aclEntries = $null; $curSid = ''
if($onWin -and $Release -and $pfxNow -and (Test-Path -LiteralPath $pfxNow -PathType Leaf)){ $aclEntries = Get-VdAclEntries $pfxNow; $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
$ks = Test-VdKeySource ([bool]$Release) $Thumbprint $PfxPath $env:VD_SIGNING_THUMBPRINT $env:VD_SIGNING_PFX $env:VD_SIGNING_PFX_PASSWORD $root $onWin $aclEntries $curSid
if(-not $ks.ok){ Write-Host "Refused: $($ks.reason)$(if($ks.foreign){' ('+$ks.foreign+')'}). Nothing was signed." -ForegroundColor Red; exit 2 }

if($Release){
  if($ks.source -eq 'store'){
    $tp=$(if($Thumbprint){$Thumbprint}else{$env:VD_SIGNING_THUMBPRINT}).ToUpperInvariant()
    $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $tp } | Select-Object -First 1
  } else {
    $pfx=if($PfxPath){$PfxPath}else{$env:VD_SIGNING_PFX}
    $sec=ConvertTo-SecureString $env:VD_SIGNING_PFX_PASSWORD -AsPlainText -Force
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($pfx,$sec,[System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
  }
  $chk = Test-VdSigningCert $cert (Get-Date) $true
  if(-not $chk.ok){ Write-Host "Refused: certificate check failed ($($chk.reason)). Nothing was signed." -ForegroundColor Red; exit 2 }
} else {
  $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -eq "CN=VeloDesk IT" -and $_.NotAfter -gt (Get-Date).AddDays(30) } | Select-Object -First 1
  if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=VeloDesk IT" -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(3)
    Write-Host "Created certificate $($cert.Thumbprint)"
  }
}
Export-Certificate -Cert $cert -FilePath (Join-Path $root "public\assets\VeloDesk-IT-signing.cer") -Force | Out-Null

$agentCopies=@()
if($IncludeAgent){
  # Endpoint Agent + the Device Agent family (agent, launcher, installer). Only COPIES in dist\agent\ are signed: the sources stay byte-identical (the generated core block is drift-checked).
  $dst = Join-Path $root "dist\agent"
  $srcs = @("agent\endpoint\VeloDesk-EndpointAgent.ps1","agent\device\VeloDesk-DeviceAgent.ps1","agent\device\VeloDesk-DeviceLauncher.ps1","agent\device\Install-VeloDeskDeviceAgent.ps1")
  foreach($rel in $srcs){ if(-not (Test-Path (Join-Path $root $rel))){ Write-Host "Refused: $rel is missing. Nothing was signed." -ForegroundColor Red; exit 2 } }
  New-Item -ItemType Directory -Force -Path $dst | Out-Null
  foreach($rel in $srcs){ $copy = Join-Path $dst (Split-Path $rel -Leaf); Copy-Item -LiteralPath (Join-Path $root $rel) -Destination $copy -Force; $agentCopies += $copy }
}

$bad = 0
foreach ($f in (@($files) + $agentCopies)) {
  # Authenticode signing needs a consistent encoding: re-save as UTF-8 with BOM first.
  $txt = [IO.File]::ReadAllText($f)
  $txt = $txt -replace "(?s)\r?\n# SIG # Begin signature block.*$", ""
  [IO.File]::WriteAllText($f, $txt.TrimEnd() + "`r`n", (New-Object Text.UTF8Encoding($true)))
  $ts = @{}; if($TimestampServer){ $ts.TimestampServer = $TimestampServer }   # empty = no timestamp (rehearsals without internet); a release should always timestamp
  $r = Set-AuthenticodeSignature -FilePath $f -Certificate $cert -HashAlgorithm SHA256 @ts
  $v = Test-VdSignedFile $f $cert.Thumbprint
  Write-Host ("{0,-34} {1,-14} {2}" -f (Split-Path $f -Leaf), $r.Status, $(if($v.ok){'verified'}else{'FAILED: ' + $v.reason}))
  if(-not $v.ok){ $bad++ }
}
if($bad -gt 0){ Write-Host "$bad file(s) failed verification after signing. Do NOT publish." -ForegroundColor Red; exit 3 }

$sums = foreach ($f in $files) { $h = (Get-FileHash $f -Algorithm SHA256).Hash.ToLower(); "$h  $(($f.Substring($root.Length+1)) -replace '\\','/')" }
$sums | Set-Content (Join-Path $root "public\SHA256SUMS.txt") -Encoding ascii
if($agentCopies.Count){ ($agentCopies | ForEach-Object { (Get-FileHash $_ -Algorithm SHA256).Hash.ToLower() + "  " + (Split-Path $_ -Leaf) }) | Set-Content (Join-Path (Split-Path $agentCopies[0]) "SHA256SUMS.txt") -Encoding ascii }
Write-Host "`nCertificate thumbprint (publish this on your site): $($cert.Thumbprint)"
Write-Host "Done. NEXT (sign-then-hash): node tools\seal.mjs   (hashes the FINAL signed files into public\MANIFEST.json; set VD_SIGNING_KEY to also sign it), then node tools\seal.mjs --check. Hashes: public\SHA256SUMS.txt."
