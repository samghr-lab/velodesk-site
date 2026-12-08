# TEST ONLY. Creates a throwaway CA, a server certificate for localhost signed by it, and a separate SELF-SIGNED localhost certificate (not chained to the CA).
# Nothing is left in any certificate store: everything is exported to <OutDir> (server.pfx, rogue.pfx, ca.cer, pfx.pass) and removed from CurrentUser\My. Run in Windows PowerShell 5.1. Delete OutDir after the test.
param([Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference='Stop'; New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$pw=-join ((48..57)+(65..90)+(97..122) | Get-Random -Count 24 | ForEach-Object {[char]$_}); $sec=ConvertTo-SecureString $pw -AsPlainText -Force; Set-Content -LiteralPath (Join-Path $OutDir 'pfx.pass') -Value $pw -Encoding ASCII
$na=(Get-Date).AddDays(2); $store='Cert:\CurrentUser\My'
$ca=New-SelfSignedCertificate -Type Custom -Subject 'CN=VeloDesk TEST CA (throwaway)' -KeyAlgorithm ECDSA_nistP256 -KeyUsage CertSign,CRLSign -TextExtension @('2.5.29.19={critical}{text}ca=true') -CertStoreLocation $store -NotAfter $na
$srv=New-SelfSignedCertificate -Subject 'CN=localhost' -DnsName 'localhost' -KeyAlgorithm ECDSA_nistP256 -KeyExportPolicy Exportable -Signer $ca -CertStoreLocation $store -NotAfter $na
$rogue=New-SelfSignedCertificate -Subject 'CN=localhost' -DnsName 'localhost' -KeyAlgorithm ECDSA_nistP256 -KeyExportPolicy Exportable -CertStoreLocation $store -NotAfter $na
Export-Certificate -Cert $ca -FilePath (Join-Path $OutDir 'ca.cer') | Out-Null
Export-PfxCertificate -Cert $srv -FilePath (Join-Path $OutDir 'server.pfx') -Password $sec -CryptoAlgorithmOption AES256_SHA256 | Out-Null
Export-PfxCertificate -Cert $rogue -FilePath (Join-Path $OutDir 'rogue.pfx') -Password $sec -CryptoAlgorithmOption AES256_SHA256 | Out-Null
$info=@{caThumbprint=$ca.Thumbprint;serverThumbprint=$srv.Thumbprint;rogueThumbprint=$rogue.Thumbprint}
foreach($c in @($ca,$srv,$rogue)){ Remove-Item -LiteralPath "$store\$($c.Thumbprint)" -DeleteKey -Force -ErrorAction SilentlyContinue }
$info | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutDir 'pki.json') -Encoding ASCII; $info | ConvertTo-Json
