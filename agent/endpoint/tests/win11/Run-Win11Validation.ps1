<# Windows 11 validation harness (TEST ONLY, isolated from production code). It never edits the Agent, the fixes, the trees or /demo.
   It runs on a GitHub-hosted Windows 11 runner (a CI runner, NOT a VM owned by the owner, NO snapshot). Every result is printed as: [CLASS] id :: what :: detail
   Classes: PASS / FAIL / BLOCKED / NOT_TESTED / INCONCLUSIVE / INFO.  Run in Windows PowerShell 5.1 as Administrator.
   Sections (-Only): env, sysprot, acl, core, fixes, sec, sfc, network, phase3, p3int, p3proxy, p3net, p3netfault #>
param([Parameter(Mandatory)][string]$Only,[Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference='Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$root=(Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path
$agent=Join-Path $root 'agent\endpoint\VeloDesk-EndpointAgent.ps1'
$ps=(Get-Process -Id $PID).Path
function Rec($id,$cls,$what,$detail){ Write-Host ("[{0}] {1} :: {2} :: {3}" -f $cls,$id,$what,$detail) }
function Svc($n){ $s=Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue; if($s){ "{0}/{1}/pid={2}/start={3}" -f $n,$s.State,$s.ProcessId,$s.StartMode } else { "$n/absent" } }
$tag='vdw11'; $runId='rn_'+('c'*32); $nonce=('M'*43); $dev='dv_'+('d'*32)
function Run-Agent([string]$mode,[string]$answer,[string]$rule,[string]$out,[string]$extra=''){
  $a=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$agent,'-Mode',$mode,'-RestoreRule',$rule,'-KeyName',$tag,'-RunId',$runId,'-Nonce',$nonce,'-DeviceId',$dev,'-OutFile',$out)
  if($extra){ $a+=($extra -split ' ') }
  $o=$answer | & $ps @a 2>&1 | Out-String
  return @{code=$LASTEXITCODE;out=$o}
}
function Ensure-Enroll{ $e=Join-Path $OutDir 'enroll.json'; if(-not (Test-Path $e)){ $null=('x' | & $ps -NoProfile -ExecutionPolicy Bypass -File $agent -Mode enroll -EnrollmentToken ('T'*43) -KeyName $tag -OutFile $e 2>&1) }; return $e }
function Verify([string]$f,[string[]]$more=@()){ $e=Ensure-Enroll; $o=& node (Join-Path $root 'tools\verify-agent-result.mjs') $f $e @more 2>&1 | Out-String; return @{code=$LASTEXITCODE;out=$o.Trim()} }
function RP-List{ (Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Select-Object -Last 5 | ForEach-Object { "{0}:{1}" -f $_.SequenceNumber,$_.Description }) -join ' | ' }

switch($Only){
'env' {
  $os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem
  Rec 'ENV-01' 'INFO' 'operating system' ("{0} | version {1} | build {2} | ProductType={3} (1=client workstation, 3=server) | SKU={4} | arch={5}" -f $os.Caption,$os.Version,$os.BuildNumber,$os.ProductType,$os.OperatingSystemSKU,$os.OSArchitecture)
  Rec 'ENV-02' 'INFO' 'hardware/virtualization' ("{0} {1} | HypervisorPresent={2} | RAM={3}GB | cpu={4}" -f $cs.Manufacturer,$cs.Model,$cs.HypervisorPresent,[math]::Round($cs.TotalPhysicalMemory/1GB,1),$env:PROCESSOR_ARCHITECTURE)
  Rec 'ENV-03' 'INFO' 'PowerShell' ("5.1 host: {0} edition {1}" -f $PSVersionTable.PSVersion,$PSVersionTable.PSEdition)
  $p7=Get-Command pwsh -ErrorAction SilentlyContinue; if($p7){ Rec 'ENV-04' 'INFO' 'PowerShell 7' ((& pwsh -NoProfile -Command '$PSVersionTable.PSVersion.ToString()') -join '') } else { Rec 'ENV-04' 'INFO' 'PowerShell 7' 'not found' }
  Rec 'ENV-05' 'INFO' 'identity' ("{0} admin={1}" -f [Security.Principal.WindowsIdentity]::GetCurrent().Name,([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))
  Rec 'ENV-06' 'INFO' 'node' ((& node --version) -join '')
  try{ $t=Get-Tpm; Rec 'ENV-07' 'INFO' 'TPM' ("present={0} ready={1}" -f $t.TpmPresent,$t.TpmReady) }catch{ Rec 'ENV-07' 'INFO' 'TPM' "query failed: $($_.Exception.Message)" }
  Rec 'ENV-08' 'INFO' 'services of interest' ((@('Audiosrv','Spooler','wuauserv','bits','VSS','srservice','WinDefend','TrustedInstaller') | ForEach-Object { Svc $_ }) -join ' ; ')
  Rec 'ENV-09' 'INFO' 'explorer / session' ("explorer processes={0}; session id={1}; interactive={2}" -f @(Get-Process explorer -ErrorAction SilentlyContinue).Count,(Get-Process -Id $PID).SessionId,[Environment]::UserInteractive)
  Rec 'ENV-10' 'INFO' 'network' ((Get-NetIPConfiguration | ForEach-Object { "{0} gw={1} dns={2}" -f $_.InterfaceAlias,($_.IPv4DefaultGateway.NextHop -join ','),($_.DNSServer.ServerAddresses -join ',') }) -join ' ; ')
  Rec 'ENV-11' 'INFO' 'disk C:' ((Get-PSDrive C | ForEach-Object { "free={0}GB used={1}GB" -f [math]::Round($_.Free/1GB,1),[math]::Round($_.Used/1GB,1) }))
}
'sysprot' {
  Rec 'SP-00' 'INFO' 'restore points BEFORE' (RP-List)
  try{ Enable-ComputerRestore -Drive 'C:\' -ErrorAction Stop; Rec 'SP-01' 'PASS' 'Enable-ComputerRestore C:\' 'System Protection enabled' }catch{ Rec 'SP-01' 'FAIL' 'Enable-ComputerRestore C:\' $_.Exception.Message }
  Rec 'SP-02' 'INFO' 'vssadmin resize' ((& vssadmin resize shadowstorage /for=C: /on=C: /maxsize=8GB 2>&1 | Out-String).Trim())
  try{ Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -Name SystemRestorePointCreationFrequency -Value 0 -Type DWord -ErrorAction Stop; Rec 'SP-03' 'INFO' 'test-only setting' 'SystemRestorePointCreationFrequency=0 (so the 24h throttle does not hide a restore point on a throwaway runner)' }catch{ Rec 'SP-03' 'INFO' 'test-only setting' $_.Exception.Message }
  try{ Checkpoint-Computer -Description 'VeloDesk-Win11-baseline' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop; Rec 'SP-04' 'PASS' 'Checkpoint-Computer baseline' 'created' }catch{ Rec 'SP-04' 'FAIL' 'Checkpoint-Computer baseline' $_.Exception.Message }
  Rec 'SP-05' 'INFO' 'restore points AFTER' (RP-List)
  Rec 'SP-06' 'NOT_TESTED' 'restoring the machine from the restore point' 'a restore needs a reboot of the runner and cannot be driven or observed from inside one job; no VM snapshot exists on a GitHub-hosted runner'
}
'acl' {
  # F7 verification of the FIXED code on real Windows: tools/seal.mjs --gen-key must (a) succeed only where the folder is safe and then really protect the file, (b) refuse elsewhere and leave no key,
  # (c) refuse to USE a key others can read, and Sign-VeloDesk.ps1 must refuse a .pfx others can read. Verdicts rest on ACLs and a live access test by a standard user, never on chmod.
  $pw='Vd!'+[guid]::NewGuid().ToString('N').Substring(0,14)+'aA1'; $sec=ConvertTo-SecureString $pw -AsPlainText -Force; $cred=$null
  try{ if(Get-LocalUser vdtest -ErrorAction SilentlyContinue){ Remove-LocalUser vdtest }; New-LocalUser -Name vdtest -Password $sec -PasswordNeverExpires -AccountNeverExpires | Out-Null; $cred=New-Object System.Management.Automation.PSCredential('.\vdtest',$sec); Rec 'ACL-00' 'INFO' 'unprivileged local test user' 'vdtest created (standard user, not in Administrators)' }catch{ Rec 'ACL-00' 'INCONCLUSIVE' 'unprivileged local test user' $_.Exception.Message }
  function Live([string]$id,[string]$f,[string]$expect){
    if(-not $cred){ Rec $id 'INCONCLUSIVE' 'live access test' 'no test user'; return }
    $probe=Join-Path $OutDir ("probe-$id.txt"); $err=Join-Path $OutDir ("probe-$id.err"); Remove-Item $probe -ErrorAction SilentlyContinue
    $cmd="try{ `$t=Get-Content -LiteralPath '$f' -TotalCount 1 -ErrorAction Stop; 'READABLE' }catch{ 'DENIED: '+`$_.Exception.GetType().Name }"
    try{ $p=Start-Process -FilePath powershell.exe -ArgumentList @('-NoProfile','-Command',$cmd) -Credential $cred -WorkingDirectory $env:SystemRoot -RedirectStandardOutput $probe -RedirectStandardError $err -Wait -PassThru -NoNewWindow -ErrorAction Stop
      $res=(Get-Content $probe -ErrorAction SilentlyContinue) -join ' '
      if($res -match 'READABLE'){ Rec $id $(if($expect -eq 'READABLE'){'INFO'}else{'FAIL'}) 'standard user can READ the file' ($f) }
      elseif($res -match 'DENIED'){ Rec $id $(if($expect -eq 'DENIED'){'PASS'}else{'INFO'}) 'standard user is DENIED reading the file' $res }
      else { Rec $id 'INCONCLUSIVE' 'live access test produced no verdict' ("out=[$res] err=[$((Get-Content $err -ErrorAction SilentlyContinue) -join ' ')] exit=$($p.ExitCode)") }
    }catch{ Rec $id 'INCONCLUSIVE' 'live access test could not run' $_.Exception.Message }
  }
  function Aces([string]$f){ ((Get-Acl $f).Access | ForEach-Object { try{$sid=$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value}catch{$sid='?'}; "{0}[{1}] {2} {3} inh={4}" -f $_.IdentityReference,$sid,$_.AccessControlType,$_.FileSystemRights,$_.IsInherited }) -join ' || ' }
  $node=(Get-Command node).Source; $seal=Join-Path $root 'tools\seal.mjs'
  $locs=[ordered]@{ 'profile-temp'=$env:TEMP; 'profile-documents'=[Environment]::GetFolderPath('MyDocuments'); 'runner-temp'=$env:RUNNER_TEMP; 'c-root-folder'='C:\vd-keys' }
  foreach($k in $locs.Keys){
    $dir=Join-Path $locs[$k] ('vd-key-'+[guid]::NewGuid().ToString('N').Substring(0,6)); $key=Join-Path $dir 'velodesk-manifest-private.pem'
    $o=(& $node $seal --gen-key $dir 2>&1 | Out-String).Trim(); $code=$LASTEXITCODE; Write-Host "SEAL-OUTPUT[$k] exit=$code :: $o"
    $safe = ($k -like 'profile-*')
    if($safe){
      if($code -eq 0 -and (Test-Path $key)){ Rec "ACL-$k-gen" 'PASS' 'gen-key succeeded in a user-profile folder' "exit=0" }else{ Rec "ACL-$k-gen" 'FAIL' 'gen-key should succeed in a user-profile folder' "exit=$code $o" }
      if(Test-Path $key){ $acl=Get-Acl $key; Rec "ACL-$k-aces" 'INFO' 'ACEs of the generated key' ("owner=$($acl.Owner) protected=$($acl.AreAccessRulesProtected) :: "+(Aces $key))
        $bad=@($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' } | ForEach-Object { try{$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value}catch{'?'} } | Where-Object { $_ -notin @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18') })
        Rec "ACL-$k-acl" $(if($acl.AreAccessRulesProtected -and $bad.Count -eq 0){'PASS'}else{'FAIL'}) 'ACL is protected and names only the owner and SYSTEM' ("foreign=[$($bad -join ',')] protected=$($acl.AreAccessRulesProtected)")
        Live "ACL-$k-live" $key 'DENIED'
        $u=(& $node -e "import('file:///'+process.argv[1].replace(/\\/g,'/')).then(m=>{m.assertKeyUsable(process.argv[2]);console.log('USABLE')}).catch(e=>{console.log('REFUSED '+e.message);process.exit(1)})" (Join-Path $root 'lib\integrity\key-acl.mjs') $key 2>&1 | Out-String).Trim()
        Rec "ACL-$k-usable" $(if($u -match 'USABLE'){'PASS'}else{'FAIL'}) 'assertKeyUsable accepts the key it just made' $u }
    } else {
      Rec "ACL-$k-gen" $(if($code -eq 2 -and $o -match 'key_protection_insufficient'){'PASS'}else{'FAIL'}) 'gen-key REFUSES in a folder other users can write to' "exit=$code :: $o"
      Rec "ACL-$k-nokey" $(if(-not (Test-Path $key)){'PASS'}else{'FAIL'}) 'no private key file was left behind' "exists=$(Test-Path $key)"
      if(Test-Path $key){ Live "ACL-$k-leak" $key 'READABLE' }
    }
  }
  # (c) a key that ALREADY sits in a broad-ACL folder (made by any other tool): the baseline exposure, and the use-check must refuse it
  $bd='C:\vd-keys\existing'; New-Item -ItemType Directory -Force $bd | Out-Null; $bk=Join-Path $bd 'existing-private.pem'; Set-Content $bk '-----BEGIN PRIVATE KEY-----' 
  Rec 'ACL-existing-aces' 'INFO' 'ACEs of a plainly written key in a broad folder' (Aces $bk)
  Live 'ACL-existing-live' $bk 'READABLE'
  $u=(& $node -e "import('file:///'+process.argv[1].replace(/\\/g,'/')).then(m=>{m.assertKeyUsable(process.argv[2]);console.log('USABLE')}).catch(e=>{console.log('REFUSED '+e.message);process.exit(1)})" (Join-Path $root 'lib\integrity\key-acl.mjs') $bk 2>&1 | Out-String).Trim()
  Rec 'ACL-existing-use' $(if($u -match 'REFUSED'){'PASS'}else{'FAIL'}) 'seal refuses to USE a key that others can read' $u
  # (d) the Sign-VeloDesk.ps1 .pfx check on a real certificate file
  try{
    $cert=New-SelfSignedCertificate -Subject 'CN=VeloDesk Test Sign' -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(90)
    $pfxPw=ConvertTo-SecureString 'Pfx-Test-Pw-1!' -AsPlainText -Force; $pfx='C:\vd-keys\existing\test.pfx'; Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $pfxPw | Out-Null
    $env:VD_SIGNING_PFX_PASSWORD='Pfx-Test-Pw-1!'
    $o=(& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\Sign-VeloDesk.ps1') -Release -PfxPath $pfx 2>&1 | Out-String).Trim(); $c=$LASTEXITCODE
    Rec 'ACL-pfx-open' $(if($c -eq 2 -and $o -match 'pfx_acl_too_open'){'PASS'}else{'FAIL'}) 'Sign-VeloDesk.ps1 refuses a .pfx others can read' "exit=$c :: $o"
    $acl=New-Object Security.AccessControl.FileSecurity; $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))){ $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow'))) }
    Set-Acl -LiteralPath $pfx -AclObject $acl; Rec 'ACL-pfx-lock-cmd' 'INFO' 'owner+SYSTEM only (Set-Acl, protected)' (Aces $pfx)
    $o=(& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\Sign-VeloDesk.ps1') -Release -PfxPath $pfx 2>&1 | Out-String).Trim(); $c=$LASTEXITCODE
    Rec 'ACL-pfx-locked' $(if($o -notmatch 'pfx_acl'){'PASS'}else{'FAIL'}) 'after locking the .pfx ACL the ACL check no longer refuses (a later, different refusal such as self-signed-in-release is expected and fine)' "exit=$c :: $o"
    Remove-Item $pfx -Force -ErrorAction SilentlyContinue; Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -ErrorAction SilentlyContinue
  }catch{ Rec 'ACL-pfx' 'INCONCLUSIVE' 'pfx ACL test could not run' $_.Exception.Message }
  Rec 'ACL-90' 'INFO' 'device key (CNG)' 'the Agent device key is a user-scope CNG key (ExportPolicy None, verified in the core step); its protection comes from the per-user key store ACLs, which this step does not enumerate'
  Get-LocalUser vdtest -ErrorAction SilentlyContinue | Remove-LocalUser -ErrorAction SilentlyContinue
}
'core' {
  $o=& $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'agent\endpoint\tests\Test-AgentWindows.ps1') -OutDir (Join-Path $OutDir 'vd-win') 2>&1 | Out-String
  Write-Host $o; Rec 'CORE-01' $(if($LASTEXITCODE -eq 0){'PASS'}else{'FAIL'}) 'Test-AgentWindows.ps1 (CNG key, signed round trip, e2e cancel/dns/printer, service guard)' "exit=$LASTEXITCODE"
  $d=Join-Path $OutDir 'vd-win'
  $v=@( @('cng-signed.json','pub.pem',@()), @('e2e-cancel.json','enroll.json',@('--expect-status','cancelled')), @('e2e-dns.json','enroll.json',@('--expect-status','inconclusive')) )
  foreach($x in $v){ $r=& node (Join-Path $root 'tools\verify-agent-result.mjs') (Join-Path $d $x[0]) (Join-Path $d $x[1]) @($x[2]) 2>&1 | Out-String; Rec "CORE-V-$($x[0])" $(if($LASTEXITCODE -eq 0){'PASS'}else{'FAIL'}) 'Node verification of a Windows-produced result' $r.Trim() }
  foreach($rule in 'log_override','block'){ $f=Join-Path $d $(if($rule -eq 'block'){'e2e-printer-block.json'}else{'e2e-printer.json'}); $r=& node (Join-Path $root 'tools\verify-agent-result.mjs') $f (Join-Path $d 'enroll.json') --rule $rule --require-restore-evidence 2>&1 | Out-String; Rec "CORE-V-printer-$rule" $(if($LASTEXITCODE -eq 0){'PASS'}else{'FAIL'}) 'Node verification (printer, restore evidence required)' $r.Trim() }
  # tamper / wrong key (real Windows-produced bytes, server verifier)
  $src=Join-Path $d 'e2e-dns.json'; $txt=[IO.File]::ReadAllText($src)
  $t1=Join-Path $OutDir 'tampered.json'; [IO.File]::WriteAllText($t1,$txt.Replace('"inconclusive"','"success"'))
  $r=& node (Join-Path $root 'tools\verify-agent-result.mjs') $t1 (Join-Path $d 'enroll.json') 2>&1 | Out-String; Rec 'CORE-T-01' $(if($LASTEXITCODE -ne 0){'PASS'}else{'FAIL'}) 'a result changed after signing is REJECTED by the server verifier' ("exit=$LASTEXITCODE "+$r.Trim())
  $r=& node (Join-Path $root 'tools\verify-agent-result.mjs') $src (Join-Path $d 'pub.pem') 2>&1 | Out-String; Rec 'CORE-T-02' $(if($LASTEXITCODE -ne 0){'PASS'}else{'FAIL'}) 'a result checked against ANOTHER device key (cng-signed key, not the enrolled one) is REJECTED' ("exit=$LASTEXITCODE "+$r.Trim())
}
'fixes' {
  Rec 'FX-00' 'INFO' 'restore points available to the Agent' (RP-List)
  $e=Ensure-Enroll
  function Check-Run($id,$res,$out,$rule){ $ok=Test-Path $out; $j=$null; if($ok){ $j=Get-Content $out -Raw | ConvertFrom-Json }
    $v=if($ok){ Verify $out @('--rule',$rule) } else { @{code=-1;out='no result file'} }
    Rec "$id-result" $(if($ok -and $v.code -eq 0){'PASS'}else{'FAIL'}) 'Agent exit / signed result verified by server code' ("agent exit={0}; status={1}; restorePoint={2}; verify={3}" -f $res.code,$j.status,$j.restorePoint.status,$v.out)
    return $j }
  # ---- dns
  $null=Resolve-DnsName example.com -ErrorAction SilentlyContinue; $null=Resolve-DnsName github.com -ErrorAction SilentlyContinue
  $c0=@(Get-DnsClientCache -ErrorAction SilentlyContinue).Count; $gw=(Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object -First 1).IPv4DefaultGateway.NextHop
  Rec 'FX-dns-pre' 'INFO' 'state before' ("dns cache entries={0}; gateway={1}; ping gw={2}; resolve={3}; tcp1.1.1.1:443={4}" -f $c0,$gw,$(if($gw){Test-Connection $gw -Count 1 -Quiet -ErrorAction SilentlyContinue}else{'n/a'}),[bool](Resolve-DnsName example.com -ErrorAction SilentlyContinue),(Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded)
  $o=Join-Path $OutDir 'dns-no.json'; $r=Run-Agent 'dns' 'no' 'block' $o; Rec 'FX-dns-reject' $(if($r.code -eq 2 -and -not (Test-Path $o) -or $r.code -eq 2){'PASS'}else{'FAIL'}) 'answering NO: nothing runs' ("exit=$($r.code); cache entries after={0}" -f @(Get-DnsClientCache -ErrorAction SilentlyContinue).Count)
  $o=Join-Path $OutDir 'dns-yes.json'; $r=Run-Agent 'dns' 'YES' 'block' $o; $null=Check-Run 'FX-dns' $r $o 'block'
  $c1=@(Get-DnsClientCache -ErrorAction SilentlyContinue).Count
  Rec 'FX-dns-effect' $(if($c1 -lt $c0){'PASS'}else{'INCONCLUSIVE'}) 'the DNS cache really shrank' "before=$c0 after=$c1"
  Rec 'FX-dns-post' 'INFO' 'independent network probes AFTER (NOT an Agent feature)' ("resolve={0}; tcp1.1.1.1:443={1}; ping gw={2}" -f [bool](Resolve-DnsName example.com -ErrorAction SilentlyContinue),(Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded,$(if($gw){Test-Connection $gw -Count 1 -Quiet -ErrorAction SilentlyContinue}else{'n/a'}))
  # ---- audio
  $b=Svc 'Audiosrv'; $o=Join-Path $OutDir 'audio-no.json'; $r=Run-Agent 'audio' 'no' 'block' $o; Rec 'FX-audio-reject' $(if($r.code -eq 2 -and (Svc 'Audiosrv') -eq $b){'PASS'}else{'FAIL'}) 'answering NO: service untouched' "exit=$($r.code) before=$b after=$(Svc 'Audiosrv')"
  $o=Join-Path $OutDir 'audio-yes.json'; $b=Svc 'Audiosrv'; $r=Run-Agent 'audio' 'YES' 'block' $o; $j=Check-Run 'FX-audio' $r $o 'block'; $a=Svc 'Audiosrv'
  Rec 'FX-audio-effect' $(if($b -ne $a -and $a -match 'Running'){'PASS'}elseif($a -match 'Running'){'INCONCLUSIVE'}else{'FAIL'}) 'Audiosrv restarted (PID changed) and is Running' "before=$b after=$a"
  # ---- explorer
  $n0=@(Get-Process explorer -ErrorAction SilentlyContinue).Count; $o=Join-Path $OutDir 'explorer-yes.json'; $r=Run-Agent 'explorer' 'YES' 'block' $o; $j=Check-Run 'FX-explorer' $r $o 'block'; Start-Sleep 4
  Rec 'FX-explorer-effect' $(if($n0 -eq 0){'BLOCKED'}else{'INFO'}) 'explorer restart' ("explorer processes before={0} after={1}. If 0 before: this CI session has no desktop shell, so the fix has nothing real to act on" -f $n0,@(Get-Process explorer -ErrorAction SilentlyContinue).Count)
  # ---- slow
  $canary=1..5 | ForEach-Object { $p=Join-Path $env:TEMP "vd-canary-$_.tmp"; Set-Content $p 'x'; $p }; $docs=Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'vd-user-doc.txt'; Set-Content $docs 'keep me'
  $o=Join-Path $OutDir 'slow-no.json'; $r=Run-Agent 'slow' 'no' 'block' $o; Rec 'FX-slow-reject' $(if($r.code -eq 2 -and (Test-Path $canary[0])){'PASS'}else{'FAIL'}) 'answering NO: TEMP files untouched' "exit=$($r.code)"
  $o=Join-Path $OutDir 'slow-yes.json'; $r=Run-Agent 'slow' 'YES' 'block' $o; $j=Check-Run 'FX-slow' $r $o 'block'
  Rec 'FX-slow-effect' $(if(-not (Test-Path $canary[0]) -and (Test-Path $docs)){'PASS'}else{'FAIL'}) 'TEMP canaries deleted AND a user document outside TEMP kept' ("canary exists={0}; document exists={1}" -f (Test-Path $canary[0]),(Test-Path $docs))
  Remove-Item $docs -ErrorAction SilentlyContinue
  # ---- printer (spooler)
  $spool=Join-Path $env:windir 'System32\spool\PRINTERS'; $cf=Join-Path $spool 'vd-canary.SPL'; $b=Svc 'Spooler'
  $o=Join-Path $OutDir 'printer-no.json'; Set-Content $cf 'x' -ErrorAction SilentlyContinue; $r=Run-Agent 'printer' 'no' 'block' $o; Rec 'FX-printer-reject' $(if($r.code -eq 2 -and (Test-Path $cf)){'PASS'}else{'FAIL'}) 'answering NO: spool file and service untouched' "exit=$($r.code) spoolfile=$(Test-Path $cf) svc=$(Svc 'Spooler')"
  $o=Join-Path $OutDir 'printer-yes.json'; Set-Content $cf 'x' -ErrorAction SilentlyContinue; $r=Run-Agent 'printer' 'YES' 'block' $o; $j=Check-Run 'FX-printer' $r $o 'block'
  Rec 'FX-printer-effect' $(if(-not (Test-Path $cf) -and (Svc 'Spooler') -match 'Running'){'PASS'}else{'FAIL'}) 'spool file removed and Spooler Running again' ("before={0} after={1} spoolfile={2}" -f $b,(Svc 'Spooler'),(Test-Path $cf))
  Rec 'FX-printer-rp' 'INFO' 'restore point under rule block' ("signed result restorePoint=$($j.restorePoint.status); list: "+(RP-List))
  # ---- update
  $b=(Svc 'wuauserv')+' ; '+(Svc 'bits'); $o=Join-Path $OutDir 'update-no.json'; $r=Run-Agent 'update' 'no' 'block' $o; Rec 'FX-update-reject' $(if($r.code -eq 2){'PASS'}else{'FAIL'}) 'answering NO' "exit=$($r.code)"
  $o=Join-Path $OutDir 'update-yes.json'; $r=Run-Agent 'update' 'YES' 'block' $o; $j=Check-Run 'FX-update' $r $o 'block'; $a=(Svc 'wuauserv')+' ; '+(Svc 'bits')
  Rec 'FX-update-effect' 'INFO' 'update services before/after' "before=[$b] after=[$a] (a stopped/disabled service on the image may legitimately stay stopped)"
  Get-Content (Join-Path ([Environment]::GetFolderPath('Desktop')) 'VeloDesk-Log.txt') -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "AGENT-LOG $_" }
}
'sec' {
  $e=Ensure-Enroll
  # expired start window (the Agent's own start gate; the server remains the real judge)
  $o=Join-Path $OutDir 'expired.json'; $past=(Get-Date).ToUniversalTime().AddMinutes(-30).ToString("yyyy-MM-ddTHH:mm:ssZ")
  $r=Run-Agent 'dns' 'YES' 'block' $o "-ExpiresAt $past"; Rec 'SEC-01' $(if($r.code -eq 2){'PASS'}else{'FAIL'}) 'start window already expired: the Agent refuses to start (exit 2 cancelled)' ("exit=$($r.code) result file exists=$(Test-Path $o)")
  # malformed / missing credentials for a run
  $r=('YES' | & $ps -NoProfile -ExecutionPolicy Bypass -File $agent -Mode dns -OutFile (Join-Path $OutDir 'nocred.json') 2>&1 | Out-String); Rec 'SEC-02' $(if($LASTEXITCODE -ne 0 -and -not (Test-Path (Join-Path $OutDir 'nocred.json'))){'PASS'}else{'FAIL'}) 'a repair without RunId/Nonce/DeviceId is refused' ("exit=$LASTEXITCODE "+($r -replace "\s+"," ").Trim())
  # unprivileged user running an admin fix
  $pw='Vd!'+[guid]::NewGuid().ToString('N').Substring(0,14)+'aA1'; $sec=ConvertTo-SecureString $pw -AsPlainText -Force
  try{ if(Get-LocalUser vdtest2 -ErrorAction SilentlyContinue){ Remove-LocalUser vdtest2 }; New-LocalUser -Name vdtest2 -Password $sec -PasswordNeverExpires | Out-Null; $cred=New-Object System.Management.Automation.PSCredential('.\vdtest2',$sec)
    $pub='C:\vd-agent-copy'; New-Item -ItemType Directory -Force $pub | Out-Null; Copy-Item $agent $pub -Force; & icacls $pub /grant 'Users:(OI)(CI)RX' | Out-Null; $of=Join-Path $pub 'out.txt'
    $aa=@('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $pub 'VeloDesk-EndpointAgent.ps1'),'-Mode','sfc','-RunId',$runId,'-Nonce',$nonce,'-DeviceId',$dev,'-KeyName','vdtest2key','-OutFile',(Join-Path $pub 'r.json'))
    $p=Start-Process powershell.exe -ArgumentList $aa -Credential $cred -WorkingDirectory $env:SystemRoot -RedirectStandardOutput $of -RedirectStandardError (Join-Path $pub 'err.txt') -Wait -PassThru -NoNewWindow -ErrorAction Stop
    $txt=(Get-Content $of -ErrorAction SilentlyContinue) -join ' '; Rec 'SEC-03' $(if($p.ExitCode -eq 3 -or $txt -match 'Administrator'){'PASS'}else{'INCONCLUSIVE'}) 'a standard user running an Administrator fix (sfc) is stopped, nothing changed' ("exit=$($p.ExitCode) out=$txt err="+((Get-Content (Join-Path $pub 'err.txt') -ErrorAction SilentlyContinue) -join ' '))
  }catch{ Rec 'SEC-03' 'INCONCLUSIVE' 'standard-user run' $_.Exception.Message }
  Get-LocalUser vdtest2 -ErrorAction SilentlyContinue | Remove-LocalUser -ErrorAction SilentlyContinue
  # process killed mid-run: printer, kill the Agent as soon as the Spooler is stopped
  $b=Svc 'Spooler'; Set-Content (Join-Path $env:windir 'System32\spool\PRINTERS\vd-kill.SPL') 'x' -ErrorAction SilentlyContinue
  $pa=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$agent,'-Mode','printer','-RestoreRule','log_override','-KeyName',$tag,'-RunId',$runId,'-Nonce',$nonce,'-DeviceId',$dev,'-OutFile',(Join-Path $OutDir 'killed.json'))
  $psi=New-Object Diagnostics.ProcessStartInfo $ps; $psi.Arguments=($pa | ForEach-Object { '"'+$_+'"' }) -join ' '; $psi.RedirectStandardInput=$true; $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true
  $pr=[Diagnostics.Process]::Start($psi); $pr.StandardInput.WriteLine('YES'); $pr.StandardInput.Close(); $hit=$false; $t0=Get-Date
  while(((Get-Date)-$t0).TotalSeconds -lt 60 -and -not $pr.HasExited){ if((Get-Service Spooler).Status -eq 'Stopped'){ Stop-Process -Id $pr.Id -Force; $hit=$true; break }; Start-Sleep -Milliseconds 20 }
  Start-Sleep 3; $after=Svc 'Spooler'
  if($hit){ Rec 'SEC-04' $(if($after -match 'Running'){'PASS'}else{'FAIL'}) 'Agent killed while the Spooler was stopped: is the service back?' "before=$b after=$after killedWhileStopped=True result file=$(Test-Path (Join-Path $OutDir 'killed.json'))" }
  else { Rec 'SEC-04' 'INCONCLUSIVE' 'kill during the stop window' "the stopped window was too short to hit (before=$b after=$after). Not counted as a pass" }
  $s=Get-Service Spooler; if($s.Status -ne 'Running'){ Start-Service Spooler }
  Rec 'SEC-05' 'NOT_TESTED' 'approval / nonce replay / expired approval / audit failure on the machine' 'the Agent has no server channel; these controls live in the server code (Node) and are tested there as simulation only'
  Rec 'SEC-06' 'NOT_TESTED' 'reboot during a long operation' 'a runner reboot ends the job; not driveable from inside it'
}
'sfc' {
  $b=Get-Date; $o=Join-Path $OutDir 'sfc-yes.json'; $r=Run-Agent 'sfc' 'YES' 'block' $o
  $mins=[math]::Round(((Get-Date)-$b).TotalMinutes,1)
  $res=$null; if(Test-Path $o){ $res=Get-Content $o -Raw | ConvertFrom-Json }
  $v=if(Test-Path $o){ Verify $o @('--rule','block') } else { @{code=-1;out='no result file'} }
  Rec 'FX-sfc-result' $(if($v.code -eq 0){'PASS'}else{'FAIL'}) 'sfc /scannow through the Agent: signed result verified by server code' ("minutes={0}; agent exit={1}; outcome={2}; restorePoint={3}; steps={4}; verify={5}" -f $mins,$r.code,$res.outcome,$res.restorePoint.status,(($res.steps | ForEach-Object { "$($_.tool):$($_.exitCode)" }) -join ','),$v.out)
  $cbs='C:\Windows\Logs\CBS\CBS.log'; if(Test-Path $cbs){ Get-Content $cbs -Tail 400 | Select-String -Pattern 'SR\]|Verify complete|corrupt|repair' | Select-Object -Last 12 | ForEach-Object { Write-Host "CBS $_" } }
  Rec 'FX-sfc-evidence' 'INFO' 'independent check' 'CBS.log tail printed above (Windows evidence, not the Agent claim)'
}
'slowdiag' {
  $canary=1..5 | ForEach-Object { $p=Join-Path $env:TEMP "vd-canary-$_.tmp"; Set-Content $p 'x'; $p }
  $held=Join-Path $env:TEMP 'vd-locked.tmp'; $fs=[IO.File]::Open($held,'Create','ReadWrite','None'); $fs.WriteByte(1)
  $left0=@(Get-ChildItem $env:TEMP -Force -ErrorAction SilentlyContinue).Count
  $o=Join-Path $OutDir 'slow-diag.json'; $r=Run-Agent 'slow' 'YES' 'block' $o
  Write-Host "AGENT-CONSOLE-BEGIN"; Write-Host $r.out; Write-Host "AGENT-CONSOLE-END"
  if(Test-Path $o){ Write-Host "RESULT-JSON $(Get-Content $o -Raw)" }
  $fs.Close()
  $jd=$null; $vd=@{code=-1;out='no result'}; if(Test-Path $o){ $jd=Get-Content $o -Raw | ConvertFrom-Json; $vd=Verify $o @('--rule','block') }
  $ver=if($jd){ ($jd.verification | ForEach-Object { "{0}:{1}->{2}" -f $_.check,$_.before,$_.after }) -join ',' } else { '-' }
  Rec 'SLOWDIAG-01' 'INFO' 'slow with one file held open by a process (like a running app would)' ("agent exit={0}; status={1}; verification={2}; TEMP items before={3} after={4}; locked file still there={5}; canaries remaining={6}; verify={7}" -f $r.code,$jd.status,$ver,$left0,@(Get-ChildItem $env:TEMP -Force -ErrorAction SilentlyContinue).Count,(Test-Path $held),@($canary | Where-Object { Test-Path $_ }).Count,$vd.out)
  # Phase 2 expectation (a locked file is the normal case): the removable files are gone, the step reports errors, the measured count dropped => partial, exit 7, server agrees
  Rec 'SLOWDIAG-02' $(if($r.code -eq 7 -and $jd.status -eq 'partial' -and $vd.code -eq 0 -and (Test-Path $held) -and @($canary | Where-Object { Test-Path $_ }).Count -eq 0){'PASS'}else{'FAIL'}) 'slow with a locked file is a PARTIAL result (not error, not success), proven by the measured TEMP count and re-judged by the server code' ("exit={0}; status={1}; verification={2}" -f $r.code,$jd.status,$ver)
  Remove-Item $held -ErrorAction SilentlyContinue
}
'phase3' {
  # Phase 3 (verification engine) on real Windows: each case states the expected unified status and the server verifier (the same code the platform runs) must agree. exit 0 of a command is never the evidence.
  $null=Ensure-Enroll
  function Ver3($j){ if($j -and $j.verification){ (@($j.verification) | ForEach-Object { "{0}:{1}->{2}{3}" -f $_.check,$_.before,$_.after,$(if($null -ne $_.replaced){"/replaced=$($_.replaced)"}else{''}) }) -join ', ' } else { '-' } }
  function Case3($id,$what,$mode,$expStatus,$expExit,$ctxText){
    $o=Join-Path $OutDir "$id.json"; $r=Run-Agent $mode 'YES' 'log_override' $o
    if(-not (Test-Path $o)){ Rec $id 'FAIL' $what ("no result file; agent exit=$($r.code); "+($r.out -replace "\s+"," ").Trim()); return $null }
    $j=Get-Content $o -Raw | ConvertFrom-Json
    if($j.status -eq 'blocked'){ Rec $id 'INCONCLUSIVE' $what ("the run was blocked ($($j.blockedBy)) before any change: nothing to judge. $ctxText"); return $j }
    $v=Verify $o @('--rule','log_override','--expect-status',$expStatus)
    $ok=($j.status -eq $expStatus -and $r.code -eq $expExit -and $v.code -eq 0)
    Rec $id $(if($ok){'PASS'}else{'FAIL'}) $what ("expected {0}/exit {1}; got status={2} exit={3}; steps exit codes=[{4}]; measurements=[{5}]; services=[{6}]; server verify code={7} {8}; {9}" -f $expStatus,$expExit,$j.status,$r.code,((@($j.steps)|ForEach-Object{$_.exitCode}) -join ','),(Ver3 $j),((@($j.services)|ForEach-Object{"{0}:{1}->{2}" -f $_.name,$_.originalState,$_.finalState}) -join ','),$v.code,($v.out -replace "\s+"," ").Trim(),$ctxText)
    return $j
  }
  # ---- dns 1: a healthy runner. The names resolved BEFORE the fix, so nothing is proven: inconclusive (no fault observed), with real Resolve-DnsName measurements
  $pre=@('microsoft.com','cloudflare.com','wikipedia.org') | ForEach-Object { [bool](Resolve-DnsName $_ -DnsOnly -Type A -ErrorAction SilentlyContinue) }
  Rec 'P3-dns-pre' 'INFO' 'independent resolution before' ("microsoft/cloudflare/wikipedia = $($pre -join '/')")
  if(@($pre | Where-Object{$_}).Count -ge 2){ $null=Case3 'P3-dns-healthy' 'healthy DNS before: the fix cannot be proven, so inconclusive' 'dns' 'inconclusive' 0 'no fault was observed before' } else { Rec 'P3-dns-healthy' 'INCONCLUSIVE' 'healthy DNS case' 'this runner could not resolve the names to begin with' }
  # ---- dns 2: DNS deliberately broken (a dead server, 192.0.2.1 = TEST-NET-1) then the fix (ipconfig /flushdns) which exits 0 but cannot repair it: must be FAILED. Restored in finally.
  $ad=Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1
  if($ad){ $idx=$ad.InterfaceIndex; $old=@((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses)
    try{ Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses '192.0.2.1'; Clear-DnsClientCache
      $mid=@('microsoft.com','cloudflare.com','wikipedia.org') | ForEach-Object { [bool](Resolve-DnsName $_ -DnsOnly -Type A -ErrorAction SilentlyContinue) }
      Rec 'P3-dns-broken-pre' 'INFO' 'independent resolution while the DNS server is dead' ("$($mid -join '/')")
      $null=Case3 'P3-dns-broken' 'command exits 0 but DNS is still broken: FAILED (exit 1), not completed' 'dns' 'failed' 1 'DNS server set to a dead address during this case only'
    } finally { if($old.Count -gt 0){ Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $old } else { Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses }; Clear-DnsClientCache
      Rec 'P3-dns-restored' 'INFO' 'DNS servers restored' ("before=[$($old -join ',')] now=[$((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses -join ',')]") }
  } else { Rec 'P3-dns-broken' 'INCONCLUSIVE' 'broken DNS case' 'no adapter with an IPv4 default gateway' }
  # ---- audio: stopped service then the fix => success (final state read = running); disabled service => the fix cannot restart it => failed
  $au=Get-Service Audiosrv -ErrorAction SilentlyContinue
  if($au){ $mode0=(Get-CimInstance Win32_Service -Filter "Name='Audiosrv'").StartMode
    try{ if($mode0 -eq 'Disabled'){ Set-Service Audiosrv -StartupType Manual }; Stop-Service Audiosrv -Force -ErrorAction SilentlyContinue; Rec 'P3-audio-pre' 'INFO' 'before' (Svc 'Audiosrv')
      $null=Case3 'P3-audio-ok' 'Audiosrv was stopped; after the fix it is read as Running: success' 'audio' 'success' 0 (Svc 'Audiosrv')
      Set-Service Audiosrv -StartupType Disabled; Stop-Service Audiosrv -Force -ErrorAction SilentlyContinue
      $null=Case3 'P3-audio-disabled' 'Audiosrv disabled: it cannot be started, the final state is read as stopped: FAILED' 'audio' 'failed' 1 (Svc 'Audiosrv')
    } finally { Set-Service Audiosrv -StartupType $(if($mode0 -eq 'Auto'){'Automatic'}elseif($mode0 -eq 'Disabled'){'Disabled'}else{'Manual'}) -ErrorAction SilentlyContinue; Rec 'P3-audio-restored' 'INFO' 'start mode restored' (Svc 'Audiosrv') }
  } else { Rec 'P3-audio' 'INCONCLUSIVE' 'audio cases' 'the Audiosrv service does not exist on this image' }
  # ---- printer: three spool files and the fix => success (3 -> 0, Spooler Running); one file held open => cannot be removed => partial (3 -> 1)
  $spool=Join-Path $env:windir 'System32\spool\PRINTERS'
  1..3 | ForEach-Object { Set-Content (Join-Path $spool "vd-p3-$_.SPL") 'x' -ErrorAction SilentlyContinue }
  Rec 'P3-printer-pre' 'INFO' 'spool files before' ("{0} files; Spooler {1}" -f @(Get-ChildItem $spool -Force -ErrorAction SilentlyContinue).Count,(Svc 'Spooler'))
  $null=Case3 'P3-printer-ok' 'spool folder emptied and Spooler read as Running: success' 'printer' 'success' 0 ''
  1..3 | ForEach-Object { Set-Content (Join-Path $spool "vd-p3-$_.SPL") 'x' -ErrorAction SilentlyContinue }
  $held=Join-Path $spool 'vd-p3-held.SPL'; $fs=$null; try{ $fs=[IO.File]::Open($held,'Create','ReadWrite','None') }catch{}
  try{ $null=Case3 'P3-printer-partial' 'one spool file is held open: the others go, the folder is not empty: partial (exit 7)' 'printer' 'partial' 7 "held file open=$([bool]$fs)" } finally { if($fs){$fs.Close()}; Remove-Item (Join-Path $spool 'vd-p3-*.SPL') -Force -ErrorAction SilentlyContinue }
  # ---- update: services stopped then the fix => success only if both are read as Running afterwards
  $svcs=@('wuauserv','bits') | ForEach-Object { Get-Service $_ -ErrorAction SilentlyContinue }
  if(@($svcs).Count -eq 2){ $modes=@{}; foreach($n in 'wuauserv','bits'){ $modes[$n]=(Get-CimInstance Win32_Service -Filter "Name='$n'").StartMode }
    try{ foreach($n in 'wuauserv','bits'){ if($modes[$n] -eq 'Disabled'){ Set-Service $n -StartupType Manual }; Stop-Service $n -Force -ErrorAction SilentlyContinue }
      Rec 'P3-update-pre' 'INFO' 'before' ((Svc 'wuauserv')+' ; '+(Svc 'bits'))
      $null=Case3 'P3-update-ok' 'wuauserv and bits stopped, then read as Running after the fix: success' 'update' 'success' 0 ((Svc 'wuauserv')+' ; '+(Svc 'bits'))
    } finally { foreach($n in 'wuauserv','bits'){ Set-Service $n -StartupType $(if($modes[$n] -eq 'Auto'){'Automatic'}elseif($modes[$n] -eq 'Disabled'){'Disabled'}else{'Manual'}) -ErrorAction SilentlyContinue } }
  } else { Rec 'P3-update' 'INCONCLUSIVE' 'update case' 'wuauserv/bits missing on this image' }
  # ---- explorer: only when a desktop shell exists in this session
  $ex=@(Get-Process explorer -ErrorAction SilentlyContinue)
  if($ex.Count -gt 0){ $j=Case3 'P3-explorer' 'explorer restarted: the judgement rests on the READ process list (a new PID in this session)' 'explorer' 'success' 0 "pids before=$($ex.Id -join ',')"; Start-Sleep 3; Rec 'P3-explorer-after' 'INFO' 'independent process list after' ("pids=$((Get-Process explorer -ErrorAction SilentlyContinue).Id -join ',')") }
  else { Rec 'P3-explorer' 'BLOCKED' 'explorer case' 'this CI session has no explorer.exe (no desktop shell): nothing real to act on' }
  Rec 'P3-network' 'NOT_TESTED' 'network fix with real execution' 'ipconfig /release + winsock reset would cut the runner from GitHub and needs a reboot; the network measurements (gateway, DNS, web) are exercised read-only inside P3-dns-* and by the Agent simulation tests only'
}
'p3int' {
  # Interruption DURING the fix and DURING the verification, on real Windows. Verification is slowed down on purpose (a dead DNS server makes every name take seconds), then the Agent is stopped at different moments.
  # (a) PipelineStoppedException: the same exception Ctrl+C raises, delivered with PowerShell.Stop() on a runspace running the real Agent (Read-Host is shadowed by a function so the run needs no console).
  # (b) TerminateProcess (Stop-Process -Force): no finally block can run at all.
  $null=Ensure-Enroll
  $ad=Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1
  if(-not $ad){ Rec 'P3INT' 'INCONCLUSIVE' 'interruption cases' 'no adapter with a default gateway'; return }
  $idx=$ad.InterfaceIndex; $old=@((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses)
  function Judge-Int($id,$what,$out,$extra){
    if(-not (Test-Path $out)){ Rec $id 'PASS' $what ("no result file was written (nothing is claimed). $extra"); return }
    $j=Get-Content $out -Raw | ConvertFrom-Json; $nv=@($j.verification).Count
    $v=Verify $out @('--rule','log_override')
    $claims=($j.status -in 'success','partial'); $ok=(-not $claims) -and ($j.status -ne 'interrupted' -or $nv -eq 0) -and $v.code -eq 0
    Rec $id $(if($ok){'PASS'}else{'FAIL'}) $what ("status=$($j.status); measurements=$nv; steps=$(@($j.steps).Count); server verify code=$($v.code) $(($v.out -replace "\s+"," ").Trim()); $extra") }
  try{
    # fast-failing DNS (nothing listens on 127.0.0.1:53): every name fails within a moment, so the stop offsets below sweep across baseline measurement, fix step, and after-measurement
    Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses '127.0.0.1'; Clear-DnsClientCache
    foreach($t in 0.5,1,1.5,2,2.5,3,3.5,4,5,6,8,11){
      $o=Join-Path $OutDir "int-stop-$t.json"; Remove-Item $o -ErrorAction SilentlyContinue
      $rs=[runspacefactory]::CreateRunspace(); $rs.Open(); $p=[powershell]::Create(); $p.Runspace=$rs
      $null=$p.AddScript("function Read-Host{'YES'}; & '$agent' -Mode dns -RestoreRule log_override -KeyName '$tag' -RunId '$runId' -Nonce '$nonce' -DeviceId '$dev' -OutFile '$o'")
      $h=$p.BeginInvoke(); $sw=[Diagnostics.Stopwatch]::StartNew(); while($sw.Elapsed.TotalSeconds -lt $t -and -not $h.IsCompleted){ Start-Sleep -Milliseconds 100 }
      $done=$h.IsCompleted; if(-not $done){ try{ $stop=$p.BeginStop($null,$null); $null=$stop.AsyncWaitHandle.WaitOne(90000) }catch{} }
      $diag=''; try{ $er=@($p.Streams.Error | Select-Object -First 3 | ForEach-Object { "$_" }) -join ' | '; $inf=@($p.Streams.Information | Select-Object -Last 4 | ForEach-Object { "$_" }) -join ' | '; $diag="state=$($p.InvocationStateInfo.State); errors=[$er]; last console lines=[$inf]" }catch{ $diag="diag failed: $($_.Exception.Message)" }
      $p.Dispose(); $rs.Dispose()
      Judge-Int "P3INT-stop-$t" ("PowerShell.Stop() after ${t}s (the run had " + $(if($done){'already finished'}else{'not finished'}) + ')') $o "elapsed=$([int]$sw.Elapsed.TotalSeconds)s; $diag"
    }
    # (c0) a REAL console Ctrl+C: the Agent runs in its own hidden console, Ctrl+C is delivered with GenerateConsoleCtrlEvent (what a technician pressing Ctrl+C does)
    Add-Type -Namespace VdWin -Name Con -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool AttachConsole(uint pid);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool FreeConsole();
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(System.IntPtr h, bool add);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint ev, uint grp);
'@ -ErrorAction SilentlyContinue
    foreach($t in 2.5,3.5,4.5,5.5,7,9,12){
      $o=Join-Path $OutDir "int-ctrlc-$t.json"; Remove-Item $o -ErrorAction SilentlyContinue; $lg=Join-Path $OutDir "int-ctrlc-$t.log"
      $cmd="function Read-Host{'YES'}; & '$agent' -Mode dns -RestoreRule log_override -KeyName '$tag' -RunId '$runId' -Nonce '$nonce' -DeviceId '$dev' -OutFile '$o' *> '$lg'"
      $pr=Start-Process -FilePath $ps -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-Command',$cmd) -PassThru -WindowStyle Hidden
      $null=$pr.WaitForExit($t*1000); $was=$pr.HasExited; $sent='n/a'
      if(-not $was){ $null=[VdWin.Con]::FreeConsole(); $att=[VdWin.Con]::AttachConsole([uint32]$pr.Id); $null=[VdWin.Con]::SetConsoleCtrlHandler([IntPtr]::Zero,$true); $sent=[VdWin.Con]::GenerateConsoleCtrlEvent(0,0); Start-Sleep -Seconds 1; $null=[VdWin.Con]::FreeConsole(); $null=[VdWin.Con]::SetConsoleCtrlHandler([IntPtr]::Zero,$false); $sent="attach=$att sent=$sent"; $null=$pr.WaitForExit(90000); if(-not $pr.HasExited){ Stop-Process -Id $pr.Id -Force; $sent+=' (had to be force-killed)' } }
      $tail=@(Get-Content $lg -ErrorAction SilentlyContinue | Select-Object -Last 3) -join ' | '
      Judge-Int "P3INT-ctrlc-$t" ("console Ctrl+C after ${t}s (the process " + $(if($was){'had already exited'}else{'was running'}) + ')') $o "ctrl: $sent; exit=$($pr.ExitCode); agent output tail=[$tail]"
    }
    foreach($t in 2.5,4,6,9){
      $o=Join-Path $OutDir "int-kill-$t.json"; Remove-Item $o -ErrorAction SilentlyContinue
      $pa=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$agent,'-Mode','dns','-RestoreRule','log_override','-KeyName',$tag,'-RunId',$runId,'-Nonce',$nonce,'-DeviceId',$dev,'-OutFile',$o)
      $psi=New-Object Diagnostics.ProcessStartInfo $ps; $psi.Arguments=($pa | ForEach-Object { '"'+$_+'"' }) -join ' '; $psi.RedirectStandardInput=$true; $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true
      $pr=[Diagnostics.Process]::Start($psi); $pr.StandardInput.WriteLine('YES'); $pr.StandardInput.Close(); $null=$pr.WaitForExit($t*1000); $was=$pr.HasExited; if(-not $was){ Stop-Process -Id $pr.Id -Force }
      Start-Sleep 1; Judge-Int "P3INT-kill-$t" ("TerminateProcess after ${t}s (the process " + $(if($was){'had already exited'}else{'was running'}) + ')') $o ''
    }
    # slow pass: a dead DNS server (192.0.2.1) makes every measurement take tens of seconds, so these stops land in the fix step / the after-measurement
    Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses '192.0.2.1'; Clear-DnsClientCache
    foreach($t in 45,60,80){
      $o=Join-Path $OutDir "int-slow-$t.json"; Remove-Item $o -ErrorAction SilentlyContinue
      $rs=[runspacefactory]::CreateRunspace(); $rs.Open(); $p=[powershell]::Create(); $p.Runspace=$rs
      $null=$p.AddScript("function Read-Host{'YES'}; & '$agent' -Mode dns -RestoreRule log_override -KeyName '$tag' -RunId '$runId' -Nonce '$nonce' -DeviceId '$dev' -OutFile '$o'")
      $h=$p.BeginInvoke(); $sw=[Diagnostics.Stopwatch]::StartNew(); while($sw.Elapsed.TotalSeconds -lt $t -and -not $h.IsCompleted){ Start-Sleep -Milliseconds 100 }
      $done=$h.IsCompleted; if(-not $done){ try{ $stop=$p.BeginStop($null,$null); $null=$stop.AsyncWaitHandle.WaitOne(120000) }catch{} }; $p.Dispose(); $rs.Dispose()
      Judge-Int "P3INT-slow-$t" ("PowerShell.Stop() after ${t}s with a dead DNS server (the run " + $(if($done){'had finished'}else{'was cut'}) + ')') $o "elapsed=$([int]$sw.Elapsed.TotalSeconds)s"
    }
    foreach($t in 45,60){
      $o=Join-Path $OutDir "int-ctrlc-slow-$t.json"; Remove-Item $o -ErrorAction SilentlyContinue; $lg=Join-Path $OutDir "int-ctrlc-slow-$t.log"
      $cmd="function Read-Host{'YES'}; & '$agent' -Mode dns -RestoreRule log_override -KeyName '$tag' -RunId '$runId' -Nonce '$nonce' -DeviceId '$dev' -OutFile '$o' *> '$lg'"
      $pr=Start-Process -FilePath $ps -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-Command',$cmd) -PassThru -WindowStyle Hidden
      $null=$pr.WaitForExit($t*1000); $was=$pr.HasExited; $sent='n/a'
      if(-not $was){ $null=[VdWin.Con]::FreeConsole(); $att=[VdWin.Con]::AttachConsole([uint32]$pr.Id); $null=[VdWin.Con]::SetConsoleCtrlHandler([IntPtr]::Zero,$true); $sent=[VdWin.Con]::GenerateConsoleCtrlEvent(0,0); Start-Sleep -Seconds 1; $null=[VdWin.Con]::FreeConsole(); $null=[VdWin.Con]::SetConsoleCtrlHandler([IntPtr]::Zero,$false); $sent="attach=$att sent=$sent"; $null=$pr.WaitForExit(120000); if(-not $pr.HasExited){ Stop-Process -Id $pr.Id -Force; $sent+=' (had to be force-killed)' } }
      Judge-Int "P3INT-ctrlc-slow-$t" ("console Ctrl+C after ${t}s with a dead DNS server (the process " + $(if($was){'had already exited'}else{'was running'}) + ')') $o "ctrl: $sent; exit=$($pr.ExitCode)"
    }
  } finally { if($old.Count -gt 0){ Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $old } else { Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses }; Clear-DnsClientCache
    Rec 'P3INT-restored' 'INFO' 'DNS servers restored' ("before=[$($old -join ',')] now=[$((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses -join ',')]") }
  # (c) interruption during the FIX itself with a service involved: the Spooler must come back (service guard), whatever the stop point
  $spool=Join-Path $env:windir 'System32\spool\PRINTERS'
  foreach($t in 1,2,4){
    1..3 | ForEach-Object { Set-Content (Join-Path $spool "vd-int-$_.SPL") 'x' -ErrorAction SilentlyContinue }
    $o=Join-Path $OutDir "int-printer-$t.json"; Remove-Item $o -ErrorAction SilentlyContinue
    $rs=[runspacefactory]::CreateRunspace(); $rs.Open(); $p=[powershell]::Create(); $p.Runspace=$rs
    $null=$p.AddScript("function Read-Host{'YES'}; & '$agent' -Mode printer -RestoreRule log_override -KeyName '$tag' -RunId '$runId' -Nonce '$nonce' -DeviceId '$dev' -OutFile '$o'")
    $h=$p.BeginInvoke(); $sw=[Diagnostics.Stopwatch]::StartNew(); while($sw.Elapsed.TotalSeconds -lt $t -and -not $h.IsCompleted){ Start-Sleep -Milliseconds 50 }
    $done=$h.IsCompleted; if(-not $done){ try{ $stop=$p.BeginStop($null,$null); $null=$stop.AsyncWaitHandle.WaitOne(60000) }catch{} }; $p.Dispose(); $rs.Dispose(); Start-Sleep 2
    $svc=Svc 'Spooler'; $okS=($svc -match 'Running')
    $j=$null; if(Test-Path $o){ $j=Get-Content $o -Raw | ConvertFrom-Json }
    $claim=$(if($j){$j.status}else{'(no file)'})
    Rec "P3INT-printer-$t" $(if($okS -and (($claim -notin 'success','partial') -or $done)){'PASS'}else{'FAIL'}) "printer fix stopped after ${t}s (run $(if($done){'had finished'}else{'was cut'})): Spooler must be Running afterwards and a cut run must not claim success" ("spooler=$svc; result=$claim; measurements=$(if($j){@($j.verification).Count}else{'-'})")
    Remove-Item (Join-Path $spool 'vd-int-*.SPL') -Force -ErrorAction SilentlyContinue
  }
}
'p3proxy' {
  # The Agent's REAL probe functions (extracted from the Agent file by AST, not re-implemented) run in a fresh Windows PowerShell 5.1 process under three real proxy setups (WinINET per-user proxy), then the SERVER derives the status for those measurements.
  $null=Ensure-Enroll
  $tx=[IO.File]::ReadAllText($agent); $t=$null;$e=$null; $ast=[Management.Automation.Language.Parser]::ParseFile($agent,[ref]$t,[ref]$e)
  $allFn=@($ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst]},$true)); $fn=@('Get-VdDnsCount','Get-VdGateway','Get-VdWebCount','Get-VdAppResolveSet','Get-VdDnsAppCount')   # S5: the application-path DNS functions are extracted too (the old ones stay) | ForEach-Object { $n=$_; ($allFn | Where-Object { $_.Name -eq $n } | Select-Object -First 1).Extent.Text }
  $dnsLine=($tx -split "`n" | Where-Object { $_ -match '^\$DnsNames=' } | Select-Object -First 1)
  $dnsLine=$dnsLine+"`n"+(($tx -split "`n" | Where-Object { $_ -match '^\$DnsPersistProbes=' } | Select-Object -First 1))
  $probe=Join-Path $OutDir 'probe.ps1'; Set-Content $probe -Value ($dnsLine + "`n" + ($fn -join "`n") + "`n" + '$r=@{dns=(Get-VdDnsCount);gw=(Get-VdGateway);web=(Get-VdWebCount);dnsApp=(Get-VdDnsAppCount)}; $r | ConvertTo-Json -Compress') -Encoding UTF8
  $reg='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
  $keep=@{}; foreach($n in 'ProxyEnable','ProxyServer','ProxyOverride','AutoConfigURL'){ $keep[$n]=(Get-ItemProperty $reg -Name $n -ErrorAction SilentlyContinue).$n }
  $sim=Join-Path $PSScriptRoot 'proxy-sim.mjs'
  function Derive($b,$m){ $f=Join-Path $OutDir ('derive-'+[guid]::NewGuid().ToString('N').Substring(0,6)+'.json'); [IO.File]::WriteAllText($f,("{`"before`":$b,`"after`":"+($m | ConvertTo-Json -Compress)+"}")); (& node (Join-Path $PSScriptRoot 'derive-network.mjs') $f 2>&1 | Out-String).Trim() }
  function Probe([string]$label,[string]$mode,[int]$port){
    $pp=$null
    try{
      if($mode){ $pp=Start-Process node -ArgumentList @($sim,$mode,"$port") -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $OutDir "proxy-$label.log"); Start-Sleep 2
        Set-ItemProperty $reg -Name ProxyEnable -Value 1 -Type DWord; Set-ItemProperty $reg -Name ProxyServer -Value "127.0.0.1:$port"; Remove-ItemProperty $reg -Name AutoConfigURL -ErrorAction SilentlyContinue }
      $raw=(& powershell -NoProfile -ExecutionPolicy Bypass -File $probe 2>&1 | Out-String).Trim(); $m=$null; try{ $m=$raw | ConvertFrom-Json }catch{}
      if(-not $m){ Rec "P3PROXY-$label" 'FAIL' 'probe did not return measurements' $raw; return $null }
      return $m
    } finally { if($pp){ Stop-Process -Id $pp.Id -Force -ErrorAction SilentlyContinue } }
  }
  try{
    # fault observed BEFORE (as an Agent would see it on a machine whose web does not work): dns 0, web 0
    $b='{"dns":0,"gw":"answers","web":0}'
    $m=Probe 'direct' $null 0
    if($m){ $d=(Derive $b $m); Rec 'P3PROXY-direct' $(if($m.web -ge 1){'PASS'}else{'INCONCLUSIVE'}) 'no proxy: the web probes reach the Internet' ("measured=$($m | ConvertTo-Json -Compress); server derives $d") }
    if($m){ Rec 'P3PROXY-dnsapp' $(if($null -ne $m.dnsApp -and [int]$m.dnsApp -ge 0 -and [int]$m.dnsApp -le 3){'PASS'}else{'FAIL'}) 'S5: the application-path DNS probe, extracted from the Agent by AST, returns a count (0..3)' ("dns(old)=$($m.dns) dnsApp(new)=$($m.dnsApp)") }
    $m=Probe 'forward' 'forward' 18081
    if($m){ $d=(Derive $b $m); Rec 'P3PROXY-forward' $(if($m.web -ge 1){'PASS'}else{'FAIL'}) 'a WORKING proxy (system proxy setting): the probes honour it and the web counts' ("measured=$($m | ConvertTo-Json -Compress); proxy log lines=$(@(Get-Content (Join-Path $OutDir 'proxy-forward.log') -ErrorAction SilentlyContinue).Count); server derives $d") }
    $m=Probe 'captive' 'captive' 18082
    if($m){ $d=(Derive $b $m); Rec 'P3PROXY-captive' $(if($m.web -le 1){'PASS'}else{'FAIL'}) 'a proxy that answers plain HTTP with a login page: that page must NOT count (web <= 1, HTTPS tunnelled)' ("measured=$($m | ConvertTo-Json -Compress); server derives $d") }
    $m=Probe 'block' 'block' 18083
    if($m){ $d=(Derive $b $m)
      Rec 'P3PROXY-block' $(if($m.web -eq 0){'INFO'}else{'FAIL'}) 'a proxy that refuses everything (policy block): web=0. KNOWN RISK: the network repair cannot be proven here; see the derived status' ("measured=$($m | ConvertTo-Json -Compress); server derives $d (the Internet may be fine for the user's apps through an allow-listed route; this check cannot know)") }
  } finally { foreach($n in $keep.Keys){ if($null -ne $keep[$n]){ Set-ItemProperty $reg -Name $n -Value $keep[$n] -ErrorAction SilentlyContinue } else { Remove-ItemProperty $reg -Name $n -ErrorAction SilentlyContinue } }
    Rec 'P3PROXY-restored' 'INFO' 'proxy settings restored' ("ProxyEnable=$((Get-ItemProperty $reg -Name ProxyEnable -ErrorAction SilentlyContinue).ProxyEnable) ProxyServer=$((Get-ItemProperty $reg -Name ProxyServer -ErrorAction SilentlyContinue).ProxyServer)") }
}
'p3net' {
  # The REAL network repair through the Agent (ipconfig /release, /renew, /flushdns, netsh winsock reset). A CI runner is disposable but it is NOT a snapshot owned by the owner and the repair can cut the job from GitHub.
  # Everything that can be known is printed BEFORE the repair starts and again as soon as it ends, so a lost runner still leaves evidence in the log.
  $null=Ensure-Enroll
  Rec 'P3NET-pre' 'INFO' 'network state before' ((Get-NetIPConfiguration | ForEach-Object { "{0} ip={1} gw={2} dns={3}" -f $_.InterfaceAlias,($_.IPv4Address.IPAddress -join ','),($_.IPv4DefaultGateway.NextHop -join ','),($_.DNSServer.ServerAddresses -join ',') }) -join ' ; ')
  Rec 'P3NET-start' 'INFO' 'starting the real network repair at' ((Get-Date).ToUniversalTime().ToString('o'))
  $o=Join-Path $OutDir 'net-real.json'; $r=Run-Agent 'network' 'YES' 'log_override' $o
  Rec 'P3NET-end' 'INFO' 'the Agent returned at' ((Get-Date).ToUniversalTime().ToString('o')+" exit="+$r.code)
  Write-Host "AGENT-CONSOLE-BEGIN"; Write-Host $r.out; Write-Host "AGENT-CONSOLE-END"
  if(Test-Path $o){ Write-Host "RESULT-JSON $(Get-Content $o -Raw)"; $j=Get-Content $o -Raw | ConvertFrom-Json
    $v=Verify $o @('--rule','log_override')
    Rec 'P3NET-result' 'INFO' 'real network repair: signed result and the server verdict' ("agent exit={0}; status={1}; steps exit codes=[{2}]; measurements=[{3}]; server verify code={4} {5}" -f $r.code,$j.status,((@($j.steps)|ForEach-Object{"$($_.tool):$($_.exitCode)"}) -join ','),((@($j.verification)|ForEach-Object{"{0}:{1}->{2}" -f $_.check,$_.before,$_.after}) -join ', '),$v.code,($v.out -replace "\s+"," ").Trim()) }
  else { Rec 'P3NET-result' 'FAIL' 'real network repair' "no result file; agent exit=$($r.code)" }
  Rec 'P3NET-post' 'INFO' 'network state after' ((Get-NetIPConfiguration | ForEach-Object { "{0} ip={1} gw={2} dns={3}" -f $_.InterfaceAlias,($_.IPv4Address.IPAddress -join ','),($_.IPv4DefaultGateway.NextHop -join ','),($_.DNSServer.ServerAddresses -join ',') }) -join ' ; ')
  Rec 'P3NET-reboot' 'INFO' 'winsock reset needs a reboot to take full effect' 'the runner is NOT rebooted by this test; the Agent status must therefore be inconclusive (reboot_required) at best, never success'
}
'p3netfault' {
  # A REAL network fault, then the real repair: the default route is removed (the machine loses its gateway), then the Agent runs ipconfig /release, /renew, /flushdns, netsh winsock reset. DHCP renew should bring the route back.
  # The runner may lose its GitHub connection for the seconds the fault lasts; the route is re-created by this script if the repair did not bring it back.
  $null=Ensure-Enroll
  $rt=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' }) | Select-Object -First 1
  if(-not $rt){ Rec 'P3NETF' 'INCONCLUSIVE' 'real fault then repair' 'no default route to remove'; return }
  $gwAddr=$rt.NextHop; $ifx=$rt.InterfaceIndex; $met=$rt.RouteMetric
  Rec 'P3NETF-pre' 'INFO' 'route before' ("gw=$gwAddr if=$ifx metric=$met")
  try{
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    $gone=-not (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' })
    Write-Host "FAULT-INJECTED default route removed=$gone at $((Get-Date).ToUniversalTime().ToString('o'))"
    $o=Join-Path $OutDir 'netfault.json'; $r=Run-Agent 'network' 'YES' 'log_override' $o
    Write-Host "REPAIR-RETURNED at $((Get-Date).ToUniversalTime().ToString('o')) exit=$($r.code)"
    $back=[bool](Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' })
    if(Test-Path $o){ Write-Host "RESULT-JSON $(Get-Content $o -Raw)"; $j=Get-Content $o -Raw | ConvertFrom-Json; $v=Verify $o @('--rule','log_override')
      Rec 'P3NETF-result' 'INFO' 'fault injected (default route removed), then the real repair' ("route removed=$gone; route back after repair=$back; agent exit=$($r.code); status=$($j.status); measurements=[$((@($j.verification)|ForEach-Object{'{0}:{1}->{2}' -f $_.check,$_.before,$_.after}) -join ', ')]; server verify code=$($v.code) $(($v.out -replace '\s+',' ').Trim())") }
    else { Rec 'P3NETF-result' 'FAIL' 'fault then repair' "no result file; agent exit=$($r.code); route back=$back" }
  } finally {
    if(-not (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' })){ New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $ifx -NextHop $gwAddr -RouteMetric $met -ErrorAction SilentlyContinue | Out-Null; Rec 'P3NETF-manual-restore' 'INFO' 'the repair did NOT bring the route back; it was re-created by the test' "gw=$gwAddr" }
    Rec 'P3NETF-post' 'INFO' 'route after' ((Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { "gw=$($_.NextHop) if=$($_.InterfaceIndex)" }) -join '; ')
  }
}
'network' {
  $o=Join-Path $OutDir 'network-no.json'; $b=(Get-NetIPConfiguration | ForEach-Object { "{0}:{1}" -f $_.InterfaceAlias,($_.IPv4Address.IPAddress -join ',') }) -join ';'
  $r=Run-Agent 'network' 'no' 'block' $o; $a=(Get-NetIPConfiguration | ForEach-Object { "{0}:{1}" -f $_.InterfaceAlias,($_.IPv4Address.IPAddress -join ',') }) -join ';'
  Rec 'FX-network-reject' $(if($r.code -eq 2 -and $a -eq $b){'PASS'}else{'FAIL'}) 'answering NO: network configuration untouched' "exit=$($r.code) before=[$b] after=[$a]"
  Rec 'FX-network-run' 'BLOCKED' 'executing the network fix (ipconfig /release + winsock reset)' 'it would cut the runner from GitHub and kill the job, and winsock reset needs a reboot; no isolated network or VM snapshot exists here. NOT executed'
  Rec 'FX-network-gap' 'INFO' 'post-repair network verification' 'the Agent has none (no gateway ping, no DNS resolution, no IP test): documented gap, nothing added'
}
}
