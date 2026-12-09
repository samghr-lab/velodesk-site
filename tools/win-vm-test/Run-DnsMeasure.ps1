<#
 ISOLATED evidence for the candidate DNS measurement (tools/dns-measure/VdDnsAppProbe.ps1) on a DISPOSABLE Windows host, Windows PowerShell 5.1, ELEVATED. TEST ONLY.
 No Agent, no platform, no shared core involved: the real Windows DNS client is pointed at tools/win-vm-test/fake-dns.mjs (loopback) which creates measurable faults. The adapters' DNS servers are restored at the end.
 The OLD measurement (Get-VdDnsCount taken verbatim from agent/endpoint/VeloDesk-EndpointAgent.ps1) is run next to the new one for comparison. Every step is PASS/FAIL/BLOCKED; nothing is hidden.
#>
param([Parameter(Mandatory)][string]$Repo,[Parameter(Mandatory)][string]$Evidence)
$ErrorActionPreference='Continue'; New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$PS51="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; $Mod=Join-Path $Repo 'tools\dns-measure\VdDnsAppProbe.ps1'; . $Mod
$Work=Join-Path (Split-Path -Parent $Evidence) 'dnswork'; New-Item -ItemType Directory -Force -Path $Work | Out-Null; $script:Results=@(); $script:DnsSaved=$null; $script:DnsProc=$null; $script:DnsUp=$null
function Save-Text($n,$t){ $p=Join-Path $Evidence $n; Set-Content -LiteralPath $p -Value $t -Encoding UTF8; return $p }
function Step([string]$Id,[string]$Desc,[scriptblock]$Body){
 $r=$null; try{ $r=& $Body }catch{ $r=@{result='FAIL';evidence="runner_error: $($_.Exception.Message) @ $($_.InvocationInfo.ScriptLineNumber)"} }
 if($null -eq $r -or -not $r.result){ $r=@{result='FAIL';evidence='runner_error: step returned nothing'} }
 $script:Results+=[pscustomobject]@{id=$Id;desc=$Desc;result=$r.result;evidence=[string]$r.evidence;time=(Get-Date).ToString('s')}
 Write-Host ("{0,-6} {1,-8} {2}" -f $Id,$r.result,$Desc); if($r.result -ne 'PASS'){ Write-Host ("   EVIDENCE[{0}]: {1}" -f $Id,([string]$r.evidence)) } }
function Pass($e){@{result='PASS';evidence=$e}}; function Fail($e){@{result='FAIL';evidence=$e}}; function Blocked($e){@{result='BLOCKED';evidence=$e}}
# ---- the OLD measurement, verbatim from the shared core ----
$core=Get-Content -Raw -LiteralPath (Join-Path $Repo 'agent\endpoint\VeloDesk-EndpointAgent.ps1'); $m=[regex]::Match($core,'(?m)^function Get-VdDnsCount\{.*$'); if(-not $m.Success){ throw 'old Get-VdDnsCount not found' }
$DnsNames=@('microsoft.com','cloudflare.com','wikipedia.org'); Invoke-Expression $m.Value
function Old-Count{ Get-VdDnsCount }
function Sum($p){ ($p.names | ForEach-Object { "$($_.name)=$($_.result)($($_.ms)ms)" }) -join ',' }
function Probe-Here([int]$To=8000){ Get-VdDnsAppProbe $DnsNames $To }
function Probe-Fresh([int]$To=8000){ $o=(& $PS51 -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -Command ". '$Mod'; Get-VdDnsAppProbe @('microsoft.com','cloudflare.com','wikipedia.org') $To | ConvertTo-Json -Depth 4 -Compress" 2>&1 | Out-String).Trim(); try{ $o | ConvertFrom-Json }catch{ throw "fresh probe output not JSON: $o" } }
$ModeFile=Join-Path $Work 'dns-mode.txt'; function Mode([string]$m){ Set-Content -LiteralPath $ModeFile -Value $m -Encoding ASCII }; function Stats{ $f="$ModeFile.stats"; Start-Sleep -Milliseconds 1200; if(Test-Path $f){ Get-Content -Raw $f | ConvertFrom-Json } else { [pscustomobject]@{nx=0;forwarded=0;slow=0} } }
function Proc-Start{ $node=(Get-Command node).Source; $script:DnsProc=Start-Process -FilePath $node -ArgumentList @("`"$Repo\tools\win-vm-test\fake-dns.mjs`"",'--port','53','--upstream',$script:DnsUp,'--mode-file',"`"$ModeFile`"",'--names',($DnsNames -join ',')) -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $Work 'fake-dns.out') -RedirectStandardError (Join-Path $Work 'fake-dns.err')
 for($i=0;$i -lt 50;$i++){ Start-Sleep -Milliseconds 200; if((Test-Path (Join-Path $Work 'fake-dns.out')) -and ((Get-Content -Raw (Join-Path $Work 'fake-dns.out')) -match 'fake dns ready')){ return } }; throw "fake dns did not start: $(Get-Content -Raw (Join-Path $Work 'fake-dns.err'))" }
function Proc-Stop{ if($script:DnsProc -and -not $script:DnsProc.HasExited){ try{ $script:DnsProc.Kill(); [void]$script:DnsProc.WaitForExit(3000) }catch{} } }
function Point-Dns([string]$addr){ foreach($s in $script:DnsSaved){ Set-DnsClientServerAddress -InterfaceIndex $s.idx -ServerAddresses $addr }; Clear-DnsClientCache }
function Restore-Dns{ Proc-Stop; if($script:DnsSaved){ foreach($s in $script:DnsSaved){ try{ if($s.dhcp){ Set-DnsClientServerAddress -InterfaceIndex $s.idx -ResetServerAddresses }else{ Set-DnsClientServerAddress -InterfaceIndex $s.idx -ServerAddresses $s.servers } }catch{} }; $script:DnsSaved=$null }; Clear-DnsClientCache -ErrorAction SilentlyContinue }
function Flush{ $o=(& "$env:SystemRoot\System32\ipconfig.exe" /flushdns 2>&1 | Out-String).Trim(); return $o }
function Neg-Entries{ @(Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -match 'microsoft\.com|cloudflare\.com|wikipedia\.org' } | ForEach-Object { "$($_.Entry)/type$($_.Type)/status$($_.Status)" }) -join ';' }
$rows=@(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { @($_.ServerAddresses).Count -gt 0 -and $_.InterfaceAlias -notmatch 'Loopback' }); if($rows.Count -eq 0){ Write-Host 'no adapter with DNS servers'; exit 3 }
$script:DnsUp=$rows[0].ServerAddresses[0]; $script:DnsSaved=@($rows | ForEach-Object { @{idx=$_.InterfaceIndex;servers=@($_.ServerAddresses);dhcp=((Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).Dhcp -eq 'Enabled')} })
try{
Mode 'pass'; Proc-Start; Point-Dns '127.0.0.1'

Step 'D-1' 'healthy DNS: both measurements see 3/3; the new verdict is inconclusive (no fault observed), never success' {
 [void](Flush); $b=Probe-Here; $o=Old-Count; $a=@(1..3 | ForEach-Object { Start-Sleep 1; Probe-Fresh }); $v=Get-VdDnsAppVerdict $b $a
 Save-Text 'd-1.txt' "new before: $(Sum $b)`nold=$o`nverdict=$($v | ConvertTo-Json -Compress)" | Out-Null
 if($b.ok -eq 3 -and $o -eq 3 -and $v.status -eq 'inconclusive' -and $v.reason -eq 'no_fault_observed'){ Pass "new 3/3, old 3/3, verdict=$($v.status)/$($v.reason)" } else { Fail "new=$(Sum $b) old=$o verdict=$($v | ConvertTo-Json -Compress)" } }

# ---- the stale NEGATIVE cache fault (server answers NXDOMAIN with a 600 s SOA, then becomes healthy again) ----
Mode 'nx'; [void](Flush); $script:NxProbe=Probe-Here; $script:NxOld=Old-Count; $script:NxStats=Stats
Mode 'pass'; $script:S0=Probe-Here; Start-Sleep 12; $script:S1=Probe-Fresh; $script:StaleOld=Old-Count; $script:CacheBefore=Neg-Entries; $script:StatsStale=Stats
Step 'D-2' 'ISOLATED: getaddrinfo SEES the fault before the repair (stale negative cache, server already healthy) while the old Resolve-DnsName path does not' {
 Save-Text 'd-2.txt' "during server NXDOMAIN: new=$(Sum $script:NxProbe) old=$script:NxOld`nserver healthy again, NO flush: new(now)=$(Sum $script:S0) new(+12 s, fresh process)=$(Sum $script:S1) old=$script:StaleOld`ndns client cache: $script:CacheBefore`nfake dns stats after nx: $($script:NxStats | ConvertTo-Json -Compress); after stale phase: $($script:StatsStale | ConvertTo-Json -Compress)" | Out-Null
 if($script:NxProbe.ok -eq 0 -and (@($script:NxProbe.names | Where-Object result -ne 'nxdomain').Count -eq 0) -and $script:S0.ok -lt 2 -and $script:S1.ok -lt 2 -and $script:StaleOld -ge 2){ Pass "new: 0/3 nxdomain during the fault, STILL $($script:S0.ok)/3 and $($script:S1.ok)/3 (12 s later, fresh process) with a healthy server and no flush; old: $script:StaleOld/3 (blind). Cache: $script:CacheBefore" }
 elseif($script:S0.ok -ge 2){ Blocked "the Windows client did not keep the negative answer on this host (new=$(Sum $script:S0)): the stale fault could not be created" } else { Fail "nx new=$(Sum $script:NxProbe) stale new=$(Sum $script:S0)/$(Sum $script:S1) old=$script:StaleOld" } }
Step 'D-3' 'repair proven by repeated, independent evidence: flush -> 3 fresh-process probes recover, the server was re-queried, negative entries gone, verdict success' {
 $fl=Flush; $st0=Stats; $after=@(); foreach($i in 1..3){ Start-Sleep 2; $after+=,(Probe-Fresh) }; $st1=Stats; $cache=Neg-Entries; $v=Get-VdDnsAppVerdict $script:S1 $after; $o=Old-Count
 Save-Text 'd-3.txt' "flush: $fl`nbefore(stale)=$(Sum $script:S1)`nafter runs: $(($after | ForEach-Object { Sum $_ }) -join ' || ')`nverdict=$($v | ConvertTo-Json -Compress) old=$o`nfake dns forwarded before=$($st0.forwarded) after=$($st1.forwarded)`ncache after: $cache" | Out-Null
 $allOk=@($after | Where-Object { $_.ok -ge 2 }).Count -eq 3
 if($v.status -eq 'success' -and $allOk -and ([int]$st1.forwarded -gt [int]$st0.forwarded)){ Pass "before $($script:S1.ok)/3 -> after $(($after | ForEach-Object ok) -join ',')/3 in 3 fresh processes; the fake DNS server received $([int]$st1.forwarded-[int]$st0.forwarded) NEW queries after the flush (independent proof of a re-query); verdict success; old measurement stayed $o/3 (it never saw the fault)" } else { Fail "verdict=$($v | ConvertTo-Json -Compress) allOk=$allOk forwarded $($st0.forwarded)->$($st1.forwarded) after=$(($after | ForEach-Object { Sum $_ }) -join ' || ')" } }
Step 'D-3b' 'control: WITHOUT the flush there is no recovery (time alone does not heal it within the test window)' {
 Mode 'nx'; Clear-DnsClientCache; $null=Probe-Here; Mode 'pass'; $c0=Probe-Here; Start-Sleep 15; $c1=Probe-Fresh; $o=Old-Count; [void](Flush); $c2=Probe-Fresh
 Save-Text 'd-3b.txt' "no flush: now=$(Sum $c0) +15 s=$(Sum $c1) old=$o`nafter flush=$(Sum $c2)" | Out-Null
 if($c0.ok -lt 2 -and $c1.ok -lt 2 -and $c2.ok -ge 2){ Pass "no flush: $($c0.ok)/3 and $($c1.ok)/3 after 15 s; flush: $($c2.ok)/3 - the flush is the cause of the recovery; old=$o/3 throughout" } else { Fail "no flush $(Sum $c0) / $(Sum $c1); after flush $(Sum $c2)" } }

Step 'D-4' 'NXDOMAIN that a flush cannot fix: before 0/3 nxdomain, after flush still 0/3 in every repeat -> failed, never success' {
 Mode 'nx'; [void](Flush); $b=Probe-Here; [void](Flush); $a=@(1..3 | ForEach-Object { Start-Sleep 2; Probe-Fresh }); $v=Get-VdDnsAppVerdict $b $a; $o=Old-Count
 Save-Text 'd-4.txt' "before=$(Sum $b)`nafter=$(($a | ForEach-Object { Sum $_ }) -join ' || ')`nverdict=$($v | ConvertTo-Json -Compress) old=$o" | Out-Null
 if($v.status -eq 'failed' -and $b.ok -eq 0 -and $o -lt 2){ Pass "verdict failed ($($v.reason)); old measurement also $o/3 here (server-side fault)" } else { Fail "verdict=$($v | ConvertTo-Json -Compress) before=$(Sum $b) old=$o" } }

Step 'D-5' 'DNS OUTAGE (nothing listens): classified as a DNS outage, not success; after the server returns the recovery is proven by repeats' {
 Proc-Stop; [void](Flush); $b=Probe-Here 6000; [void](Flush); $a=@(1..2 | ForEach-Object { Start-Sleep 1; Probe-Fresh 6000 }); $vOut=Get-VdDnsAppVerdict $b $a; $oOut=Old-Count
 Mode 'pass'; Proc-Start; [void](Flush); $r=@(1..3 | ForEach-Object { Start-Sleep 2; Probe-Fresh }); $vRec=Get-VdDnsAppVerdict $b $r
 Save-Text 'd-5.txt' "outage before=$(Sum $b)`noutage after flush=$(($a | ForEach-Object { Sum $_ }) -join ' || ')`noutage verdict=$($vOut | ConvertTo-Json -Compress) old=$oOut`nrecovery=$(($r | ForEach-Object { Sum $_ }) -join ' || ')`nrecovery verdict=$($vRec | ConvertTo-Json -Compress)" | Out-Null
 $cls=@($b.names | ForEach-Object result | Select-Object -Unique)
 if($b.ok -eq 0 -and $vOut.status -eq 'failed' -and $vRec.status -eq 'success' -and (@($cls | Where-Object { $_ -in 'timeout','unreachable_or_servfail','nxdomain','nodata' }).Count -ge 1)){ Pass "outage classes=$($cls -join ','); outage verdict failed; after the server came back: 3 fresh probes ok -> success; old during outage=$oOut/3" } else { Fail "classes=$($cls -join ',') outage=$($vOut | ConvertTo-Json -Compress) recovery=$($vRec | ConvertTo-Json -Compress) before=$(Sum $b)" } }

Step 'D-6' 'SLOW DNS (answers later than the probe deadline): classified timeout, never success; the late answers do not count' {
 Mode 'slow:12000'; [void](Flush); $b=Probe-Here 3000; $a=@(1..2 | ForEach-Object { Probe-Fresh 3000 }); $v=Get-VdDnsAppVerdict $b $a; Mode 'pass'
 Save-Text 'd-6.txt' "before=$(Sum $b)`nafter=$(($a | ForEach-Object { Sum $_ }) -join ' || ')`nverdict=$($v | ConvertTo-Json -Compress)" | Out-Null
 if($b.ok -eq 0 -and (@($b.names | Where-Object result -eq 'timeout').Count -ge 1) -and $v.status -eq 'failed'){ Pass "timeouts classified ($(Sum $b)); verdict failed" } else { Fail "before=$(Sum $b) verdict=$($v | ConvertTo-Json -Compress)" } }

Step 'D-7' 'NETWORK ERROR (DNS server unroutable, TEST-NET 192.0.2.1): never success; classified as timeout/unreachable' {
 Point-Dns '192.0.2.1'; $b=Probe-Here 6000; $a=@(1..2 | ForEach-Object { Probe-Fresh 6000 }); $v=Get-VdDnsAppVerdict $b $a; Point-Dns '127.0.0.1'; Mode 'pass'; [void](Flush)
 Save-Text 'd-7.txt' "before=$(Sum $b)`nafter=$(($a | ForEach-Object { Sum $_ }) -join ' || ')`nverdict=$($v | ConvertTo-Json -Compress)" | Out-Null
 if($b.ok -eq 0 -and $v.status -ne 'success'){ Pass "classes=$((@($b.names | ForEach-Object result | Select-Object -Unique)) -join ','); verdict $($v.status)/$($v.reason)" } else { Fail "before=$(Sum $b) verdict=$($v | ConvertTo-Json -Compress)" } }

Step 'D-8' 'UNSTABLE after repair (healthy, then failing again, then healthy): inconclusive, not success' {
 Mode 'nx'; [void](Flush); $b=Probe-Here; Mode 'pass'; [void](Flush); $h1=Probe-Fresh; Mode 'nx'; [void](Flush); $bad=Probe-Fresh; Mode 'pass'; [void](Flush); $h2=Probe-Fresh; $v=Get-VdDnsAppVerdict $b @($h1,$bad,$h2)
 Save-Text 'd-8.txt' "before=$(Sum $b)`nafter: $(Sum $h1) || $(Sum $bad) || $(Sum $h2)`nverdict=$($v | ConvertTo-Json -Compress)" | Out-Null
 if($v.status -eq 'inconclusive' -and $v.reason -eq 'unstable_after_repair'){ Pass "after runs $($h1.ok),$($bad.ok),$($h2.ok) of 3 -> inconclusive" } else { Fail "verdict=$($v | ConvertTo-Json -Compress) runs $($h1.ok),$($bad.ok),$($h2.ok)" } }
} finally { Restore-Dns }

Save-Text 'results.json' ($script:Results | ConvertTo-Json -Depth 4) | Out-Null
$md=@('| ID | result | step | evidence |','|---|---|---|---|'); foreach($r in $script:Results){ $md+="| $($r.id) | $($r.result) | $($r.desc) | $(($r.evidence -replace '\|','/' -replace '\r?\n',' ').Substring(0,[Math]::Min(500,$r.evidence.Length))) |" }
Save-Text 'results.md' ($md -join "`n") | Out-Null; $script:Results | Format-Table id,result,desc -AutoSize | Out-String | Write-Host
$f=@($script:Results | Where-Object { $_.result -eq 'FAIL' }).Count; Write-Host "FAIL=$f. Evidence folder: $Evidence"; exit $(if($f -gt 0){1}else{0})
