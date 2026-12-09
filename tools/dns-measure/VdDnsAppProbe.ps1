<#
 CANDIDATE DNS measurement (NOT part of any Agent; the shared core and every shipped Agent are untouched). See docs/design/S5-dns-measurement-proposal.md.
 Measures name resolution through the path APPLICATIONS use (getaddrinfo via System.Net.Dns, which goes through the Windows DNS client cache incl. its negative cache),
 not the direct query that Resolve-DnsName -DnsOnly performs. Every failure is classified; the verdict never says 'success' without repeated, consistent evidence.
 Windows PowerShell 5.1 and PowerShell 7 compatible. Read-only: it only resolves names.
#>
$script:VdAppDnsNames=@('microsoft.com','cloudflare.com','wikipedia.org')
# maps a SocketError name / number or a timeout to a stable class
function Convert-VdDnsErrorClass([string]$SocketError,[bool]$TimedOut=$false){
 if($TimedOut){return 'timeout'}
 switch -regex ($SocketError){
  '^(HostNotFound|11001)$'{return 'nxdomain'}
  '^(NoData|11004)$'{return 'nodata'}
  '^(TryAgain|11002)$'{return 'unreachable_or_servfail'}
  '^(NetworkDown|NetworkUnreachable|HostUnreachable|HostDown|50|51|1231|10050|10051|10065)$'{return 'network'}
  default{return 'error'}
 }
}
function Get-VdDnsAppProbe([string[]]$Names=$script:VdAppDnsNames,[int]$TimeoutMs=8000){
 $tasks=@(); foreach($n in $Names){ $tasks+=,@{name=$n;sw=[Diagnostics.Stopwatch]::StartNew();t=[System.Net.Dns]::GetHostAddressesAsync($n)} }
 $rows=@(); $deadline=[Diagnostics.Stopwatch]::StartNew()
 foreach($x in $tasks){ $left=[Math]::Max(1,$TimeoutMs-[int]$deadline.ElapsedMilliseconds); $done=$false; try{ $done=$x.t.Wait($left) }catch{ $done=$true }
  if(-not $done){ $rows+=[pscustomobject]@{name=$x.name;result='timeout';ms=[int]$x.sw.ElapsedMilliseconds;detail='no answer in time'}; continue }
  if($x.t.IsFaulted){ $ex=$x.t.Exception; while($ex.InnerException){ $ex=$ex.InnerException }; $code=if($ex -is [System.Net.Sockets.SocketException]){ [string]$ex.SocketErrorCode } else { $ex.GetType().Name }; $rows+=[pscustomobject]@{name=$x.name;result=(Convert-VdDnsErrorClass $code);ms=[int]$x.sw.ElapsedMilliseconds;detail=$code}; continue }
  if($x.t.IsCanceled){ $rows+=[pscustomobject]@{name=$x.name;result='error';ms=[int]$x.sw.ElapsedMilliseconds;detail='canceled'}; continue }
  if(@($x.t.Result).Count -gt 0){ $rows+=[pscustomobject]@{name=$x.name;result='ok';ms=[int]$x.sw.ElapsedMilliseconds;detail=''} } else { $rows+=[pscustomobject]@{name=$x.name;result='nodata';ms=[int]$x.sw.ElapsedMilliseconds;detail='empty'} } }
 return [pscustomobject]@{ ok=@($rows | Where-Object result -eq 'ok').Count; total=$Names.Count; names=$rows }
}
# Before = one probe; After = several probes taken at different times. A fault must have been OBSERVED before (fewer than MinOk resolved, and at least one real DNS failure class,
# not only 'network'/'error' which says nothing about DNS). Success needs EVERY after-run >= MinOk. Anything else is never success.
function Get-VdDnsAppVerdict($Before,$After,[int]$MinOk=2){
 if($null -eq $Before -or $null -eq $After -or @($After).Count -lt 2){ return @{status='inconclusive';reason='not_enough_measurements'} }
 $cls=@($Before.names | Where-Object { $_.result -ne 'ok' } | ForEach-Object result)
 if($Before.ok -ge $MinOk){ return @{status='inconclusive';reason='no_fault_observed'} }
 if(@($cls | Where-Object { $_ -in 'nxdomain','nodata','unreachable_or_servfail','timeout' }).Count -eq 0){ return @{status='inconclusive';reason='before_failure_not_attributable_to_dns'} }
 $oks=@($After | ForEach-Object { [int]$_.ok })
 if(@($oks | Where-Object { $_ -ge $MinOk }).Count -eq $oks.Count){ return @{status='success';reason='recovered_in_all_repeats'} }
 if(@($oks | Where-Object { $_ -ge $MinOk }).Count -eq 0){ return @{status='failed';reason='still_failing_in_all_repeats'} }
 return @{status='inconclusive';reason='unstable_after_repair'}
}
