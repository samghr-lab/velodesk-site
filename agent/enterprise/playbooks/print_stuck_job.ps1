# print_stuck_job: cancel exactly ONE stuck job (never the whole queue). Params.ownerAgreed must be true. Optional Params.defaultPrinterName sets the default printer of the signed-in user running this.
@{ scope='device'; restorePoint=$false; summary='cancel the single stuck print job'
 preconditions={ param($p) if(@(Get-VdeStuckJobs).Count -ne 1){'not_exactly_one_stuck_job'}; if($p.ownerAgreed -ne $true){'job_owner_must_agree'}; if((Get-VdeSpoolerFacts)['scope'] -ne 'device'){'server_queue'} }
 snapshot={ param($p) $j=@(Get-VdeStuckJobs)[0]; $d=Get-CimInstance -ClassName Win32_Printer -Filter 'Default=TRUE' -ErrorAction SilentlyContinue; @{ jobName=[string]$j.Name; defaultPrinter=[string]$d.Name } }
 apply={ param($p,$s)
  $j=Get-CimInstance -ClassName Win32_PrintJob | Where-Object{$_.Name -eq $s.jobName}; if($j){ $j | Remove-CimInstance -ErrorAction Stop }
  if($p.defaultPrinterName){ $t=Get-CimInstance -ClassName Win32_Printer | Where-Object{$_.Name -eq $p.defaultPrinterName}; if(-not $t){throw 'printer_not_found'}; Invoke-CimMethod -InputObject $t -MethodName SetDefaultPrinter -ErrorAction Stop | Out-Null } }
 verify={ param($p,$s) if(@(Get-CimInstance -ClassName Win32_PrintJob | Where-Object{$_.Name -eq $s.jobName}).Count -gt 0){$false}else{$null} }   # a new real job printing is the proof
 rollback=$null }   # a cancelled job is sent again by its owner
