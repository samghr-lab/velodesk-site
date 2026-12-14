# tuntrust: restart the signing middleware service. Params.serviceName comes from the company (never guessed). Params.noSigningRunning must be true. Nothing is installed.
@{ scope='device'; restorePoint=$false; summary='restart the signing middleware service'
 preconditions={ param($p)
  if([string]$p.serviceName -notmatch '^[A-Za-z0-9_.$ -]{1,80}$' -or -not (Get-Service -Name $p.serviceName -ErrorAction SilentlyContinue)){'middleware_service_name_required'}
  if($p.noSigningRunning -ne $true){'confirm_no_signing_operation'} }
 snapshot={ param($p) @{ name=[string]$p.serviceName; state=[string](Get-Service -Name $p.serviceName).Status } }
 apply={ param($p,$s) Restart-Service -Name $s.name -Force -ErrorAction Stop }
 verify={ param($p,$s) Start-Sleep -Seconds 5; if((Get-Service -Name $s.name).Status -ne 'Running'){$false}else{$null} }   # the certificate detected on the token is the proof
 rollback={ param($p,$s) if($s.state -ne 'Running'){ Stop-Service -Name $s.name -ErrorAction SilentlyContinue } } }
