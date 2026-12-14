# spooler_device: start the local print spooler. Refused on a server or a machine that shares printers, and when jobs would belong to others. No file is deleted.
@{ scope='device'; restorePoint=$false; summary='start the print spooler on this device only'
 preconditions={ param($p) $f=Get-VdeSpoolerFacts; if($f['scope'] -ne 'device'){'server_or_shared_printer'}; if($f['spooler'] -ne 'stopped'){'spooler_not_stopped'} }
 snapshot={ param($p) $c=Get-CimInstance -ClassName Win32_Service -Filter "Name='Spooler'"; @{ startMode=[string]$c.StartMode } }
 apply={ param($p,$s) if($s.startMode -eq 'Disabled'){ Set-Service -Name Spooler -StartupType Automatic -ErrorAction Stop }; Start-Service -Name Spooler -ErrorAction Stop }
 verify={ param($p,$s) Start-Sleep -Seconds 30; if((Get-Service Spooler).Status -ne 'Running'){$false}else{$null} }   # stays up is necessary; a printed page is the proof
 rollback={ param($p,$s) Stop-Service -Name Spooler -ErrorAction SilentlyContinue; if($s.startMode -eq 'Disabled'){ Set-Service -Name Spooler -StartupType Disabled } } }
