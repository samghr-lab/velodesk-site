<#
 VeloDesk Enterprise Playbooks runner (Windows PowerShell 5.1). Plain ASCII, no dynamic code evaluation, one reviewable file per playbook under .\playbooks.
 STATUS: CLASSIFIED / SIMULATED. Written without Windows; no playbook has repaired a real Windows device. None is owner-confirmed for automatic use.
 NOT CONNECTED to remote execution: the platform's signed orders carry only the fixIds of the frozen catalog. A playbook is run by a technician on the device.
 Rules enforced here for every playbook:
   - default is PLAN (nothing changes); -Apply is needed;
   - -Apply needs a valid Authenticode signature on the playbook file (-AllowUnsigned is for lab use only);
   - device scope only; preconditions first; snapshot before change; the result is judged by the playbook's own measurement, not by exit codes;
   - a failed verification runs the rollback; 'cannot measure' is reported as inconclusive, never as success.
 Usage (elevated):  . .\VeloDesk-Playbooks.ps1 ; Invoke-VdPlaybook -Id time_sync            # plan
                    Invoke-VdPlaybook -Id time_sync -Apply
#>
. (Join-Path $PSScriptRoot 'VeloDesk-Probes.ps1')
$script:VdePlaybookIds=@('dns','apipa_dhcp','proxy_hosts_autoip','wlan_vpn','spooler_device','print_stuck_job','outlook_offline_outbox','outlook_creds_ost','onedrive_sync','teams_cache','teams_audio_mic','disk_smart','startup_pending_reboot','time_sync','wu_reset','tuntrust')
function Get-VdPlaybook([string]$Id){
 if($script:VdePlaybookIds -cnotcontains $Id){return $null}
 $file=Join-Path $PSScriptRoot ('playbooks\' + $Id + '.ps1'); if(-not (Test-Path -LiteralPath $file)){return $null}
 $p=& $file; $p['file']=$file; return $p
}
function New-VdResult([string]$Id,[string]$Status,$Reasons,$Snapshot){ return @{ playbook=$Id; status=$Status; reasons=@($Reasons); snapshot=$Snapshot; at=(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } }
function Invoke-VdPlaybook{
 param([Parameter(Mandatory=$true)][string]$Id,[hashtable]$Params=@{},[switch]$Apply,[switch]$AllowUnsigned)
 $ErrorActionPreference='Stop'   # an error in a check or a change is a failure, never silently skipped
 $p=Get-VdPlaybook $Id; if($null -eq $p){return New-VdResult $Id 'refused' @('unknown_playbook') $null}
 if($p.scope -ne 'device'){return New-VdResult $Id 'refused' @('not_device_scope') $null}
 if($Apply -and -not $AllowUnsigned){ $sig=Get-AuthenticodeSignature -LiteralPath $p.file; if([string]$sig.Status -ne 'Valid'){return New-VdResult $Id 'refused' @('unsigned_playbook') $null} }
 try{ $no=@(& $p.preconditions $Params) }catch{ return New-VdResult $Id 'refused' @('precondition_check_failed') $null }
 if($no.Count -gt 0){return New-VdResult $Id 'refused' $no $null}
 try{ $snap=& $p.snapshot $Params }catch{ return New-VdResult $Id 'refused' @('snapshot_failed') $null }
 if(-not $Apply){return New-VdResult $Id 'planned' @($p.summary) $snap}
 if($p.restorePoint){ try{ Checkpoint-Computer -Description ('VeloDesk ' + $Id) -RestorePointType MODIFY_SETTINGS -ErrorAction Stop }catch{ return New-VdResult $Id 'refused' @('restore_point_failed') $snap } }
 $failed=$false; try{ & $p.apply $Params $snap | Out-Null }catch{ $failed=$true }
 $ok=$null; if(-not $failed){ try{ $ok=& $p.verify $Params $snap }catch{ $ok=$null } }
 if(-not $failed -and $ok -eq $true){return New-VdResult $Id 'success' @() $snap}
 if(-not $failed -and $null -eq $ok){return New-VdResult $Id 'inconclusive' @('cannot_measure_ask_employee') $snap}
 $why=$(if($failed){'apply_failed'}else{'verification_failed'})
 if($null -eq $p.rollback){return New-VdResult $Id 'failed' @($why,'no_rollback_escalate') $snap}
 try{ & $p.rollback $Params $snap | Out-Null; return New-VdResult $Id 'rolled_back' @($why) $snap }catch{ return New-VdResult $Id 'failed' @($why,'rollback_failed') $snap }
}
