# disk_smart: only with a healthy disk. Deletes files older than 7 days from the Windows TEMP folder only. No user document, no Recycle Bin, no update store.
@{ scope='device'; restorePoint=$false; summary='delete Windows TEMP files older than 7 days (SMART healthy only)'
 preconditions={ param($p) if((Get-VdeSmart) -ne 'ok'){'smart_not_healthy_save_data_first'} }
 snapshot={ param($p) @{ freeBefore=(Get-VdeDiskPercent); bytes=(Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='" + $env:SystemDrive + "'")).FreeSpace } }
 apply={ param($p,$s)
  $root=Join-Path $env:windir 'Temp'; $limit=(Get-Date).AddDays(-7)
  # own walk: -Recurse in PowerShell 5.1 follows junctions, and any user can create one in this folder. Reparse points are never entered and never deleted through.
  $todo=New-Object System.Collections.Stack; $todo.Push($root)
  while($todo.Count -gt 0){ foreach($i in @(Get-ChildItem -LiteralPath ($todo.Pop()) -Force -ErrorAction SilentlyContinue)){
    if($i.Attributes -band [System.IO.FileAttributes]::ReparsePoint){ continue }
    if($i.PSIsContainer){ $todo.Push($i.FullName) } elseif($i.LastWriteTime -lt $limit){ Remove-Item -LiteralPath $i.FullName -Force -ErrorAction SilentlyContinue } } } }
 verify={ param($p,$s) $now=(Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='" + $env:SystemDrive + "'")).FreeSpace; if($now -gt $s.bytes){$true}else{$null} }
 rollback=$null }
