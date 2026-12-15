<#
 Creates a desktop shortcut that opens the employee support page (/app/support) in the default browser (like RMM tools). Windows PowerShell 5.1. It installs nothing and contacts nothing.
 Usage: .\New-VeloDeskShortcut.ps1 -Url https://desk.example.com   (an http://localhost URL is allowed for a lab). STATUS: NOT RUN ON WINDOWS.
#>
param([Parameter(Mandatory=$true)][string]$Url,[string]$Name='VeloDesk Support',[switch]$AllUsers)
$ErrorActionPreference='Stop'
$u=[System.Uri]$Url
if(-not ($u.Scheme -eq 'https' -or ($u.Scheme -eq 'http' -and $u.IsLoopback))){ throw 'The URL must be https (http only for localhost).' }
$target=($u.GetLeftPart([System.UriPartial]::Authority)) + '/app/support'
$dir=if($AllUsers){[Environment]::GetFolderPath('CommonDesktopDirectory')}else{[Environment]::GetFolderPath('Desktop')}
$path=Join-Path $dir ($Name + '.url')
$text="[InternetShortcut]`r`nURL=$target`r`n"
[System.IO.File]::WriteAllText($path,$text,(New-Object System.Text.ASCIIEncoding))
Write-Output "Created $path -> $target"
