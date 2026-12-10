# Starts the SENTINEL server for a Windows recipe as a scheduled task running
# as SYSTEM: a process started with Start-Process is stopped by the runner at
# the end of its step, a scheduled task survives until the end of the job.
param([Parameter(Mandatory)] [string]$Exe, [string]$Data = 'C:\saf', [string]$Password = $env:SAF_PASSWORD)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Data | Out-Null
$exePath = (Resolve-Path $Exe).Path
$cmd = Join-Path $Data 'run-server.cmd'
Set-Content $cmd -Encoding ascii -Value @"
@echo off
set SAF_ADMIN_PASSWORD=$Password
"$exePath" -data "$Data" -listen :8443 -public-host localhost > "$Data\server.out" 2> "$Data\server.err"
"@
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$cmd`""
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2)
Register-ScheduledTask -TaskName 'SentinelE2EServer' -Action $action -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName 'SentinelE2EServer'
for ($i = 0; $i -lt 60; $i++) {
  Start-Sleep 2
  if (Test-NetConnection 127.0.0.1 -Port 8443 -InformationLevel Quiet -WarningAction SilentlyContinue) { Write-Host 'serveur OK'; exit 0 }
}
Get-Content "$Data\server.err", "$Data\server.out" -ErrorAction SilentlyContinue
throw 'serveur non demarre'
