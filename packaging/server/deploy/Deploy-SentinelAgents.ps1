<#
.SYNOPSIS
  SENTINEL-AGENTIC-FIM — déploie et joint l'agent sur des machines Windows (PowerShell Remoting / WinRM).

.DESCRIPTION
  Exécute, sur chaque machine, la commande de jointure du groupe choisi (Console → Déploiement,
  ou « sentinel-fim-server-setup join-command --os windows --group G » sur le serveur), puis vérifie
  que le service de l'agent est installé, démarré et en démarrage automatique.
  À lancer depuis un poste d'administration, en administrateur, avec un compte administrateur des
  machines cibles (Kerberos dans un domaine, ou -Credential). Journal CSV à côté du script.

.EXAMPLE
  .\Deploy-SentinelAgents.ps1 -ComputerName SRV-PAY-01,SRV-PAY-02 -JoinCommandFile .\join-production.ps1

.EXAMPLE
  .\Deploy-SentinelAgents.ps1 -ComputerListFile .\serveurs.txt -JoinCommandFile .\join.ps1 -Credential (Get-Credential CORP\adm-fim)
#>
[CmdletBinding()]
param(
  [string[]]$ComputerName,
  [string]$ComputerListFile,
  [string]$JoinCommand,
  [string]$JoinCommandFile,
  [pscredential]$Credential,
  [int]$ThrottleLimit = 16,
  [switch]$UseSSL
)
$ErrorActionPreference = 'Stop'
if ($ComputerListFile) { $ComputerName += Get-Content $ComputerListFile | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ } }
if (-not $ComputerName) { throw 'aucune machine : -ComputerName ou -ComputerListFile' }
if ($JoinCommandFile) { $JoinCommand = Get-Content -Raw $JoinCommandFile }
if (-not $JoinCommand -or $JoinCommand -notmatch 'SAF_SECRET') { throw 'commande de jointure absente ou invalide : -JoinCommand ou -JoinCommandFile (Console → Déploiement, bloc PowerShell)' }

$deploy = {
  param($cmd)
  $out = [ordered]@{ Ordinateur = $env:COMPUTERNAME; Résultat = ''; Service = ''; Démarrage = ''; Détail = '' }
  try {
    # In a remote session the stderr of native commands becomes error
    # records: the installer runs in a local child PowerShell of the target,
    # whose output comes back as text.
    $ErrorActionPreference = 'Continue'
    $tmp = Join-Path $env:TEMP ("sentinel-join-{0}.ps1" -f [guid]::NewGuid())
    Set-Content -Path $tmp -Value $cmd -Encoding UTF8
    $log = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmp 2>&1 | Out-String
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    $ErrorActionPreference = 'Stop'

    $svc = Get-Service SentinelFimAgent -ErrorAction SilentlyContinue
    if (-not $svc) { throw "service SentinelFimAgent absent après l'installation : $($log.Trim() -split "`n" | Select-Object -Last 1)" }
    for ($i = 0; $i -lt 20 -and $svc.Status -ne 'Running'; $i++) { Start-Sleep 3; $svc.Refresh() }
    $out.Service = "$($svc.Status)"
    $out.Démarrage = (Get-CimInstance Win32_Service -Filter "Name='SentinelFimAgent'").StartMode
    $out.Résultat = if ($svc.Status -eq 'Running') { 'joint' } else { 'installé, arrêté' }
  } catch { $out.Résultat = 'échec'; $out.Détail = $_.Exception.Message }
  [pscustomobject]$out
}

$p = @{ ComputerName = $ComputerName; ScriptBlock = $deploy; ArgumentList = $JoinCommand; ThrottleLimit = $ThrottleLimit; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'remoteErrors' }
if ($Credential) { $p.Credential = $Credential }
if ($UseSSL) { $p.UseSSL = $true }
Write-Host "SENTINEL-AGENTIC-FIM — déploiement de l'agent sur $($ComputerName.Count) machine(s)…"
$results = @(Invoke-Command @p | Select-Object Ordinateur, Résultat, Service, Démarrage, Détail)
foreach ($e in $remoteErrors) {
  $results += [pscustomobject]@{ Ordinateur = $e.TargetObject; Résultat = 'injoignable'; Service = ''; Démarrage = ''; Détail = $e.Exception.Message }
}
$results | Format-Table -AutoSize
$csv = Join-Path $PSScriptRoot ("deploiement-agents-{0:yyyyMMdd-HHmmss}.csv" -f (Get-Date))
$results | Export-Csv -NoTypeInformation -Encoding UTF8 $csv
$ok = @($results | Where-Object Résultat -eq 'joint').Count
Write-Host "$ok / $($results.Count) machine(s) jointe(s) — journal : $csv"
if ($ok -ne $results.Count) { exit 1 }
