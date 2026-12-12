# {{BRAND}} — installation de l'agent Windows (v{{VERSION}})
# PowerShell 5.1+ administrateur. Commande fournie par la console (Déploiement) :
#   $env:SAF_SECRET='...'; $env:SAF_CA_SHA256='...'; <amorce TLS épinglée>; iex (...DownloadString('https://{{SERVER_HOST}}:{{SERVER_PORT}}/install/windows.ps1'))
# Variables :
#   SAF_SECRET          secret d'enrôlement du groupe (obligatoire)
#   SAF_CA_SHA256       empreinte SHA-256 de l'autorité du serveur (obligatoire hors SAF_INSECURE_TOFU)
#   SAF_EDITION         native (agent SENTINEL, défaut) | osquery
#   SAF_PACKAGE         zip local de l'agent (installation hors ligne) ; SAF_PACKAGE_SHA256 pour le vérifier
#   SAF_PROXY           proxy HTTP(S) sortant de l'agent natif (facultatif)
#   SAF_UNINSTALL=1     désinstaller proprement
#   SAF_DRY_RUN=1       vérifier les prérequis sans rien modifier (recette)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$Server  = '{{SERVER_HOST}}:{{SERVER_PORT}}'
$Base    = "https://$Server"
$Root    = Join-Path $env:ProgramFiles 'SENTINEL-FIM'
$Data    = Join-Path $env:ProgramData 'SENTINEL-FIM'
$Service = 'SentinelFimAgent'
$DryRun  = [bool]$env:SAF_DRY_RUN
$Edition = if ($env:SAF_EDITION -eq 'osquery') { 'osquery' } else { 'native' }
$PkgName = if ($Edition -eq 'osquery') { 'sentinel-fim-agent-osquery-windows.zip' } else { 'sentinel-fim-agent-windows-amd64.zip' }

function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Check-Native($what) { if ($LASTEXITCODE -ne 0) { throw "$what a échoué (code $LASTEXITCODE)." } }

# --- TLS pinned to the server CA, compiled (no PowerShell scriptblock runs on
#     .NET callback threads: those fail with "no Runspace available").
if (-not ('SafPin' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class SafPin {
  public static string Fingerprint;
  static string Hex(byte[] d) { return BitConverter.ToString(d).Replace("-", "").ToLowerInvariant(); }
  public static bool Validate(object s, X509Certificate c, X509Chain chain, SslPolicyErrors e) {
    if ((e & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0) return false;
    if (String.IsNullOrEmpty(Fingerprint)) return true; // SAF_INSECURE_TOFU: fingerprint shown and checked below
    using (var sha = SHA256.Create()) {
      foreach (X509ChainElement x in chain.ChainElements) {
        if (Hex(sha.ComputeHash(x.Certificate.RawData)) == Fingerprint) return true;
      }
    }
    return false;
  }
  public static void Install(string fp) {
    Fingerprint = (fp ?? "").Trim().ToLowerInvariant();
    try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)(3072 | 12288); } // TLS 1.2 + 1.3
    catch (NotSupportedException) { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; }
    ServicePointManager.ServerCertificateValidationCallback = Validate;
  }
  public static void Reset() { ServicePointManager.ServerCertificateValidationCallback = null; }
}
'@
}

function Test-Prereqs {
  $r = @()
  $os = Get-CimInstance Win32_OperatingSystem
  $r += [pscustomobject]@{ Contrôle = 'Système'; État = if ([version]$os.Version -ge [version]'10.0.14393') { 'OK' } else { 'ÉCHEC' }; Détail = "$($os.Caption) $($os.Version) (Windows 10 1607 / Server 2016 minimum)" }
  $r += [pscustomobject]@{ Contrôle = 'Architecture'; État = if ([Environment]::Is64BitOperatingSystem) { 'OK' } else { 'ÉCHEC' }; Détail = $env:PROCESSOR_ARCHITECTURE }
  $r += [pscustomobject]@{ Contrôle = 'PowerShell'; État = if ($PSVersionTable.PSVersion.Major -ge 5) { 'OK' } else { 'ÉCHEC' }; Détail = $PSVersionTable.PSVersion.ToString() }
  $net = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
  $r += [pscustomobject]@{ Contrôle = '.NET Framework'; État = if ($net -ge 394802) { 'OK' } else { 'ATTENTION' }; Détail = "release $net (4.6.2 minimum pour TLS 1.2 par défaut)" }
  $ntfs = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.FileSystem -ne 'NTFS' } | ForEach-Object { $_.DeviceID })
  $r += [pscustomobject]@{ Contrôle = 'Journal USN (NTFS)'; État = if ($ntfs.Count -eq 0) { 'OK' } else { 'ATTENTION' }; Détail = if ($ntfs.Count) { "volumes non NTFS non surveillés en temps réel : $($ntfs -join ', ')" } else { 'tous les volumes locaux sont NTFS' } }
  $port = [int]('{{SERVER_PORT}}')
  $srvHost = '{{SERVER_HOST}}'   # substituted by the server when the script is served
  $tcp = Test-NetConnection -ComputerName $srvHost -Port $port -WarningAction SilentlyContinue -InformationLevel Quiet
  $r += [pscustomobject]@{ Contrôle = 'Flux vers le serveur'; État = if ($tcp) { 'OK' } else { 'ÉCHEC' }; Détail = "{{SERVER_HOST}}:$port (TCP)" }
  $av = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object -First 1
  $r += [pscustomobject]@{ Contrôle = 'Antivirus / EDR'; État = 'INFO'; Détail = if ($av) { "$($av.displayName) : exclure $Root\sentinel-fim-agentd.exe de l'analyse comportementale si nécessaire" } else { 'aucun produit déclaré au centre de sécurité (normal sur Windows Server)' } }
  $r
}

if ($DryRun) {
  Step 'Recette : contrôle des prérequis (aucune modification)'
  $res = Test-Prereqs; $res | Format-Table -AutoSize | Out-String | Write-Host
  if ($res | Where-Object { $_.État -eq 'ÉCHEC' }) { exit 1 } else { exit 0 }
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Exécuter en administrateur.' }

if ($env:SAF_UNINSTALL) {
  Step 'Désinstallation'
  $native = Join-Path $Root 'sentinel-fim-agent.exe'
  if (Test-Path $native) {
    # files locked by the agent unlocked, decoy files removed
    Stop-Service $Service -ErrorAction SilentlyContinue
    & $native release -config "$Data\agent.json" 2>&1 | Out-Host
    # removes only the audit entries the agent added, restores the audit policy
    & $native audit-restore -config "$Data\agent.json" 2>&1 | Out-Host
  }
  if (Get-Service $Service -ErrorAction SilentlyContinue) {
    try { Stop-Service $Service -Force -ErrorAction Stop }
    catch { throw "Le service est protégé contre l'arrêt : levez la protection depuis la console (Parc > hôte > Agent > Lever la protection), puis relancez la désinstallation." }
    sc.exe delete $Service | Out-Null; Check-Native 'sc.exe delete'
  }
  Remove-Item -Recurse -Force $Root, $Data -ErrorAction SilentlyContinue
  Write-Host 'Agent désinstallé.'; return
}
if (-not $env:SAF_SECRET) { throw 'SAF_SECRET manquant.' }
if (-not $env:SAF_CA_SHA256 -and -not $env:SAF_INSECURE_TOFU) { throw 'SAF_CA_SHA256 manquant (empreinte affichée dans la console, page Déploiement).' }

Step 'Prérequis'
$pre = Test-Prereqs
$pre | Format-Table -AutoSize | Out-String | Write-Host
if ($pre | Where-Object { $_.État -eq 'ÉCHEC' }) { throw 'Prérequis non satisfaits.' }

Step 'Autorité de certification du serveur (épinglée)'
[SafPin]::Install($env:SAF_CA_SHA256)
try {
  $wc = New-Object Net.WebClient
  $wc.Encoding = [Text.Encoding]::UTF8
  $caPem = $wc.DownloadString("$Base/api/v1/agent/ca.pem")
} finally { [SafPin]::Reset() }
$b64 = ($caPem -replace '-----[A-Z ]+-----', '' -replace '\s', '')
$cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (,[Convert]::FromBase64String($b64))
$sha = [Security.Cryptography.SHA256]::Create()
$fp = ([BitConverter]::ToString($sha.ComputeHash($cert.RawData)) -replace '-', '').ToLower()
if ($env:SAF_CA_SHA256) {
  if ($fp -ne $env:SAF_CA_SHA256.Trim().ToLower()) { throw "ÉCHEC : empreinte CA inattendue ($fp)." }
  Write-Host "    empreinte conforme : $fp"
} else { Write-Warning "Empreinte acceptée sans vérification (SAF_INSECURE_TOFU) : $fp" }

New-Item -ItemType Directory -Force -Path $Root, $Data, "$Data\db", "$Data\log" | Out-Null
Set-Content -Path "$Data\ca.pem" -Value $caPem -Encoding ascii
Set-Content -Path "$Data\enroll_secret" -Value $env:SAF_SECRET -NoNewline -Encoding ascii
# SIDs, not names: "Administrators" is "Administrateurs" on a French Windows.
icacls $Data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null; Check-Native 'icacls (données)'
icacls $Data /setowner '*S-1-5-32-544' /T /C /Q | Out-Null; Check-Native 'icacls (propriétaire des données)'

Step 'Agent'
$zip = Join-Path $env:TEMP 'sentinel-fim-agent-windows.zip'
if ($env:SAF_PACKAGE) { Copy-Item $env:SAF_PACKAGE $zip -Force }
else {
  [SafPin]::Install($fp)
  try { (New-Object Net.WebClient).DownloadFile("$Base/download/$PkgName", $zip) } finally { [SafPin]::Reset() }
}
if ($env:SAF_PACKAGE_SHA256) {
  $zh = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
  if ($zh -ne $env:SAF_PACKAGE_SHA256.Trim().ToLower()) { throw "ÉCHEC : empreinte du paquet inattendue ($zh)." }
}
if (Get-Service $Service -ErrorAction SilentlyContinue) {
  try { Stop-Service $Service -Force -ErrorAction Stop }
  catch { throw "Le service $Service est protégé contre l'arrêt : mettez l'agent à jour depuis la console (commande « Mettre à jour »), ou levez la protection (Parc > hôte > Agent) avant de réinstaller." }
}
Expand-Archive -Path $zip -DestinationPath $Root -Force
Remove-Item $zip -Force
icacls $Root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null; Check-Native 'icacls (binaires)'
# Owner = BUILTIN\Administrators (not the installing account): osqueryd, run as
# SYSTEM, refuses to start a binary that is not owned by Administrators/SYSTEM
# ("unsafe permissions"), and the owner of an extracted file is the user.
icacls $Root /setowner '*S-1-5-32-544' /T /C /Q | Out-Null; Check-Native 'icacls (propriétaire)'

if ($Edition -eq 'native') {
  $bin = Join-Path $Root 'sentinel-fim-agent.exe'
  $sig = Get-AuthenticodeSignature $bin
  if ($sig.Status -eq 'Valid') { Write-Host "    signature Authenticode valide : $($sig.SignerCertificate.Subject)" }
  else { Write-Warning "Agent non signé ($($sig.Status)) : signer le binaire avec le certificat de code de l'éditeur avant la production." }
  New-Item -ItemType Directory -Force -Path "$Data\state" | Out-Null
  $cfg = [ordered]@{ server = '{{AGENT_SERVERS}}'; ca_file = "$Data\ca.pem"; secret_file = "$Data\enroll_secret"; data_dir = "$Data\state"; log_file = "$Data\log\agent.log"; hash_max_mb = 256; scan_mbps = 40 }
  if ($env:SAF_PROXY) { $cfg.proxy = $env:SAF_PROXY }
  Set-Content -Path "$Data\agent.json" -Value ($cfg | ConvertTo-Json) -Encoding ascii

  Step 'Service'
  $cmd = "`"$bin`" service -config `"$Data\agent.json`""
  if (Get-Service $Service -ErrorAction SilentlyContinue) {
    Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service" -Name ImagePath -Value $cmd
    Set-Service $Service -StartupType Automatic
  } else {
    New-Service -Name $Service -DisplayName '{{BRAND}} Agent' -Description 'Surveillance de l''intégrité des fichiers et du registre' -BinaryPathName $cmd -StartupType Automatic | Out-Null
  }
  sc.exe failure $Service reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null; Check-Native 'sc.exe failure'
  sc.exe failureflag $Service 1 | Out-Null   # restart also after a controlled exit (remote upgrade, restart command)
  sc.exe sidtype $Service unrestricted | Out-Null

  Step 'Vérification'
  # before the service starts: the check enrols the agent (secret then erased)
  & $bin selftest -config "$Data\agent.json"
  if ($LASTEXITCODE -ne 0) { throw "Contrôle de recette en échec : voir $Data\log\agent.log." }
  Start-Service $Service
  for ($i = 0; $i -lt 30 -and (Get-Service $Service).Status -ne 'Running'; $i++) { Start-Sleep 2 }
  if ((Get-Service $Service).Status -ne 'Running') { Get-Content "$Data\log\agent.log" -Tail 30 -ErrorAction SilentlyContinue; throw "Le service $Service ne démarre pas." }
  Write-Host "==> {{AGENT}} (natif) installé et démarré. L'hôte apparaîtra dans la console sous une minute." -ForegroundColor Green
  return
}

$bin = Join-Path $Root 'sentinel-fim-agentd.exe'
$sig = Get-AuthenticodeSignature $bin
if ($sig.Status -eq 'Valid') { Write-Host "    signature Authenticode valide : $($sig.SignerCertificate.Subject)" }
else { Write-Warning "Signature Authenticode : $($sig.Status) (binaire osquery officiel attendu, non modifié)" }

$flags = @"
--tls_hostname=$Server
--tls_server_certs=$Data\ca.pem
--enroll_secret_path=$Data\enroll_secret
--enroll_tls_endpoint=/api/v1/osquery/enroll
--host_identifier=uuid
--config_plugin=tls
--config_tls_endpoint=/api/v1/osquery/config
--config_refresh=60
--logger_plugin=tls
--logger_tls_endpoint=/api/v1/osquery/log
--logger_tls_period=10
--disable_distributed=false
--distributed_plugin=tls
--distributed_interval=15
--distributed_tls_read_endpoint=/api/v1/osquery/distributed/read
--distributed_tls_write_endpoint=/api/v1/osquery/distributed/write
--disable_carver=false
--carver_start_endpoint=/api/v1/osquery/carve/start
--carver_continue_endpoint=/api/v1/osquery/carve/block
--disable_events=false
--enable_ntfs_event_publisher=true
--events_expiry=3600
--database_path=$Data\db
--pidfile=$Data\agent.pid
--logger_path=$Data\log
--watchdog_level=0
--utc
"@
Set-Content -Path "$Data\agent.flags" -Value $flags -Encoding ascii

Step 'Service'
# osqueryd detects the service control manager by itself: no extra argument.
# -D: daemon mode. osquery picks daemon or interactive shell from the binary's
# name; the renamed (white-label) binary would otherwise start as a shell and,
# without a console, crash as a service (0xc0000374). Same as the Linux unit.
$cmd = "`"$bin`" -D --flagfile=`"$Data\agent.flags`""
if (Get-Service $Service -ErrorAction SilentlyContinue) {
  # registry rather than sc.exe: PowerShell 5.1 mangles embedded quotes passed to native programs
  Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service" -Name ImagePath -Value $cmd
  Set-Service $Service -StartupType Automatic
} else {
  New-Service -Name $Service -DisplayName '{{BRAND}} Agent' -Description 'Surveillance de l''intégrité des fichiers' -BinaryPathName $cmd -StartupType Automatic | Out-Null
}
sc.exe failure $Service reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null; Check-Native 'sc.exe failure'
# osqueryd does not need a per-service SID
sc.exe sidtype $Service none | Out-Null
Start-Service $Service

Step 'Vérification'
# Running is not enough: a service that stops right after starting is restarted
# by the recovery actions and would look healthy. The same process must stay up.
$ok = $false; $pidSeen = 0; $since = $null
for ($i = 0; $i -lt 45; $i++) {
  Start-Sleep -Seconds 2
  $svc = Get-CimInstance Win32_Service -Filter "Name='$Service'"
  if ($svc.State -ne 'Running' -or -not $svc.ProcessId) { $pidSeen = 0; continue }
  if ($svc.ProcessId -ne $pidSeen) { $pidSeen = $svc.ProcessId; $since = Get-Date; continue }
  if (((Get-Date) - $since).TotalSeconds -ge 20) { $ok = $true; break }
}
if (-not $ok) {
  Write-Host "Le service s'arrête aussitôt démarré. Exécution au premier plan (20 s) pour diagnostic :" -ForegroundColor Yellow
  $p = Start-Process $bin -ArgumentList '-D', "--flagfile=`"$Data\agent.flags`"", '--verbose' -RedirectStandardError "$env:TEMP\saf-agent.err" -RedirectStandardOutput "$env:TEMP\saf-agent.out" -PassThru -WindowStyle Hidden
  Start-Sleep 20; if (-not $p.HasExited) { Stop-Process $p -Force }
  Get-Content "$env:TEMP\saf-agent.err" -Tail 30 -ErrorAction SilentlyContinue | Where-Object { $_ -match '^[EWF]\d|unsafe|error|denied' }
  Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7031, 7034 } -MaxEvents 3 -ErrorAction SilentlyContinue | Format-List TimeCreated, Message
  throw "Le service $Service ne reste pas démarré (voir ci-dessus, et la fiche de l'hôte dans la console)."
}
Write-Host "==> {{AGENT}} installé et démarré. L'hôte apparaîtra dans la console sous une minute." -ForegroundColor Green
