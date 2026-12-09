# {{BRAND}} — installation de l'agent Windows (v{{VERSION}})
# PowerShell administrateur :
#   $env:SAF_SECRET='...'; $env:SAF_CA_SHA256='...'; iex ((New-Object Net.WebClient).DownloadString('https://{{SERVER_HOST}}:{{SERVER_PORT}}/install/windows.ps1'))
# Variables : SAF_SECRET (obligatoire), SAF_CA_SHA256 (recommandé), SAF_PACKAGE (zip local, hors ligne)
$ErrorActionPreference = 'Stop'
$Server  = '{{SERVER_HOST}}:{{SERVER_PORT}}'
$Base    = "https://$Server"
$Root    = Join-Path $env:ProgramFiles 'SENTINEL-FIM'
$Data    = Join-Path $env:ProgramData 'SENTINEL-FIM'
$Service = 'SentinelFimAgent'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Exécuter en administrateur.' }
if (-not $env:SAF_SECRET) { throw 'SAF_SECRET manquant.' }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host '==> Récupération et vérification de l''autorité de certification'
[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
$caPem = (New-Object Net.WebClient).DownloadString("$Base/api/v1/agent/ca.pem")
[Net.ServicePointManager]::ServerCertificateValidationCallback = $null
$b64 = ($caPem -replace '-----[A-Z ]+-----', '' -replace '\s', '')
$cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (,[Convert]::FromBase64String($b64))
$fp = ([BitConverter]::ToString((New-Object Security.Cryptography.SHA256Managed).ComputeHash($cert.RawData)) -replace '-', '').ToLower()
if ($env:SAF_CA_SHA256) {
  if ($fp -ne $env:SAF_CA_SHA256.ToLower()) { throw "ÉCHEC : empreinte CA inattendue ($fp)." }
  Write-Host "    empreinte conforme : $fp"
} else { Write-Warning "Empreinte non vérifiée : $fp" }

New-Item -ItemType Directory -Force -Path $Root, $Data, "$Data\db", "$Data\log" | Out-Null
Set-Content -Path "$Data\ca.pem" -Value $caPem -Encoding ascii
Set-Content -Path "$Data\enroll_secret" -Value $env:SAF_SECRET -NoNewline -Encoding ascii
icacls $Data /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null

Write-Host '==> Téléchargement de l''agent'
$zip = Join-Path $env:TEMP 'sentinel-fim-agent-windows.zip'
if ($env:SAF_PACKAGE) { Copy-Item $env:SAF_PACKAGE $zip -Force }
else {
  # The CA is trusted only for this download: validate the chain against it.
  $ca = $cert
  [Net.ServicePointManager]::ServerCertificateValidationCallback = {
    param($s, $c, $chain, $err)
    $ch = New-Object Security.Cryptography.X509Certificates.X509Chain
    $ch.ChainPolicy.RevocationMode = 'NoCheck'
    $ch.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
    $ch.ChainPolicy.ExtraStore.Add($ca) | Out-Null
    $ok = $ch.Build([Security.Cryptography.X509Certificates.X509Certificate2]$c)
    $ok -and ($ch.ChainElements[$ch.ChainElements.Count-1].Certificate.Thumbprint -eq $ca.Thumbprint)
  }
  (New-Object Net.WebClient).DownloadFile("$Base/download/sentinel-fim-agent-windows.zip", $zip)
  [Net.ServicePointManager]::ServerCertificateValidationCallback = $null
}
if (Get-Service $Service -ErrorAction SilentlyContinue) { Stop-Service $Service -Force }
Expand-Archive -Path $zip -DestinationPath $Root -Force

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
--utc
"@
Set-Content -Path "$Data\agent.flags" -Value $flags -Encoding ascii

Write-Host '==> Service'
$bin = Join-Path $Root 'sentinel-fim-agentd.exe'
if (-not (Get-Service $Service -ErrorAction SilentlyContinue)) {
  New-Service -Name $Service -DisplayName '{{BRAND}} Agent' -Description 'Surveillance de l''intégrité des fichiers' `
    -BinaryPathName "`"$bin`" -D --flagfile=`"$Data\agent.flags`" --service" -StartupType Automatic | Out-Null
  sc.exe failure $Service reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
}
Start-Service $Service
Write-Host "==> {{AGENT}} installé. L'hôte apparaîtra dans la console sous une minute."
