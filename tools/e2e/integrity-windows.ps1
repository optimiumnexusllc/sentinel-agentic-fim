# Recette des contrôles d'intégrité avancés sur Windows Server réel, agent natif
# installé par la commande de la console (Windows PowerShell 5.1).
$ErrorActionPreference = 'Stop'
function S { python tools\e2e\safctl.py @args; if ($LASTEXITCODE) { Get-Content C:\ProgramData\SENTINEL-FIM\log\agent.log -Tail 40; throw "safctl $($args -join ' ')" } }
function W { python tools\e2e\safctl.py wait-event --timeout 150 @args; if ($LASTEXITCODE) { Get-Content C:\ProgramData\SENTINEL-FIM\log\agent.log -Tail 40; throw "constat attendu absent : $($args -join ' ')" } }
function Step($t) { Write-Host ""; Write-Host "=== $t" }
$log = 'C:\ProgramData\SENTINEL-FIM\log\agent.log'

Step "Fin de l'apprentissage initial"
for ($i = 0; $i -lt 120; $i++) { if (Select-String -Path $log -Pattern "tat d'int" -Quiet) { break }; Start-Sleep 5 }

Step 'Profil : répertoire financier surveillé'
New-Item -ItemType Directory -Force C:\Finance\Compta, C:\Finance\Paie, C:\Finance\Tresorerie | Out-Null
foreach ($d in 'Compta', 'Paie', 'Tresorerie') { 1..14 | ForEach-Object { Set-Content "C:\Finance\$d\piece-$_.csv" ((("Ecriture comptable $_;montant;devise`r`n") * 200)) } }
Set-Content C:\Finance\Compta\contrat.txt 'contrat de prestation'
Set-Content C:\Finance\Compta\config-paiement.ini "endpoint=https://pay.banque.local`r`n"
'{"paths":[{"path":"C:\\Finance\\%%","category":"Données financières","criticality":4}]}' | Set-Content -Encoding ascii $env:TEMP\profile.json
S profile-merge prf_windows_core $env:TEMP\profile.json

Step 'Politique : verrouillage, restauration, leurres, suspension des rançongiciels'
'{"locks":["C:\\Finance\\Compta\\config-paiement.ini"],"auto_restore":true,"ransomware_response":"suspend","decoy_dirs":["C:\\Finance\\Compta"],"scan_minutes":5}' | Set-Content -Encoding ascii $env:TEMP\policy.json
S policy-merge $env:TEMP\policy.json
$locked = 'C:\Finance\Compta\config-paiement.ini'
for ($i = 0; $i -lt 80; $i++) { if ((icacls $locked | Out-String) -match '\(DENY\)') { break }; Start-Sleep 3 }
icacls $locked
if (-not ((icacls $locked | Out-String) -match '\(DENY\)')) { Get-Content $log -Tail 40; throw 'verrou (refus d''écriture) non posé' }
for ($i = 0; $i -lt 40; $i++) { if (Get-ChildItem -Force C:\Finance\Compta -Filter 'Comptes-Clients-*') { break }; Start-Sleep 5 }
$decoy = Get-ChildItem -Force C:\Finance\Compta -Filter 'Comptes-Clients-*' | Select-Object -First 1
if (-not $decoy) { Get-Content $log -Tail 40; throw 'fichier leurre absent' }
$ref = (Get-FileHash $locked).Hash
Start-Sleep 30

Step '1. Verrouillage : écriture refusée par Windows, tentative signalée avec son auteur'
$refused = $false
try { Add-Content $locked 'endpoint=https://evil.example' } catch { $refused = $true; Write-Host "refusé : $($_.Exception.Message)" }
if (-not $refused) { throw 'écriture acceptée sur un fichier verrouillé' }
python tools\e2e\safctl.py wait-event --timeout 150 --q config-paiement.ini --action blocked --need-identity
if ($LASTEXITCODE) {
  Write-Host '--- diagnostic : SACL du fichier, stratégie d''audit, derniers 4656'
  (Get-Acl -Audit $locked).Sddl
  auditpol /get /subcategory:'{0CCE921D-69AE-11D9-BED3-505054503030}'
  auditpol /get /subcategory:'{0CCE9223-69AE-11D9-BED3-505054503030}'
  Get-WinEvent -FilterHashtable @{ LogName = 'Security'; StartTime = (Get-Date).AddMinutes(-4) } -ErrorAction SilentlyContinue | Group-Object Id | Format-Table Count, Name
  Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4656 } -MaxEvents 3 -ErrorAction SilentlyContinue | Format-List TimeCreated, KeywordsDisplayNames, Message
  Get-Content $log -Tail 30
  throw 'tentative bloquée non signalée'
}

Step '2. Verrou retiré puis fichier modifié : constat, restauration, verrou remis'
icacls $locked /remove:d '*S-1-1-0' | Out-Null
Add-Content $locked 'endpoint=https://evil.example'
W --q config-paiement.ini --finding lock_bypassed
for ($i = 0; $i -lt 30; $i++) { if ((Get-FileHash $locked).Hash -eq $ref -and ((icacls $locked | Out-String) -match '\(DENY\)')) { break }; Start-Sleep 2 }
if ((Get-FileHash $locked).Hash -ne $ref) { throw 'contenu non restauré' }
if (-not ((icacls $locked | Out-String) -match '\(DENY\)')) { throw 'verrou non remis' }

Step '3. Exécutable caché dans un flux de données alternatif'
Set-Content -Path C:\Finance\Compta\contrat.txt -Stream payload.exe -Encoding Byte -Value ([byte[]](0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00))
W --q contrat.txt --finding ads_executable

Step '4. Écriture accordée à Tout le monde, propriétaire changé'
icacls C:\Finance\Compta\contrat.txt /grant '*S-1-1-0:(M)' | Out-Null
W --q contrat.txt --finding world_writable
icacls C:\Finance\Compta\contrat.txt /setowner '*S-1-5-18' | Out-Null
W --q contrat.txt --finding owner_changed

Step '5. Horodatage falsifié'
Add-Content C:\Finance\Paie\piece-1.csv 'ligne ajoutée'
(Get-Item C:\Finance\Paie\piece-1.csv).LastWriteTime = Get-Date '2019-03-01 10:00'
W --q piece-1.csv --finding timestomp

Step '6. Exécutable non signé déposé dans le démarrage automatique (et inventaire)'
$startup = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp'
Copy-Item 'C:\Program Files\SENTINEL-FIM\sentinel-fim-agent.exe' "$startup\updater.exe"
W --q updater.exe --finding unsigned_binary | Tee-Object -FilePath $env:TEMP\unsigned.json
if (-not (Select-String -Path $env:TEMP\unsigned.json -Pattern 'Fichier inattendu' -Quiet)) { throw 'inventaire du démarrage automatique : fichier inattendu non signalé' }
Remove-Item "$startup\updater.exe" -Force

Step '7. Exécutable signé par Microsoft (catalogue Windows) : origine reconnue'
Copy-Item C:\Windows\System32\notepad.exe C:\Finance\Tresorerie\outil.exe
W --q outil.exe --action created | Tee-Object -FilePath $env:TEMP\signed.json
$sig = Get-Content $env:TEMP\signed.json -Raw
if ($sig -notmatch '"status": "valid"' -or $sig -notmatch 'Microsoft') { throw "signature Authenticode non reconnue : $sig" }

Step '8. Fichier leurre modifié'
# from a separate short-lived process: touching a decoy makes the agent suspend its author
$before = (Get-FileHash -LiteralPath $decoy.FullName).Hash
cmd.exe /c "echo chiffre>> `"$($decoy.FullName)`""
Write-Host "cmd : code $LASTEXITCODE, empreinte $before -> $((Get-FileHash -LiteralPath $decoy.FullName).Hash)"
python tools\e2e\safctl.py wait-event --timeout 150 --q $decoy.Name --finding decoy_touched
if ($LASTEXITCODE) {
  Write-Host '--- diagnostic : événements du fichier leurre, attributs, journal'
  python tools\e2e\safctl.py wait-event --timeout 5 --q $decoy.Name
  Get-Item -Force -LiteralPath $decoy.FullName | Format-List FullName, Attributes, Length, LastWriteTime
  Get-Content C:\ProgramData\SENTINEL-FIM\state\decoys.json -ErrorAction Continue
  Get-Content $log -Tail 20
  throw 'fichier leurre modifié non signalé'
}

Step '9. Rançongiciel simulé : chiffrement, renommage, notes de rançon (programme distinct)'
@'
$rnd = New-Object System.Random
foreach ($d in 'Compta', 'Paie', 'Tresorerie') {
  Get-ChildItem "C:\Finance\$d" -Filter *.csv | ForEach-Object {
    $b = New-Object byte[] 6000; $rnd.NextBytes($b)
    [IO.File]::WriteAllBytes($_.FullName, $b)
    Rename-Item $_.FullName ($_.Name + '.lockbit')
    Start-Sleep -Milliseconds 50
  }
  Set-Content "C:\Finance\$d\README_TO_DECRYPT_FILES.txt" 'simulation de recette'
}
Start-Sleep 600
'@ | Set-Content -Encoding UTF8 C:\Windows\Temp\ransom-sim.ps1
$p = Start-Process powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\Windows\Temp\ransom-sim.ps1' -PassThru -WindowStyle Hidden
W --q 'C:\Finance' --action ransomware --contains "pid=$($p.Id)" --timeout 240 | Tee-Object -FilePath $env:TEMP\rw.json
if (-not (Select-String -Path $env:TEMP\rw.json -Pattern 'suspendu' -Quiet)) { throw "programme non suspendu : $(Get-Content $env:TEMP\rw.json -Raw)" }
$threads = (Get-Process -Id $p.Id).Threads
$suspended = @($threads | Where-Object { $_.ThreadState -eq 'Wait' -and $_.WaitReason -eq 'Suspended' }).Count
Write-Host "threads suspendus : $suspended / $($threads.Count)"
if ($suspended -lt 1) { throw 'le programme du rançongiciel n''est pas suspendu' }
Stop-Process -Id $p.Id -Force

Step '10. Désinstallation : verrous levés et leurres retirés'
S agent-command unprotect
$s = Get-Content server\internal\saf\web\install\windows.ps1 -Raw
$s = $s -replace '\{\{SERVER_HOST\}\}', 'localhost' -replace '\{\{SERVER_PORT\}\}', '8443' -replace '\{\{[A-Z_]+\}\}', 'SENTINEL'
Set-Content $env:TEMP\u.ps1 $s -Encoding UTF8
$env:SAF_UNINSTALL = '1'; & $env:TEMP\u.ps1; $env:SAF_UNINSTALL = $null
if ((icacls $locked | Out-String) -match '\(DENY\)') { throw 'verrou laissé après la désinstallation' }
if (Get-ChildItem -Force C:\Finance\Compta -Filter 'Comptes-Clients-*') { throw 'leurre laissé après la désinstallation' }
Write-Host ''
Write-Host 'Tous les contrôles avancés Windows sont validés.'
