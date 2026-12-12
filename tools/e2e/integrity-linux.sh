#!/usr/bin/env bash
# Recette des contrôles d'intégrité avancés sur un hôte Linux réel, agent natif
# installé par la commande de la console. Chaque contrôle provoque la situation
# réelle (commande système) et attend le constat de l'agent sur le serveur.
set -euo pipefail
S="python3 tools/e2e/safctl.py"
W() { $S wait-event --timeout 120 "$@" || { echo "--- journal de l'agent"; sudo tail -40 /var/log/sentinel-fim/agent.log; sudo journalctl -u sentinel-fim-agent --no-pager | tail -15; return 1; }; }
step() { echo; echo "=== $*"; }
LOG=/var/log/sentinel-fim/agent.log

step "Fin de l'apprentissage initial"
for _ in $(seq 120); do sudo grep -q "tat d'int" "$LOG" 2>/dev/null && break; sleep 5; done
sudo grep "tat d'int" "$LOG" | tail -1

step "Profil : répertoire financier surveillé, inventaire de /etc/cron.d"
sudo mkdir -p /srv/finance/compta /srv/finance/paie /srv/finance/tresorerie
allowed=$(find /etc/cron.d -maxdepth 1 -type f -printf '"%f",' | sed 's/,$//')
cat > /tmp/profile.json <<EOF
{"paths":[{"path":"/srv/finance/%%","category":"Données financières","criticality":4}],
 "inventories":[{"dir":"/etc/cron.d","allowed":[${allowed}],"required":["e2e-required"]}]}
EOF
sudo touch /etc/cron.d/e2e-required
$S profile-merge prf_linux_bank_apps /tmp/profile.json
sudo python3 - <<'EOF'
import os
for d in ("compta", "paie", "tresorerie"):
    for i in range(1, 15):
        with open(f"/srv/finance/{d}/piece-{i}.csv", "w") as f:
            f.write(f"Écriture comptable {i};montant;devise\n" * 200)
EOF

step "Politique : verrouillage, restauration, leurres, suspension des rançongiciels"
cat > /tmp/policy.json <<'EOF'
{"locks":["/etc/ssh/sshd_config"],"auto_restore":true,"ransomware_response":"suspend","decoy_dirs":["/srv/finance/compta"],"scan_minutes":5}
EOF
$S policy-merge /tmp/policy.json
for _ in $(seq 60); do lsattr /etc/ssh/sshd_config 2>/dev/null | cut -c1-20 | grep -q i && break; sleep 3; done
lsattr /etc/ssh/sshd_config
lsattr /etc/ssh/sshd_config | cut -c1-20 | grep -q i || { echo "::error::verrou (attribut immuable) non posé"; sudo tail -30 "$LOG"; exit 1; }
for _ in $(seq 40); do [ -n "$(find /srv/finance/compta -maxdepth 1 -iname '*comptes-clients*')" ] && break; sleep 5; done
[ -n "$(find /srv/finance/compta -maxdepth 1 -iname '*comptes-clients*')" ] || { echo "::error::fichier leurre absent"; sudo tail -30 "$LOG"; exit 1; }
REF=$(sha256sum /etc/ssh/sshd_config | cut -d' ' -f1)
sleep 30   # the new files of /srv/finance are learned

step "1. Verrouillage : écriture refusée par le noyau, même pour root"
if echo "# e2e" | sudo tee -a /etc/ssh/sshd_config >/dev/null 2>&1; then echo "::error::écriture acceptée sur un fichier verrouillé"; exit 1; fi
echo "écriture refusée (Operation not permitted) : OK"

step "2. Verrou retiré puis fichier modifié : constat, restauration, verrou remis"
sudo chattr -i /etc/ssh/sshd_config && echo "PermitRootLogin yes # e2e" | sudo tee -a /etc/ssh/sshd_config >/dev/null
W --q sshd_config --finding lock_bypassed
for _ in $(seq 30); do [ "$(sha256sum /etc/ssh/sshd_config | cut -d' ' -f1)" = "$REF" ] && lsattr /etc/ssh/sshd_config | cut -c1-20 | grep -q i && break; sleep 2; done
[ "$(sha256sum /etc/ssh/sshd_config | cut -d' ' -f1)" = "$REF" ] || { echo "::error::contenu non restauré"; exit 1; }
lsattr /etc/ssh/sshd_config | cut -c1-20 | grep -q i || { echo "::error::verrou non remis"; exit 1; }
W --q sshd_config --finding restored

step "3. Programme SUID déposé"
sudo cp /bin/true /usr/bin/e2e-suid && sudo chmod 4755 /usr/bin/e2e-suid
W --q e2e-suid --finding setuid

step "4. Capacités du noyau"
sudo cp /bin/true /usr/bin/e2e-cap && sleep 3 && sudo setcap cap_net_raw,cap_sys_admin+ep /usr/bin/e2e-cap
W --q e2e-cap --finding caps_added

step "5. Fichier modifiable par tous + fichier inattendu (inventaire)"
echo "* * * * * root /tmp/x" | sudo tee /etc/cron.d/e2e-ww >/dev/null && sudo chmod 666 /etc/cron.d/e2e-ww
W --q e2e-ww --finding world_writable | tee /tmp/ww.json
grep -q "Fichier inattendu" /tmp/ww.json || { echo "::error::inventaire : fichier inattendu non signalé"; exit 1; }

step "6. Fichier requis supprimé (inventaire)"
sudo rm /etc/cron.d/e2e-required
for _ in $(seq 30); do $S wait-event --timeout 5 --q e2e-required --action deleted 2>/dev/null | grep -q "requis absent" && break; sleep 3; done
$S wait-event --timeout 10 --q e2e-required --action deleted | grep -q "requis absent" || { echo "::error::fichier requis absent non signalé"; exit 1; }

step "7. Attribut immuable posé puis retiré (constaté par l'analyse : le noyau ne le notifie pas), attribut étendu"
sudo chattr +i /etc/hosts
$S agent-command scan
W --q /etc/hosts --finding immutable_added
sudo chattr -i /etc/hosts
$S agent-command scan
W --q /etc/hosts --finding immutable_removed
sudo python3 -c "import os; os.setxattr('/etc/hosts', 'user.e2e', b'1')"
W --q /etc/hosts --finding xattr_changed

step "8. Lien symbolique redirigé"
sudo ln -s /etc/ssl/openssl.cnf /etc/ssl/e2e-current.cnf
W --q e2e-current.cnf --finding symlink_created
echo "evil" > /tmp/evil.cnf && sudo ln -sfn /tmp/evil.cnf /etc/ssl/e2e-current.cnf
W --q e2e-current.cnf --finding symlink_retarget

step "9. Lien physique vers /etc/shadow (constaté par l'analyse : seul l'inode du fichier est notifié)"
sudo ln /etc/shadow /var/tmp/e2e-shadow-link
$S agent-command scan
W --q /etc/shadow --finding hardlink_added
sudo rm -f /var/tmp/e2e-shadow-link

step "10. Horodatage falsifié"
echo "10.9.9.9 e2e.timestomp" | sudo tee -a /etc/hosts >/dev/null && sudo touch -d "2019-03-01 10:00" /etc/hosts
W --q /etc/hosts --finding timestomp

step "11. Binaire système différent de son paquet"
BIN=/usr/bin/tac; dpkg -S "$BIN"
printf '\n' | sudo tee -a "$BIN" >/dev/null
W --q /usr/bin/tac --finding package_mismatch | tee /tmp/pkg.json
grep -q '"status": "modified"' /tmp/pkg.json || { echo "::error::comparaison au paquet"; exit 1; }

step "12. Fichier leurre modifié"
DECOY=$(basename "$(find /srv/finance/compta -maxdepth 1 -iname '*comptes-clients*' | head -1)")
# from a separate short-lived process: touching a decoy makes the agent suspend its author
sudo sh -c "echo chiffre >> '/srv/finance/compta/$DECOY'"
W --q "$DECOY" --finding decoy_touched

step "13. Rançongiciel simulé : chiffrement, renommage, notes de rançon"
cat > /tmp/ransom-sim.py <<'EOF'
import os, sys, time
for d in ("compta", "paie", "tresorerie"):
    base = f"/srv/finance/{d}"
    for n in sorted(os.listdir(base)):
        p = os.path.join(base, n)
        if not n.endswith(".csv"):
            continue
        with open(p, "wb") as f:
            f.write(os.urandom(6000))
        os.rename(p, p + ".lockbit")
        time.sleep(0.05)
    with open(os.path.join(base, "README_TO_DECRYPT_FILES.txt"), "w") as f:
        f.write("vos fichiers sont chiffrés (simulation de recette)\n")
time.sleep(600)  # stays alive: the agent must suspend it
EOF
sudo nohup python3 /tmp/ransom-sim.py >/dev/null 2>&1 &
W --q /srv/finance --action ransomware --contains cmdline=ransom-sim --timeout 180 | tee /tmp/rw.json
grep -q "suspendu" /tmp/rw.json || { echo "::error::programme non suspendu"; cat /tmp/rw.json; exit 1; }
PID=$(pgrep -f ransom-sim.py | head -1)
ps -o pid,stat,cmd -p "$PID"
ps -o stat= -p "$PID" | grep -q T || { echo "::error::le processus n'est pas arrêté (état T)"; exit 1; }
sudo kill -9 "$PID" || true

step "14. Contrôle d'inventaire à la demande"
sudo touch /etc/cron.d/e2e-hidden-job
$S inventory-check
W --q e2e-hidden-job --source inventory --timeout 120 | grep -q "Fichier inattendu" || { echo "::error::inventaire à la demande"; exit 1; }

step "15. Désinstallation : verrous levés et leurres retirés"
sudo systemctl stop sentinel-fim-agent
sudo /opt/sentinel-fim/bin/sentinel-fim-agent release
lsattr /etc/ssh/sshd_config
if lsattr /etc/ssh/sshd_config | cut -c1-20 | grep -q i; then echo "::error::verrou laissé après libération"; exit 1; fi
if [ -n "$(find /srv/finance/compta -maxdepth 1 -iname '*comptes-clients*')" ]; then echo "::error::leurre laissé"; exit 1; fi
echo; echo "Tous les contrôles avancés Linux sont validés."
