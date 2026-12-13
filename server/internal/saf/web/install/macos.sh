#!/bin/bash
# {{BRAND}} — installation de l'agent macOS (v{{VERSION}})
# Usage (root) : curl -fsSk https://{{SERVER_HOST}}:{{SERVER_PORT}}/install/macos.sh | sudo SAF_SECRET=... SAF_CA_SHA256=... bash
# Surveillance par kqueue et analyses ; le programme auteur n'est pas attribué sur macOS.
set -euo pipefail
SERVER="{{SERVER_HOST}}:{{SERVER_PORT}}"
BASE="https://${SERVER}"
[ "$(id -u)" = "0" ] || { echo "Exécuter en root (sudo)." >&2; exit 1; }
[ -n "${SAF_SECRET:-}" ] || { echo "SAF_SECRET manquant." >&2; exit 1; }
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  arm64) ARCH=arm64 ;;
  *) echo "Architecture $(uname -m) non prise en charge." >&2; exit 1 ;;
esac
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
echo "==> Récupération et vérification de l'autorité de certification"
curl -fsSk "${BASE}/api/v1/agent/ca.pem" -o "$TMP/ca.pem"
FP=$(openssl x509 -in "$TMP/ca.pem" -outform der | shasum -a 256 | cut -d' ' -f1)
if [ -n "${SAF_CA_SHA256:-}" ]; then
  [ "$FP" = "$SAF_CA_SHA256" ] || { echo "ÉCHEC : empreinte CA inattendue ($FP). Installation interrompue." >&2; exit 1; }
  echo "    empreinte conforme : $FP"
else
  echo "    ATTENTION : empreinte non vérifiée (SAF_CA_SHA256 absent) : $FP"
fi
install -d -m 0755 /etc/sentinel-fim /usr/local/sentinel-fim/bin
install -d -m 0700 /var/db/sentinel-fim
install -m 0644 "$TMP/ca.pem" /etc/sentinel-fim/ca.pem
umask 077; printf '%s' "$SAF_SECRET" > /etc/sentinel-fim/enroll_secret; umask 022
echo "==> Téléchargement de l'agent"
curl -fsS --cacert /etc/sentinel-fim/ca.pem "${BASE}/download/sentinel-fim-agent-bin-darwin-${ARCH}" -o "$TMP/sentinel-fim-agent"
install -m 0755 "$TMP/sentinel-fim-agent" /usr/local/sentinel-fim/bin/sentinel-fim-agent
xattr -d com.apple.quarantine /usr/local/sentinel-fim/bin/sentinel-fim-agent 2>/dev/null || true
echo "==> Configuration"
SERVERS="${SAF_SERVERS:-{{AGENT_SERVERS}}}"
cat > /etc/sentinel-fim/agent.json <<EOF2
{"server": "$SERVERS", "ca_file": "/etc/sentinel-fim/ca.pem", "secret_file": "/etc/sentinel-fim/enroll_secret", "data_dir": "/var/db/sentinel-fim", "log_file": "/var/log/sentinel-fim-agent.log"${SAF_PROXY:+, "proxy": "$SAF_PROXY"}}
EOF2
chmod 0600 /etc/sentinel-fim/agent.json
curl -fsS --cacert /etc/sentinel-fim/ca.pem "${BASE}/download/com.optimiumnexus.sentinel-fim-agent.plist" -o /Library/LaunchDaemons/com.optimiumnexus.sentinel-fim-agent.plist
chmod 0644 /Library/LaunchDaemons/com.optimiumnexus.sentinel-fim-agent.plist
launchctl bootout system/com.optimiumnexus.sentinel-fim-agent 2>/dev/null || true
# launchd finishes the bootout asynchronously: an immediate bootstrap answers
# "5: Input/output error" (reinstallation, update). Retry for up to 15 s.
for i in $(seq 1 15); do
  launchctl bootstrap system /Library/LaunchDaemons/com.optimiumnexus.sentinel-fim-agent.plist 2>/dev/null && break
  [ "$i" = 15 ] && { launchctl bootstrap system /Library/LaunchDaemons/com.optimiumnexus.sentinel-fim-agent.plist; exit 1; }
  sleep 1
done
echo "==> {{AGENT}} installé (launchd). L'hôte apparaîtra dans la console sous une minute."
