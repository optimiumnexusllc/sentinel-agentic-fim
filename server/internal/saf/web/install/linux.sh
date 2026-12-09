#!/usr/bin/env bash
# {{BRAND}} — installation de l'agent Linux (v{{VERSION}})
# Usage (root) : curl -fsSk https://{{SERVER_HOST}}:{{SERVER_PORT}}/install/linux.sh | SAF_SECRET=... SAF_CA_SHA256=... bash
# Variables :
#   SAF_SECRET      secret d'enrôlement du groupe (obligatoire)
#   SAF_CA_SHA256   empreinte attendue de l'autorité TLS (fortement recommandé)
#   SAF_REALTIME    auto | on | off   capteur noyau eBPF (défaut : auto)
#   SAF_AUDIT       on | off          attribution via le sous-système audit (défaut : off ; incompatible avec auditd)
#   SAF_PACKAGE     chemin local d'une archive agent (installation hors ligne)
set -euo pipefail

SERVER="{{SERVER_HOST}}:{{SERVER_PORT}}"
BASE="https://${SERVER}"
[ "$(id -u)" = "0" ] || { echo "Exécuter en root (sudo)." >&2; exit 1; }
[ -n "${SAF_SECRET:-}" ] || { echo "SAF_SECRET manquant." >&2; exit 1; }
[ "$(uname -m)" = "x86_64" ] || { echo "Architecture $(uname -m) : utilisez le paquet arm64 si disponible." >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl requis." >&2; exit 1; }

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
echo "==> Récupération et vérification de l'autorité de certification"
curl -fsSk "${BASE}/api/v1/agent/ca.pem" -o "$TMP/ca.pem"
FP=$(openssl x509 -in "$TMP/ca.pem" -outform der | sha256sum | cut -d' ' -f1)
if [ -n "${SAF_CA_SHA256:-}" ]; then
  [ "$FP" = "$SAF_CA_SHA256" ] || { echo "ÉCHEC : empreinte CA inattendue ($FP). Installation interrompue." >&2; exit 1; }
  echo "    empreinte conforme : $FP"
else
  echo "    ATTENTION : empreinte non vérifiée (SAF_CA_SHA256 absent) : $FP"
fi
install -d -m 0755 /etc/sentinel-fim
install -m 0644 "$TMP/ca.pem" /etc/sentinel-fim/ca.pem
umask 077; printf '%s' "$SAF_SECRET" > /etc/sentinel-fim/enroll_secret; umask 022

echo "==> Téléchargement de l'agent"
if [ -n "${SAF_PACKAGE:-}" ]; then
  cp "$SAF_PACKAGE" "$TMP/agent.tgz"
else
  curl -fsS --cacert /etc/sentinel-fim/ca.pem "${BASE}/download/sentinel-fim-agent-linux-amd64.tar.gz" -o "$TMP/agent.tgz"
fi
tar -xzf "$TMP/agent.tgz" -C /
echo "    version $(cat /opt/sentinel-fim/VERSION)"

echo "==> Configuration"
/opt/sentinel-fim/sbin/sentinel-fim-configure --server "$SERVER" --realtime "${SAF_REALTIME:-auto}" --audit "${SAF_AUDIT:-off}"
echo "==> {{AGENT}} installé. L'hôte apparaîtra dans la console sous une minute."
