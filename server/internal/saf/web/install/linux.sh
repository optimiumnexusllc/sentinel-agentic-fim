#!/usr/bin/env bash
# {{BRAND}} — installation de l'agent Linux (v{{VERSION}})
# Usage (root) : curl -fsSk https://{{SERVER_HOST}}:{{SERVER_PORT}}/install/linux.sh | SAF_SECRET=... SAF_CA_SHA256=... bash
# Variables :
#   SAF_SECRET      secret d'enrôlement du groupe (obligatoire)
#   SAF_CA_SHA256   empreinte attendue de l'autorité TLS (fortement recommandé)
#   SAF_EDITION     native | osquery  agent natif SENTINEL (défaut) ou édition osquery + capteur eBPF Tetragon
#   SAF_PROXY       proxy HTTP(S) sortant de l'agent natif (facultatif)
#   SAF_REALTIME    auto | on | off   édition osquery : capteur noyau eBPF (défaut : auto)
#   SAF_AUDIT       on | off          édition osquery : attribution via audit (défaut : off ; incompatible avec auditd)
#   SAF_PACKAGE     chemin local d'une archive agent (installation hors ligne)
set -euo pipefail

SERVER="{{SERVER_HOST}}:{{SERVER_PORT}}"
BASE="https://${SERVER}"
[ "$(id -u)" = "0" ] || { echo "Exécuter en root (sudo)." >&2; exit 1; }
[ -n "${SAF_SECRET:-}" ] || { echo "SAF_SECRET manquant." >&2; exit 1; }
EDITION="${SAF_EDITION:-native}"
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Architecture $(uname -m) non prise en charge." >&2; exit 1 ;;
esac
if [ "$EDITION" = "osquery" ]; then
  [ "$ARCH" = amd64 ] || { echo "Édition osquery : amd64 uniquement (utiliser l'agent natif)." >&2; exit 1; }
  PKG="sentinel-fim-agent-osquery-linux-amd64.tar.gz"
else
  PKG="sentinel-fim-agent-linux-${ARCH}.tar.gz"
fi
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
  curl -fsS --cacert /etc/sentinel-fim/ca.pem "${BASE}/download/${PKG}" -o "$TMP/agent.tgz"
fi
# --keep-directory-symlink: never replace /lib, /bin… symlinks of merged-/usr systems
tar --keep-directory-symlink --no-overwrite-dir -xzf "$TMP/agent.tgz" -C /
echo "    version $(cat /opt/sentinel-fim/VERSION)"

echo "==> Configuration"
if [ "$(cat /opt/sentinel-fim/EDITION 2>/dev/null)" = "native" ]; then
  /opt/sentinel-fim/sbin/sentinel-fim-configure --server "${SAF_SERVERS:-{{AGENT_SERVERS}}}" ${SAF_PROXY:+--proxy "$SAF_PROXY"}
else
  /opt/sentinel-fim/sbin/sentinel-fim-configure --server "$SERVER" --realtime "${SAF_REALTIME:-auto}" --audit "${SAF_AUDIT:-off}"
fi
echo "==> {{AGENT}} installé. L'hôte apparaîtra dans la console sous une minute."
