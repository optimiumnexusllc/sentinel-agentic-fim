#!/usr/bin/env bash
# SENTINEL-AGENTIC-FIM — signature des livrables. © Optimium Nexus LLC.
#
#   tools/sign/sign.sh win  FICHIER   Authenticode (.exe, .msi)
#   tools/sign/sign.sh rpm  FICHIER   signature GPG intégrée au paquet rpm
#   tools/sign/sign.sh deb  FICHIER   signature GPG intégrée au paquet deb (debsigs, rôle origin)
#   tools/sign/sign.sh sums DOSSIER   SHA256SUMS.asc (signature GPG détachée) + clé publique
#   tools/sign/sign.sh status         ce qui sera signé, d'après l'environnement
#
# Chaque signature ne s'exécute que si ses moyens sont fournis ; sinon le
# fichier reste tel quel et une ligne « non signé » l'indique. Avec
# SAF_SIGN_REQUIRED=1, un moyen absent fait échouer la construction : une
# livraison bancaire ne part jamais non signée par mégarde.
#
# Authenticode, dans l'ordre de préférence :
#   1. Azure Artifact Signing (clé gardée par Microsoft dans un HSM FIPS 140-2 niveau 3)
#      SAF_AZSIGN_ENDPOINT  ex. weu.codesigning.azure.net
#      SAF_AZSIGN_ACCOUNT   compte de signature
#      SAF_AZSIGN_PROFILE   profil de certificat
#      SAF_AZSIGN_TOKEN     jeton d'accès (az account get-access-token --resource https://codesigning.azure.net)
#      SAF_JSIGN_JAR        chemin de jsign (https://github.com/ebourg/jsign)
#   2. certificat PKCS#12 historique : SAF_SIGN_PFX, SAF_SIGN_PASS (osslsigncode)
# GPG : SAF_GPG_KEY_ID (empreinte de la clé de signature déjà importée dans GNUPGHOME,
#   gpg.conf réglé pour un usage non interactif, voir docs/SIGNATURE-LIVRAISONS.md).
set -euo pipefail

TSA_MS=http://timestamp.acs.microsoft.com
TSA_PFX=${SAF_SIGN_TSA:-http://timestamp.digicert.com} # « none » : sans horodatage (essais)
DESC="SENTINEL-AGENTIC-FIM"
URL="https://github.com/optimiumnexusllc/sentinel-agentic-fim"

azure() { [ -n "${SAF_AZSIGN_ENDPOINT:-}" ] && [ -n "${SAF_AZSIGN_ACCOUNT:-}" ] && [ -n "${SAF_AZSIGN_PROFILE:-}" ] && [ -n "${SAF_AZSIGN_TOKEN:-}" ] && [ -n "${SAF_JSIGN_JAR:-}" ]; }
pfx() { [ -n "${SAF_SIGN_PFX:-}" ]; }
gpgkey() { [ -n "${SAF_GPG_KEY_ID:-}" ]; }

unsigned() { # moyen fichier
  if [ "${SAF_SIGN_REQUIRED:-0}" = 1 ]; then
    echo "ERREUR : $2 non signé ($1 absent) et SAF_SIGN_REQUIRED=1" >&2; exit 1
  fi
  echo "    non signé ($1 absent) : $(basename "$2")"
}

win() {
  local f=$1
  if azure; then
    local ep=${SAF_AZSIGN_ENDPOINT#https://}; ep=${ep%/}
    java -jar "$SAF_JSIGN_JAR" --storetype TRUSTEDSIGNING --keystore "$ep" \
      --storepass "$SAF_AZSIGN_TOKEN" --alias "$SAF_AZSIGN_ACCOUNT/$SAF_AZSIGN_PROFILE" \
      --alg SHA-256 --tsaurl "$TSA_MS" --tsmode RFC3161 --name "$DESC" --url "$URL" "$f" >/dev/null
    echo "    signé Authenticode (Azure Artifact Signing) : $(basename "$f")"
  elif pfx; then
    local ts=(-ts "$TSA_PFX"); [ "$TSA_PFX" = none ] && ts=() # essais hors ligne seulement
    osslsigncode sign -pkcs12 "$SAF_SIGN_PFX" -pass "${SAF_SIGN_PASS:-}" -h sha256 "${ts[@]}" \
      -n "$DESC" -i "$URL" -in "$f" -out "$f.signed" >/dev/null
    mv "$f.signed" "$f"
    echo "    signé Authenticode (certificat PKCS#12) : $(basename "$f")"
  else
    unsigned "certificat Authenticode" "$f"; return 0
  fi
  if command -v osslsigncode >/dev/null; then # contrôle : la signature est lisible
    local sig; sig=$(mktemp -u)
    osslsigncode extract-signature -in "$f" -out "$sig" >/dev/null 2>&1 && [ -s "$sig" ] || { rm -f "$sig"; echo "ERREUR : signature illisible dans $f" >&2; exit 1; }
    rm -f "$sig"
  fi
}

rpmsig() {
  local f=$1
  gpgkey || { unsigned "clé GPG" "$f"; return 0; }
  rpmsign --addsign --define "_gpg_name $SAF_GPG_KEY_ID" --define "_gpg_digest_algo sha256" "$f" >/dev/null 2> >(grep -v GPG_TTY >&2)
  rpm -qp --qf '%{RSAHEADER:pgpsig}\n' "$f" 2>/dev/null | grep -qv '(none)' || { echo "ERREUR : $f sans signature après rpmsign" >&2; exit 1; }
  echo "    signé GPG (rpm) : $(basename "$f")"
}

debsig() {
  local f; f=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
  gpgkey || { unsigned "clé GPG" "$f"; return 0; }
  local log; log=$(mktemp)
  debsigs --sign=origin --default-key="$SAF_GPG_KEY_ID" "$f" >"$log" 2>&1 || { cat "$log" >&2; rm -f "$log"; exit 1; }
  rm -f "$log"
  # contrôle : la signature couvre debian-binary, control.tar.* et data.tar.* dans
  # l'ordre de l'archive (debsigs ignore les membres qu'il ne connaît pas)
  local x; x=$(mktemp -d)
  ( cd "$x" && ar x "$f" && [ -f _gpgorigin ] && cat debian-binary control.tar.* data.tar.* | gpg --batch --verify _gpgorigin - 2>/dev/null ) \
    || { rm -rf "$x"; echo "ERREUR : signature deb invalide dans $f" >&2; exit 1; }
  rm -rf "$x"
  echo "    signé GPG (deb, origin) : $(basename "$f")"
}

sums() {
  local d=$1
  [ -s "$d/SHA256SUMS" ] || { echo "ERREUR : $d/SHA256SUMS absent ou vide" >&2; exit 1; }
  gpgkey || { unsigned "clé GPG" "$d/SHA256SUMS"; return 0; }
  rm -f "$d/SHA256SUMS.asc"
  gpg --batch --yes --armor --local-user "$SAF_GPG_KEY_ID" --detach-sign -o "$d/SHA256SUMS.asc" "$d/SHA256SUMS"
  gpg --batch --armor --export "$SAF_GPG_KEY_ID" > "$d/sentinel-fim-release-key.asc"
  test -s "$d/sentinel-fim-release-key.asc"
  gpg --batch --verify "$d/SHA256SUMS.asc" "$d/SHA256SUMS" 2>/dev/null || { echo "ERREUR : SHA256SUMS.asc ne se vérifie pas" >&2; exit 1; }
  echo "    signé GPG : SHA256SUMS.asc ; clé publique : sentinel-fim-release-key.asc"
}

status() {
  if azure; then echo "Authenticode : Azure Artifact Signing ($SAF_AZSIGN_ACCOUNT/$SAF_AZSIGN_PROFILE)"
  elif pfx; then echo "Authenticode : certificat PKCS#12"
  else echo "Authenticode : non configuré"; fi
  if gpgkey; then echo "GPG (rpm, deb, SHA256SUMS) : clé $SAF_GPG_KEY_ID"; else echo "GPG : non configuré"; fi
  if [ -n "${SAF_DARWIN_PREBUILT:-}" ]; then echo "macOS : Developer ID et notarisation Apple"; else echo "macOS : non signé"; fi
}

case "${1:-}" in
  win) win "$2" ;;
  rpm) rpmsig "$2" ;;
  deb) debsig "$2" ;;
  sums) sums "$2" ;;
  status) status ;;
  *) echo "usage : $0 win|rpm|deb FICHIER | sums DOSSIER | status" >&2; exit 2 ;;
esac
