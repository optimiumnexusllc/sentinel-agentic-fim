#!/usr/bin/env bash
# SENTINEL-AGENTIC-FIM — agents macOS signés (Developer ID) et notarisés par Apple.
# © Optimium Nexus LLC. S'exécute sur macOS (codesign et notarytool d'Apple).
#
#   packaging/native/build-darwin-signed.sh <dossier-de-sortie>
#
# Environnement :
#   SAF_APPLE_IDENTITY      identité de signature, ex. "Developer ID Application: OPTIMIUM NEXUS LLC (TEAMID)"
#   SAF_APPLE_KEYCHAIN      trousseau contenant cette identité (facultatif)
#   SAF_NOTARY_KEY          chemin de la clé API App Store Connect (.p8)
#   SAF_NOTARY_KEY_ID       identifiant de cette clé
#   SAF_NOTARY_ISSUER       identifiant de l'émetteur (Issuer ID)
# Produit sentinel-fim-agent-bin-darwin-{arm64,amd64}, repris tels quels par
# build-native-agent.sh (SAF_DARWIN_PREBUILT) dans le paquet serveur.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:?dossier de sortie}
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
: "${SAF_APPLE_IDENTITY:?}" "${SAF_NOTARY_KEY:?}" "${SAF_NOTARY_KEY_ID:?}" "${SAF_NOTARY_ISSUER:?}"
VER=$(grep -oE 'Version = "[^"]+' "$ROOT/server/internal/agent/agent.go" | cut -d'"' -f2)
# mêmes options de construction que build-native-agent.sh
LD="-s -w -X github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/agent.Version=$VER"
KC=(); [ -n "${SAF_APPLE_KEYCHAIN:-}" ] && KC=(--keychain "$SAF_APPLE_KEYCHAIN")
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

for ARCH in arm64 amd64; do
  B="$OUT/sentinel-fim-agent-bin-darwin-$ARCH"
  ( cd "$ROOT/server" && CGO_ENABLED=0 GOOS=darwin GOARCH=$ARCH go build -trimpath -ldflags "$LD" -o "$B" ./cmd/sentinel-fim-agent )
  # exécution renforcée (hardened runtime) et horodatage Apple : exigés par la notarisation
  codesign --force --options runtime --timestamp --identifier com.optimiumnexus.sentinel-fim-agent \
    --sign "$SAF_APPLE_IDENTITY" "${KC[@]}" "$B"
  codesign --verify --strict --verbose=2 "$B"
  codesign -dv "$B" 2>&1 | grep -q 'flags=.*runtime' || { echo "exécution renforcée absente : $B" >&2; exit 1; }
  ditto -c -k --keepParent "$B" "$WORK/$ARCH.zip"
  xcrun notarytool submit "$WORK/$ARCH.zip" --key "$SAF_NOTARY_KEY" --key-id "$SAF_NOTARY_KEY_ID" \
    --issuer "$SAF_NOTARY_ISSUER" --wait --timeout 30m --output-format json > "$WORK/$ARCH.json"
  ST=$(plutil -extract status raw -o - "$WORK/$ARCH.json" 2>/dev/null || python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["status"])' "$WORK/$ARCH.json")
  if [ "$ST" != Accepted ]; then
    ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$WORK/$ARCH.json")
    xcrun notarytool log "$ID" --key "$SAF_NOTARY_KEY" --key-id "$SAF_NOTARY_KEY_ID" --issuer "$SAF_NOTARY_ISSUER" >&2 || true
    echo "notarisation refusée ($ST) : $B" >&2; exit 1
  fi
  # un binaire nu ne peut pas être agrafé (stapler) : Gatekeeper interroge Apple
  # en ligne au premier lancement ; l'installateur macos.sh le place hors quarantaine
  echo "signé Developer ID et notarisé : $(basename "$B") (v$VER)"
done
