#!/usr/bin/env bash
# Writes dist/SHA256SUMS for every delivered file, or fails: an empty or
# partial list would still be signed by cosign and trusted by the client.
set -euo pipefail
cd "${1:-dist}"
shopt -s nullglob
files=(*.tar.gz *.deb *.rpm *.zip *.msi *.cdx.json)
servers=(sentinel-agentic-fim-server-*.tar.gz)
sboms=(*.cdx.json)
[ ${#servers[@]} -gt 0 ] || { echo "aucun paquet serveur dans $(pwd)" >&2; exit 1; }
[ ${#sboms[@]} -gt 0 ] || { echo "aucune SBOM dans $(pwd)" >&2; exit 1; }
sha256sum "${files[@]}" > SHA256SUMS
test -s SHA256SUMS
echo "SHA256SUMS : ${#files[@]} fichier(s)"
