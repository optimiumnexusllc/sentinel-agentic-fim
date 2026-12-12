#!/usr/bin/env bash
# SENTINEL-AGENTIC-FIM — construit le paquet serveur « tout-en-un ».
#   packaging/server/build-server-bundle.sh [répertoire de sortie] [amd64 arm64]
# Produit, pour chaque architecture :
#   sentinel-agentic-fim-server-<version>-linux-<arch>.tar.gz (+ .sha256)
# Contenu : serveur, collecteur DMZ, simulateur, tous les agents natifs
# (Linux deb/rpm/tar.gz amd64 et arm64, Windows zip et MSI), installeur,
# unités systemd, documentation. Aucune dépendance à l'exécution.
# © Optimium Nexus LLC.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-$ROOT/dist}
shift || true
ARCHS=${*:-amd64 arm64}
VER=$(grep -oP 'Version = "\K[^"]+' "$ROOT/server/internal/saf/brand.go")
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

echo "==> Agents natifs $VER (toutes plateformes)"
AG=$WORK/agents
if [ -n "${SAF_AGENTS_PREBUILT:-}" ]; then cp -a "$SAF_AGENTS_PREBUILT" "$AG"
else "$ROOT/packaging/native/build-native-agent.sh" "$AG" >"$WORK/agents.log" 2>&1 || { cat "$WORK/agents.log"; exit 1; }; fi
ls "$AG" | sed 's/^/    /'

for ARCH in $ARCHS; do
  echo "==> Serveur linux/$ARCH"
  NAME=sentinel-agentic-fim-server-$VER-linux-$ARCH
  B=$WORK/$NAME
  install -d "$B/bin" "$B/sbin" "$B/share/systemd" "$B/share/doc" "$B/share/brand" "$B/share/branding" "$B/share/deploy" "$B/agents"
  (cd "$ROOT/server" && for c in sentinel-fim-server sentinel-fim-collector sentinel-fim-sim sentinel-fim-sealverify sentinel-fim-mcp; do
     CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -ldflags "-s -w" -o "$B/bin/$c" "./cmd/$c"; done)
  cp -a "$AG/." "$B/agents/"
  install -m 0755 "$ROOT/packaging/server/sentinel-fim-server-setup" "$B/sbin/"
  install -m 0755 "$ROOT/packaging/server/install.sh" "$B/"
  # habillage du système (GRUB, Plymouth, bannières, accueil, shell)
  install -m 0755 "$ROOT/packaging/server/branding/sentinel-fim-branding" "$B/sbin/"
  cp -a "$ROOT/packaging/server/branding/grub" "$ROOT/packaging/server/branding/plymouth" "$B/share/branding/"
  install -m 0644 "$ROOT/packaging/server/branding/shell.sh" "$B/share/branding/"
  install -m 0755 "$ROOT/packaging/server/branding/sentinel-fim-welcome" "$B/share/branding/"
  # déploiement en masse des agents Windows (servi aussi sous /download/)
  install -m 0644 "$ROOT/packaging/server/deploy/Deploy-SentinelAgents.ps1" "$B/share/deploy/"
  install -m 0644 "$ROOT/packaging/server/deploy/Deploy-SentinelAgents.ps1" "$B/agents/"
  install -m 0644 "$ROOT"/packaging/server/systemd/* "$B/share/systemd/"
  # collecteur DMZ (pages de paiement) : à installer sur une machine de la DMZ
  sed 's#/opt/sentinel-fim/bin/#/opt/sentinel-fim-server/current/bin/#' "$ROOT/packaging/linux/systemd/sentinel-fim-collector.service" >"$B/share/systemd/sentinel-fim-collector.service"
  install -m 0644 "$ROOT/brand/brand.example.json" "$B/share/brand/"
  for d in DEPLOIEMENT.md MISE-EN-PRODUCTION.md AGENTS.md IA.md ARCHITECTURE.md MARQUE-BLANCHE.md CONFORMITE.md APPLIANCE.md INTEGRITE-AVANCEE.md ANNUAIRE-IDENTITES.md; do
    install -m 0644 "$ROOT/docs/$d" "$B/share/doc/"; done
  install -m 0644 "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.md" "$B/"
  echo "$VER" >"$B/VERSION"
  cat >"$B/LISEZMOI.txt" <<EOF
SENTINEL-AGENTIC-FIM $VER — serveur tout-en-un (linux/$ARCH)

  sudo ./install.sh --public-host fim.banque.local          installation (ou mise à jour)
  sudo ./install.sh --help                                  toutes les options
  sudo sentinel-fim-server-setup status | backup | restore | rollback | uninstall
  sudo sentinel-fim-server-setup agents                     agents joints (l'agent de ce serveur est joint d'office)
  sudo sentinel-fim-server-setup deploy admin@srv1 …        installe et joint l'agent sur d'autres machines Linux (SSH)
  sudo sentinel-fim-server-setup branding status | revert   habillage du système (GRUB, démarrage, bannières, shell)
  share/deploy/Deploy-SentinelAgents.ps1                    déploiement des agents Windows (PowerShell Remoting)

Le serveur et l'agent sont des services systemd activés : ils redémarrent à
chaque reboot et après une panne.

Le paquet contient le serveur, la console et tous les agents (Linux, Windows) :
après l'installation, Console → Déploiement donne la commande d'installation des agents.
Documentation : share/doc/DEPLOIEMENT.md
EOF
  (cd "$B" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)
  tar --owner=0 --group=0 --sort=name -C "$WORK" -czf "$OUT/$NAME.tar.gz" "$NAME"
  (cd "$OUT" && sha256sum "$NAME.tar.gz" >"$NAME.tar.gz.sha256")
  echo "    $OUT/$NAME.tar.gz ($(du -h "$OUT/$NAME.tar.gz" | cut -f1))"
done
