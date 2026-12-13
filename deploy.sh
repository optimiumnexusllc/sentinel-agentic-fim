#!/usr/bin/env bash
# SENTINEL-AGENTIC-FIM — déploiement « tout-en-un » en une seule commande.
# © Optimium Nexus LLC.
#
# Récupère la plateforme (git clone ou publication GitHub ou paquet hors ligne),
# construit le paquet si besoin (Go installé à part, vérifié), installe le serveur,
# la console, l'agent de la machine et l'habillage, puis, en option, importe une
# marque et déploie les agents. Relancé, il met à jour (sauvegarde préalable et
# retour arrière automatique).
#
#   Une commande (dépôt public) :
#     curl -fsSL https://raw.githubusercontent.com/optimiumnexusllc/sentinel-agentic-fim/main/deploy.sh \
#       | sudo bash -s -- --public-host fim.banque.local
#   Depuis un clone :
#     git clone https://github.com/optimiumnexusllc/sentinel-agentic-fim.git && cd sentinel-agentic-fim
#     sudo ./deploy.sh --public-host fim.banque.local
#   Dépôt privé : GITHUB_TOKEN=<jeton en lecture> (variable d'environnement, jamais en argument)
#   Hors ligne  : sudo ./deploy.sh --bundle sentinel-agentic-fim-server-1.8.0-linux-amd64.tar.gz
#
# Source (défaut : clone courant s'il existe, sinon la publication si elle existe, sinon git clone) :
#   --from source|release|bundle   --repo URL   --ref BRANCHE|ÉTIQUETTE|COMMIT   --dir DOSSIER
#   --version X.Y.Z (publication)  --bundle FICHIER   --go-version X.Y.Z
# Après l'installation :
#   --brand-pack FICHIER [--brand-activate]   importe une marque (pack signé de la console)
#   --deploy-hosts FICHIER [--deploy-group G] [--ssh-key F]   déploie et joint les agents par SSH
# Divers : --check (pré-contrôles seulement)   --keep-go   -h | --help
#   --go-download   construit avec le Go officiel exact de go.mod (ignore le Go du système)
# Toute autre option est transmise à l'installeur (--public-host, --branding, --env-label,
# --agent-group, --no-local-agent, --brand, --tls-cert, --tls-key, --port, --data-dir,
# --backup-gpg, --open-firewall, --with-browser, --grub-timeout, -y…) : voir docs/DEPLOIEMENT.md.
set -Eeuo pipefail
umask 022

REPO_DEFAULT=https://github.com/optimiumnexusllc/sentinel-agentic-fim.git
OWNER_REPO=optimiumnexusllc/sentinel-agentic-fim
FROM="" REPO=$REPO_DEFAULT REF=main DIR=/opt/sentinel-fim-src VERSION="" BUNDLE_FILE="" GO_VERSION=""
BRAND_PACK="" BRAND_ACTIVATE=0 DEPLOY_HOSTS="" DEPLOY_GROUP="" SSH_KEY="" CHECK=0 KEEP_GO=0 GO_DOWNLOAD=0
INSTALL_ARGS=()
WORK=/var/lib/sentinel-fim-deploy
LOG=/var/log/sentinel-fim-deploy.log

if [ -t 1 ]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; C=$'\e[36m'; N=$'\e[0m'; else B='' G='' Y='' R='' C='' N=''; fi
step() { printf '%s==>%s %s\n' "$C$B" "$N" "$*"; }
ok()   { printf '    %s✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '    %s!%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '%sERREUR%s %s\n' "$R$B" "$N" "$*" >&2; exit 1; }
has()  { command -v "$1" >/dev/null 2>&1; }
# shellcheck disable=SC2154
trap 'rc=$?; [ $rc -ne 0 ] && printf "%sÉchec (code %s) : %s — journal : %s%s\n" "$R" "$rc" "$BASH_COMMAND" "$LOG" "$N" >&2' ERR

usage() { sed -n '2,32p' "${SELF:-$0}" 2>/dev/null | sed 's/^# \{0,1\}//' || echo "voir https://github.com/$OWNER_REPO/blob/main/deploy.sh"; }

# this script's own checkout, when it is run from a clone (not piped into bash)
SELF=""; SRC_LOCAL=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SELF=$(readlink -f "${BASH_SOURCE[0]}")
  [ -f "$(dirname "$SELF")/server/go.mod" ] && SRC_LOCAL=$(dirname "$SELF")
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --from) FROM=$2; shift ;;
    --repo) REPO=$2; shift ;;
    --ref) REF=$2; shift ;;
    --dir) DIR=$2; shift ;;
    --version) VERSION=${2#v}; shift ;;
    --bundle) BUNDLE_FILE=$2; FROM=bundle; shift ;;
    --go-version) GO_VERSION=$2; shift ;;
    --brand-pack) BRAND_PACK=$2; shift ;;
    --brand-activate) BRAND_ACTIVATE=1 ;;
    --deploy-hosts) DEPLOY_HOSTS=$2; shift ;;
    --deploy-group) DEPLOY_GROUP=$2; shift ;;
    --ssh-key) SSH_KEY=$2; shift ;;
    --check) CHECK=1 ;;
    --keep-go) KEEP_GO=1 ;;
    --go-download) GO_DOWNLOAD=1 ;;
    -h|--help) usage; exit 0 ;;
    *) INSTALL_ARGS+=("$1") ;;
  esac
  shift
done

[ "$(id -u)" -eq 0 ] || die "à exécuter en root : sudo ./deploy.sh … (ou « | sudo bash -s -- … »)"
for f in "$BRAND_PACK" "$DEPLOY_HOSTS" "$SSH_KEY" "$BUNDLE_FILE"; do
  [ -z "$f" ] || [ -r "$f" ] || die "fichier illisible : $f"
done
# absolute paths: the installer runs from another directory
abs() { [ -z "$1" ] || readlink -f "$1"; }
BRAND_PACK=$(abs "$BRAND_PACK"); DEPLOY_HOSTS=$(abs "$DEPLOY_HOSTS"); SSH_KEY=$(abs "$SSH_KEY"); BUNDLE_FILE=$(abs "$BUNDLE_FILE")

install -d -m 0700 "$WORK"
touch "$LOG"; chmod 0600 "$LOG"
exec > >(tee -a "$LOG") 2>&1
exec 9>"$WORK/.lock"
flock -n 9 || die "un autre déploiement est en cours (verrou $WORK/.lock)"
printf '%sSENTINEL-AGENTIC-FIM — déploiement tout-en-un%s   (%s)\n' "$B" "$N" "$(date -Is)"

ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
case "$ARCH" in amd64|arm64) ;; *) die "architecture non prise en charge : $ARCH (amd64 ou arm64)" ;; esac

# GitHub access for a private repository: the token travels in an HTTP header,
# never in a URL, an argument or .git/config
AUTH_HDR=()
if [ -n "${GITHUB_TOKEN:-}" ]; then
  AUTH_HDR=(-H "Authorization: Bearer $GITHUB_TOKEN")
fi
git_auth() {
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    git -c "http.extraHeader=Authorization: Basic $(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 -w0)" "$@"
  else
    git "$@"
  fi
}

# ------------------------------------------------------------------ prerequisites
step "Prérequis"
. /etc/os-release 2>/dev/null || true
ok "${PRETTY_NAME:-Linux} · $ARCH · $(nproc) processeur(s) · $(awk '/MemTotal/{printf "%d Mo", $2/1024}' /proc/meminfo)"
pkgs=()
for t in curl tar git flock sha256sum; do has "$t" || pkgs+=("$t"); done
if [ ${#pkgs[@]} -gt 0 ]; then
  if has apt-get; then DEBIAN_FRONTEND=noninteractive apt-get -qq update >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get -y -qq install curl tar git util-linux coreutils ca-certificates >/dev/null
  elif has dnf; then dnf -y -q install curl tar git util-linux coreutils ca-certificates >/dev/null
  elif has zypper; then zypper -n -q install curl tar git util-linux coreutils ca-certificates >/dev/null
  else die "outils manquants : ${pkgs[*]}"; fi
fi
ok "outils : curl, tar, git"

# ------------------------------------------------------------------ source choice
release_json() { # release JSON (latest or vX.Y.Z), empty when there is none
  local u="https://api.github.com/repos/$OWNER_REPO/releases/latest"
  [ -n "$VERSION" ] && u="https://api.github.com/repos/$OWNER_REPO/releases/tags/v$VERSION"
  curl -fsSL --max-time 20 "${AUTH_HDR[@]}" -H "Accept: application/vnd.github+json" "$u" 2>/dev/null || true
}
if [ -z "$FROM" ]; then
  if [ -n "$SRC_LOCAL" ]; then FROM=source
  elif [ -n "$(release_json | grep -o '"tag_name"')" ]; then FROM=release
  else FROM=source; fi
fi
case "$FROM" in source|release|bundle) ;; *) die "--from source, release ou bundle" ;; esac

BUNDLE=""
fetch_release() {
  step "Publication GitHub${VERSION:+ v$VERSION}"
  local js tag name url sums
  js=$(release_json)
  [ -n "$js" ] || die "publication introuvable${VERSION:+ (v$VERSION)} : utilisez --from source ou --bundle"
  tag=$(printf '%s' "$js" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p')
  VERSION=${tag#v}
  name="sentinel-agentic-fim-server-$VERSION-linux-$ARCH.tar.gz"
  # API URL of an asset: in each asset object, "url" comes before "name"
  asset_url() { printf '%s' "$js" | sed 's/[{},]/\n/g' | awk -v n="\"$1\"" '
      /"url": *"https:\/\/api\.github\.com\/repos\/[^"]*\/releases\/assets\/[0-9]+"/ { u = $0; sub(/.*"url": *"/, "", u); sub(/".*/, "", u) }
      /"name":/ && index($0, n) > 0 && u != "" && !done { print u; done = 1 }'; }
  url=$(asset_url "$name"); sums=$(asset_url SHA256SUMS)
  [ -n "$url" ] || die "paquet $name absent de la publication $tag"
  curl -fSL --retry 3 "${AUTH_HDR[@]}" -H "Accept: application/octet-stream" -o "$WORK/$name" "$url"
  if [ -n "$sums" ]; then
    curl -fsSL "${AUTH_HDR[@]}" -H "Accept: application/octet-stream" -o "$WORK/SHA256SUMS" "$sums"
    (cd "$WORK" && grep " $name\$" SHA256SUMS | sha256sum -c --quiet -) || die "empreinte SHA-256 du paquet incorrecte : téléchargement refusé"
    ok "$name téléchargé, empreinte SHA-256 vérifiée"
  else
    warn "SHA256SUMS absent de la publication : seule l'intégrité interne du paquet sera vérifiée"
  fi
  BUNDLE="$WORK/$name"
}

need_go() { # Go of go.mod, installed apart (never replaces the system's Go)
  local want have dl sum url js
  # the "toolchain" line names the security release to build with; "go" is
  # only the language minimum (go 1.26.0 would still carry fixed flaws)
  want=${GO_VERSION:-$(sed -n 's/^toolchain go\([0-9.]*\)$/\1/p' "$1/server/go.mod")}
  [ -n "$want" ] || want=$(sed -n 's/^go \([0-9.]*\)$/\1/p' "$1/server/go.mod")
  for g in "$WORK/go/bin/go" "$(command -v go 2>/dev/null || true)"; do
    [ -n "$g" ] && [ -x "$g" ] || continue
    [ $GO_DOWNLOAD = 1 ] && [ "$g" != "$WORK/go/bin/go" ] && continue
    have=$("$g" env GOVERSION 2>/dev/null | sed 's/^go//')
    if [ -n "$have" ] && [ "$(printf '%s\n%s\n' "$want" "$have" | sort -V | head -1)" = "$want" ]; then GO=$g; ok "Go $have"; return; fi
  done
  dl="go$want.linux-$ARCH.tar.gz"
  js=$(curl -fsSL --max-time 30 "https://go.dev/dl/?mode=json&include=all") || die "go.dev injoignable : installez Go $want ou utilisez --bundle"
  # go.dev JSON, one key per line or compact: the sha256 that follows the file's name
  # (awk reads to the end: an early exit would break the pipe under pipefail)
  sum=$(printf '%s' "$js" | sed 's/[{},]/\n/g' | awk -v f="\"$dl\"" '/"filename"/ { hit = index($0, f) > 0 } hit && !done && /"sha256"/ { gsub(/.*"sha256": *"|".*/, ""); print; done = 1 }')
  [ -n "$sum" ] || die "Go $want introuvable sur go.dev"
  url="https://go.dev/dl/$dl"
  curl -fsSL --retry 3 -o "$WORK/$dl" "$url"
  echo "$sum  $WORK/$dl" | sha256sum -c --quiet - || die "empreinte de $dl incorrecte"
  rm -rf "$WORK/go"; tar -C "$WORK" -xzf "$WORK/$dl"; rm -f "$WORK/$dl"
  GO="$WORK/go/bin/go"
  ok "Go $want installé à part ($WORK/go), empreinte vérifiée"
}

build_from_source() {
  local src
  if [ -n "$SRC_LOCAL" ] && [ "$REPO" = "$REPO_DEFAULT" ]; then
    src=$SRC_LOCAL
    step "Sources : clone courant ($src, $(git -C "$src" rev-parse --short HEAD 2>/dev/null || echo '?'))"
  else
    step "Sources : git clone $REPO ($REF)"
    # shallow fetch of exactly the requested branch, tag or commit; reused on updates
    if [ ! -d "$DIR/.git" ]; then
      rm -rf "$DIR"; install -d -m 0755 "$DIR"
      git -C "$DIR" init -q
      git -C "$DIR" remote add origin "$REPO"
    else
      git -C "$DIR" remote set-url origin "$REPO"
    fi
    git_auth -C "$DIR" fetch -q --depth 1 --force origin "$REF" \
      || git_auth -C "$DIR" fetch -q --force origin "$REF" \
      || die "révision « $REF » introuvable dans $REPO (droits ? GITHUB_TOKEN pour un dépôt privé)"
    git -C "$DIR" -c advice.detachedHead=false checkout -q --force FETCH_HEAD
    git -C "$DIR" clean -qfdx -e dist -e build
    src=$DIR
    ok "révision $(git -C "$src" rev-parse --short HEAD) — $(git -C "$src" log -1 --format='%s' | cut -c1-70)"
  fi
  need_go "$src"
  # optional packaging tools: rpm packages and Windows MSI in the bundle
  if ! has rpmbuild || ! has wixl; then
    if has apt-get; then DEBIAN_FRONTEND=noninteractive apt-get -y -qq install rpm msitools wixl >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get -y -qq install rpm >/dev/null 2>&1 || true
    elif has dnf; then dnf -y -q install rpm-build msitools >/dev/null 2>&1 || true; fi
  fi
  has rpmbuild || warn "rpmbuild absent : paquets d'agents .rpm non construits (tar.gz, deb et zip le sont)"
  has wixl || warn "wixl absent : MSI Windows non construit (le zip et la commande PowerShell suffisent)"
  step "Construction du paquet tout-en-un ($ARCH)"
  local ver; ver=$(grep -oP 'Version = "\K[^"]+' "$src/server/internal/saf/brand.go")
  local gobin; gobin=$(dirname "$GO")
  ( cd "$src" && export PATH="$gobin:$PATH" GOTOOLCHAIN=local GOCACHE="$WORK/gocache" GOPATH="$WORK/gopath" &&
    packaging/native/build-native-agent.sh build/agents >"$WORK/build.log" 2>&1 &&
    SAF_AGENTS_PREBUILT=build/agents packaging/server/build-server-bundle.sh dist "$ARCH" >>"$WORK/build.log" 2>&1 ) \
    || { tail -30 "$WORK/build.log"; die "construction impossible (journal : $WORK/build.log)"; }
  BUNDLE="$src/dist/sentinel-agentic-fim-server-$ver-linux-$ARCH.tar.gz"
  [ -f "$BUNDLE" ] || die "paquet introuvable après construction : $BUNDLE"
  ok "paquet $(basename "$BUNDLE") ($(du -h "$BUNDLE" | cut -f1))"
  [ $KEEP_GO = 1 ] || [ "$GO" != "$WORK/go/bin/go" ] || { rm -rf "$WORK/go" "$WORK/gocache" "$WORK/gopath"; ok "Go de construction retiré (--keep-go pour le conserver)"; }
}

case "$FROM" in
  bundle) step "Paquet hors ligne"; BUNDLE=$BUNDLE_FILE; ok "$(basename "$BUNDLE")" ;;
  release) fetch_release ;;
  source) build_from_source ;;
esac

# ------------------------------------------------------------------ install / update
step "Installation (ou mise à jour)"
rm -rf "$WORK/bundle"; install -d -m 0700 "$WORK/bundle"
tar -C "$WORK/bundle" -xzf "$BUNDLE"
INST=$(find "$WORK/bundle" -maxdepth 2 -name install.sh -type f -print -quit)
[ -n "$INST" ] || die "install.sh introuvable dans le paquet"
SETUP=$(dirname "$INST")/sbin/sentinel-fim-server-setup
if [ $CHECK = 1 ]; then "$SETUP" check "${INSTALL_ARGS[@]}"; exit $?; fi
"$INST" "${INSTALL_ARGS[@]}"
SFS=/usr/local/sbin/sentinel-fim-server-setup
has sentinel-fim-server-setup && SFS=$(command -v sentinel-fim-server-setup)

# ------------------------------------------------------------------ white label
if [ -n "$BRAND_PACK" ]; then
  step "Marque blanche"
  args=(brand import "$BRAND_PACK"); [ $BRAND_ACTIVATE = 1 ] && args+=(--activate)
  "$SFS" "${args[@]}"
fi

# ------------------------------------------------------------------ agents
if [ -n "$DEPLOY_HOSTS" ]; then
  step "Déploiement des agents ($(grep -cvE '^\s*(#|$)' "$DEPLOY_HOSTS") cible(s))"
  args=(deploy --hosts "$DEPLOY_HOSTS"); [ -n "$DEPLOY_GROUP" ] && args+=(--group "$DEPLOY_GROUP"); [ -n "$SSH_KEY" ] && args+=(--ssh-key "$SSH_KEY")
  "$SFS" "${args[@]}" || warn "certaines machines n'ont pas été jointes (journal : /var/log/sentinel-fim-server-deploy)"
fi

# ------------------------------------------------------------------ summary
step "Résultat"
"$SFS" status || true
printf '\n%sDéploiement terminé.%s Relancez la même commande pour mettre à jour (sauvegarde préalable, retour arrière automatique).\n' "$G$B" "$N"
printf 'Journal : %s\n' "$LOG"
