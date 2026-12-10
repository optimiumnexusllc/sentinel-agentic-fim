#!/usr/bin/env bash
# SENTINEL-AGENTIC-FIM — installation du serveur tout-en-un.
#   sudo ./install.sh [--public-host fim.banque.local] [--tls-cert … --tls-key …] [-y]
#   sudo ./install.sh --help
set -euo pipefail
exec "$(cd "$(dirname "$0")" && pwd)/sbin/sentinel-fim-server-setup" install "$@"
