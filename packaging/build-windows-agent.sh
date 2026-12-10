#!/usr/bin/env bash
# SENTINEL-AGENTIC-FIM — build the branded Windows endpoint package.
# © Optimium Nexus LLC.
#
# Input: the UNMODIFIED osqueryd.exe from the official osquery Windows release
# (MSI: `msiexec /a osquery-<ver>.msi /qb TARGETDIR=C:\x` extracts it; or the
# official zip). The binary is renamed, its licence is shipped alongside.
#
# Usage: packaging/build-windows-agent.sh <path/to/osqueryd.exe> [out-dir]
# Produces: sentinel-fim-agent-osquery-windows.zip (osquery edition; the default is the native agent) (served by the server under /download/)
set -euo pipefail
EXE=${1:?chemin de osqueryd.exe requis}
OUT=${2:-dist}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT" "$WORK/pkg/LICENSES"
cp "$EXE" "$WORK/pkg/sentinel-fim-agentd.exe"
cp "$ROOT/upstream/osquery/LICENSE-Apache-2.0" "$WORK/pkg/LICENSES/osquery-LICENSE-Apache-2.0"
cp "$ROOT/THIRD_PARTY_NOTICES.md" "$WORK/pkg/LICENSES/"
grep -oP 'Version = "\K[^"]+' "$ROOT/server/internal/saf/brand.go" > "$WORK/pkg/VERSION"
( cd "$WORK/pkg" && python3 -c "import shutil; shutil.make_archive('../agent','zip','.')" )
cp "$WORK/agent.zip" "$OUT/sentinel-fim-agent-osquery-windows.zip"
( cd "$OUT" && sha256sum sentinel-fim-agent-osquery-windows.zip >> SHA256SUMS )
echo "==> $OUT/sentinel-fim-agent-osquery-windows.zip"
