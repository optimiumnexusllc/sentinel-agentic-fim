#!/usr/bin/env bash
# SENTINEL-AGENTIC-FIM — build the osquery + Tetragon edition of the Linux endpoint package
# (the default edition is the native agent: packaging/native/build-native-agent.sh).
# © Optimium Nexus LLC.
#
# Repackages the UNMODIFIED upstream binaries (osquery: Apache-2.0,
# Tetragon: Apache-2.0 with GPL-2.0 BPF programs) under the product brand,
# with the proprietary relay, and ships every upstream licence and notice.
#
# Usage:
#   packaging/build-linux-agent.sh <osquery-linux_x86_64.tar.gz> <tetragon-amd64.tar.gz> [out-dir]
# Produces:
#   sentinel-fim-agent-<ver>-linux-amd64.tar.gz   (universal: RHEL, Debian, SUSE…)
#   sentinel-fim-agent_<ver>_amd64.deb            (if dpkg-deb is available)
set -euo pipefail

OSQ_TGZ=${1:?archive osquery requise}
TET_TGZ=${2:?archive tetragon requise}
OUT=${3:-dist}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VER=$(grep -oP 'Version = "\K[^"]+' "$ROOT/server/internal/saf/brand.go")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

echo "==> Extraction des binaires amont"
mkdir -p "$WORK/osq" "$WORK/tet"
tar -xzf "$OSQ_TGZ" -C "$WORK/osq"
tar -xzf "$TET_TGZ" -C "$WORK/tet"
TETDIR=$(find "$WORK/tet" -maxdepth 1 -mindepth 1 -type d | head -1)

S="$WORK/stage"
install -d "$S/opt/sentinel-fim/bin" "$S/opt/sentinel-fim/sbin" "$S/opt/sentinel-fim/lib/sensor" "$S/opt/sentinel-fim/share" \
  "$S/opt/sentinel-fim/LICENSES" "$S/etc/sentinel-fim/sensor.conf.d" "$S/etc/sentinel-fim/policies" "$S/usr/lib/systemd/system"

echo "==> Agent d'inventaire (osquery, renommé)"
install -m 0755 "$WORK/osq/opt/osquery/bin/osqueryd" "$S/opt/sentinel-fim/bin/sentinel-fim-agentd"
cp -r "$WORK/osq/opt/osquery/share/osquery" "$S/opt/sentinel-fim/share/osquery"
rm -rf "$S/opt/sentinel-fim/share/osquery/packs"   # upstream sample packs are not used
cat > "$S/opt/sentinel-fim/bin/sentinel-fim-shell" <<'EOF'
#!/bin/sh
# Interactive SQL shell of the endpoint agent.
exec /opt/sentinel-fim/bin/sentinel-fim-agentd -S "$@"
EOF
chmod 0755 "$S/opt/sentinel-fim/bin/sentinel-fim-shell"

echo "==> Capteur noyau (Tetragon, renommé)"
install -m 0755 "$TETDIR/usr/local/bin/tetragon" "$S/opt/sentinel-fim/bin/sentinel-fim-sensor"
install -m 0755 "$TETDIR/usr/local/bin/tetra" "$S/opt/sentinel-fim/bin/sentinel-fim-sensorctl"
cp -r "$TETDIR/usr/local/lib/tetragon/bpf" "$S/opt/sentinel-fim/lib/sensor/bpf"
install -m 0755 "$TETDIR/usr/local/lib/tetragon/bpftool" "$S/opt/sentinel-fim/lib/sensor/bpftool"
C="$S/etc/sentinel-fim/sensor.conf.d"
echo -n "/opt/sentinel-fim/lib/sensor/bpf/"              > "$C/bpf-lib"
echo -n "/var/log/sentinel-fim/sensor.log"                > "$C/export-filename"
echo -n "true"                                            > "$C/export-file-compress"
echo -n "50"                                              > "$C/export-file-max-size-mb"
echo -n '{"event_set":["PROCESS_KPROBE"]}'                > "$C/export-allowlist"
echo -n "/etc/sentinel-fim/policies"                      > "$C/tracing-policy-dir"
echo -n "unix:///var/run/sentinel-fim/sensor.sock"        > "$C/server-address"
echo -n "text"                                            > "$C/log-format"
echo -n "info"                                            > "$C/log-level"
echo -n ""                                                > "$C/gops-address"
echo -n ""                                                > "$C/metrics-server"

echo "==> Relais (propriétaire)"
( cd "$ROOT/server" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$VER" \
    -o "$S/opt/sentinel-fim/bin/sentinel-fim-relay" ./cmd/sentinel-fim-relay )

install -m 0755 "$ROOT/packaging/linux/sentinel-fim-configure" "$S/opt/sentinel-fim/sbin/sentinel-fim-configure"
install -m 0644 "$ROOT"/packaging/linux/systemd/*.service "$S/usr/lib/systemd/system/"

echo "==> Licences et mentions"
UP="$ROOT/upstream"
[ -f "$UP/osquery/LICENSE-Apache-2.0" ] && cp "$UP/osquery/LICENSE-Apache-2.0" "$S/opt/sentinel-fim/LICENSES/osquery-LICENSE-Apache-2.0"
[ -f "$UP/osquery/LICENSE" ] && cp "$UP/osquery/LICENSE" "$S/opt/sentinel-fim/LICENSES/osquery-LICENSE"
[ -f "$UP/tetragon/LICENSE" ] && cp "$UP/tetragon/LICENSE" "$S/opt/sentinel-fim/LICENSES/tetragon-LICENSE-Apache-2.0"
[ -f "$UP/tetragon/bpf/LICENSE.GPL-2.0" ] && cp "$UP/tetragon/bpf/LICENSE.GPL-2.0" "$S/opt/sentinel-fim/LICENSES/tetragon-bpf-LICENSE-GPL-2.0"
[ -f "$UP/tetragon/bpf/LICENSE.BSD-2-Clause" ] && cp "$UP/tetragon/bpf/LICENSE.BSD-2-Clause" "$S/opt/sentinel-fim/LICENSES/tetragon-bpf-LICENSE-BSD-2-Clause"
cp "$ROOT/THIRD_PARTY_NOTICES.md" "$S/opt/sentinel-fim/LICENSES/"
echo "$VER" > "$S/opt/sentinel-fim/VERSION"
basename "$TETDIR" | grep -oE "v[0-9.]+" > "$S/opt/sentinel-fim/SENSOR_VERSION" || true

echo "==> Archive universelle"
TGZ="$OUT/sentinel-fim-agent-osquery-$VER-linux-amd64.tar.gz"
tar --owner=0 --group=0 -czf "$TGZ" -C "$S" .
cp "$TGZ" "$OUT/sentinel-fim-agent-osquery-linux-amd64.tar.gz"

if command -v dpkg-deb >/dev/null; then
  echo "==> Paquet Debian/Ubuntu"
  install -d "$S/DEBIAN"
  cat > "$S/DEBIAN/control" <<EOF
Package: sentinel-fim-agent-osquery
Conflicts: sentinel-fim-agent
Version: $VER
Architecture: amd64
Maintainer: Optimium Nexus LLC
Section: admin
Priority: optional
Description: SENTINEL-AGENTIC-FIM endpoint agent
 File integrity monitoring agent, realtime eBPF sensor and relay.
EOF
  printf '/etc/sentinel-fim/sensor.conf.d/export-filename\n' > "$S/DEBIAN/conffiles"
  printf '#!/bin/sh\nsystemctl daemon-reload || true\n' > "$S/DEBIAN/postinst"
  printf '#!/bin/sh\nsystemctl disable --now sentinel-fim-relay sentinel-fim-sensor sentinel-fim-agent 2>/dev/null || true\n' > "$S/DEBIAN/prerm"
  chmod 0755 "$S/DEBIAN/postinst" "$S/DEBIAN/prerm"
  dpkg-deb -Zxz --root-owner-group --build "$S" "$OUT/sentinel-fim-agent-osquery_${VER}_amd64.deb" >/dev/null
fi
( cd "$OUT" && sha256sum sentinel-fim-agent* > SHA256SUMS )
echo "==> Terminé : $OUT"
ls -lh "$OUT"
