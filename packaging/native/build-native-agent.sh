#!/usr/bin/env bash
# SENTINEL-AGENTIC-FIM — build the native endpoint agents (default edition).
# © Optimium Nexus LLC.
#
# 100 % Optimium Nexus code (Go standard library only): no third-party binary.
# Produces, in <out-dir> (default dist/):
#   sentinel-fim-agent-linux-amd64.tar.gz / -arm64.tar.gz   universal archives
#   sentinel-fim-agent_<ver>_amd64.deb / _arm64.deb          Debian, Ubuntu
#   sentinel-fim-agent-<ver>-1.x86_64.rpm / .aarch64.rpm     RHEL, Rocky, Alma, SUSE
#   sentinel-fim-agent-windows-amd64.zip                     Windows (script install)
#   sentinel-fim-agent-<ver>-x64.msi                         Windows (GPO, Intune, SCCM)
#   SHA256SUMS
# Code signing (tools/sign/sign.sh, docs/SIGNATURE-LIVRAISONS.md): Authenticode
# for the Windows binary and MSI (Azure Artifact Signing, or a PKCS#12 file),
# GPG for rpm/deb (SAF_GPG_KEY_ID). macOS binaries signed and notarized on a
# macOS runner are taken from SAF_DARWIN_PREBUILT instead of being rebuilt.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-$ROOT/dist}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
VER=$(grep -oP 'Version = "\K[^"]+' "$ROOT/server/internal/agent/agent.go")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
LD="-s -w -X github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/agent.Version=$VER"

build() { # goos goarch output
  ( cd "$ROOT/server" && CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "$LD" -o "$3" ./cmd/sentinel-fim-agent )
}

SIGN="$ROOT/tools/sign/sign.sh"

for ARCH in amd64 arm64; do
  echo "==> Linux $ARCH"
  S="$WORK/linux-$ARCH"
  install -d "$S/opt/sentinel-fim/bin" "$S/opt/sentinel-fim/sbin" "$S/opt/sentinel-fim/LICENSES" "$S/usr/lib/systemd/system" "$S/etc/sentinel-fim"
  build linux "$ARCH" "$S/opt/sentinel-fim/bin/sentinel-fim-agent"
  install -m 0755 "$ROOT/packaging/native/linux/sentinel-fim-configure" "$S/opt/sentinel-fim/sbin/sentinel-fim-configure"
  install -m 0644 "$ROOT/packaging/native/linux/sentinel-fim-agent.service" "$S/usr/lib/systemd/system/"
  cp "$ROOT/LICENSE" "$S/opt/sentinel-fim/LICENSES/LICENSE"
  echo "$VER" > "$S/opt/sentinel-fim/VERSION"
  echo "native" > "$S/opt/sentinel-fim/EDITION"
  tar --owner=0 --group=0 -czf "$OUT/sentinel-fim-agent-linux-$ARCH.tar.gz" -C "$S" .
  # raw binary for remote upgrades (SHA-256 carried by the signed command)
  cp "$S/opt/sentinel-fim/bin/sentinel-fim-agent" "$OUT/sentinel-fim-agent-bin-linux-$ARCH"

  if command -v dpkg-deb >/dev/null; then
    D="$WORK/deb-$ARCH"
    cp -a "$S" "$D"
    install -d "$D/DEBIAN"
    cat > "$D/DEBIAN/control" <<CTRL
Package: sentinel-fim-agent
Version: $VER
Architecture: $ARCH
Maintainer: Optimium Nexus LLC
Section: admin
Priority: optional
Conflicts: sentinel-fim-agent-osquery
Description: SENTINEL-AGENTIC-FIM native endpoint agent
 File integrity monitoring with real-time detection, process attribution,
 integrity state, catch-up scans and signed-baseline support.
CTRL
    printf '#!/bin/sh\n[ -d /run/systemd/system ] && systemctl daemon-reload || true\n' > "$D/DEBIAN/postinst"
    printf '#!/bin/sh\nif [ "$1" = remove ]; then systemctl disable --now sentinel-fim-agent 2>/dev/null || true; /opt/sentinel-fim/bin/sentinel-fim-agent release >/dev/null 2>&1 || true; fi\n' > "$D/DEBIAN/prerm"
    chmod 0755 "$D/DEBIAN/postinst" "$D/DEBIAN/prerm"
    dpkg-deb -Zxz --root-owner-group --build "$D" "$OUT/sentinel-fim-agent_${VER}_${ARCH}.deb" >/dev/null
    echo "    $(basename "$OUT/sentinel-fim-agent_${VER}_${ARCH}.deb")"
    "$SIGN" deb "$OUT/sentinel-fim-agent_${VER}_${ARCH}.deb"
  fi

  if command -v rpmbuild >/dev/null; then
    RARCH=$([ "$ARCH" = amd64 ] && echo x86_64 || echo aarch64)
    R="$WORK/rpm-$ARCH"
    install -d "$R/SPECS" "$R/BUILD" "$R/RPMS" "$R/SOURCES" "$R/BUILDROOT"
    cat > "$R/SPECS/agent.spec" <<SPEC
Name:           sentinel-fim-agent
Version:        $VER
Release:        1
Summary:        SENTINEL-AGENTIC-FIM native endpoint agent
License:        Proprietary
Vendor:         Optimium Nexus LLC
Conflicts:      sentinel-fim-agent-osquery
AutoReqProv:    no
%global debug_package %{nil}
%global _build_id_links none
%global __strip /bin/true
%description
File integrity monitoring with real-time detection, process attribution,
integrity state, catch-up scans and signed-baseline support.
%install
cp -a $S/. %{buildroot}/
%post
[ -d /run/systemd/system ] && systemctl daemon-reload || :
%preun
[ \$1 -eq 0 ] && { systemctl disable --now sentinel-fim-agent 2>/dev/null; /opt/sentinel-fim/bin/sentinel-fim-agent release >/dev/null 2>&1; } || :
%files
%dir /opt/sentinel-fim
/opt/sentinel-fim/bin/sentinel-fim-agent
/opt/sentinel-fim/sbin/sentinel-fim-configure
/opt/sentinel-fim/LICENSES
/opt/sentinel-fim/VERSION
/opt/sentinel-fim/EDITION
/usr/lib/systemd/system/sentinel-fim-agent.service
%dir /etc/sentinel-fim
SPEC
    rpmbuild -bb --quiet --define "_topdir $R" --target "$RARCH" "$R/SPECS/agent.spec" >/dev/null 2>&1 || {
      rpmbuild -bb --define "_topdir $R" --target "$RARCH" "$R/SPECS/agent.spec"; exit 1; }
    cp "$R"/RPMS/*/*.rpm "$OUT/"
    echo "    $(basename "$R"/RPMS/*/*.rpm)"
    "$SIGN" rpm "$OUT/$(basename "$R"/RPMS/*/*.rpm)"
  fi
done

echo "==> Windows amd64"
W="$WORK/win"
install -d "$W"
build windows amd64 "$W/sentinel-fim-agent.exe"
"$SIGN" win "$W/sentinel-fim-agent.exe"
cp "$ROOT/LICENSE" "$W/LICENSE.txt"
cp "$W/sentinel-fim-agent.exe" "$OUT/sentinel-fim-agent-bin-windows-amd64.exe"
echo "==> macOS (arm64, amd64)"
for ARCH in arm64 amd64; do
  if [ -n "${SAF_DARWIN_PREBUILT:-}" ]; then
    # signed with a Developer ID and notarized on a macOS runner (release.yml)
    install -m 0755 "$SAF_DARWIN_PREBUILT/sentinel-fim-agent-bin-darwin-$ARCH" "$OUT/"
    echo "    signé Developer ID et notarisé : sentinel-fim-agent-bin-darwin-$ARCH"
  else
    build darwin "$ARCH" "$OUT/sentinel-fim-agent-bin-darwin-$ARCH"
  fi
done
echo "==> Unix sans temps réel (AIX ppc64, Solaris amd64) — analyses périodiques"
build aix ppc64 "$OUT/sentinel-fim-agent-bin-aix-ppc64"
build solaris amd64 "$OUT/sentinel-fim-agent-bin-solaris-amd64"
cp "$ROOT/packaging/native/macos/com.optimiumnexus.sentinel-fim-agent.plist" "$OUT/"
echo "$VER" > "$OUT/sentinel-fim-agent-bin.version"
( cd "$W" && python3 -c "import shutil; shutil.make_archive('../agent-win','zip','.')" )
cp "$WORK/agent-win.zip" "$OUT/sentinel-fim-agent-windows-amd64.zip"
if command -v wixl >/dev/null; then
  sed "s/@VERSION@/$VER/" "$ROOT/packaging/native/windows/sentinel-fim-agent.wxs" > "$W/agent.wxs"
  ( cd "$W" && wixl -a x64 -o "$OUT/sentinel-fim-agent-$VER-x64.msi" agent.wxs )
  "$SIGN" win "$OUT/sentinel-fim-agent-$VER-x64.msi"
  echo "    sentinel-fim-agent-$VER-x64.msi"
fi

( cd "$OUT" && sha256sum sentinel-fim-agent[-_]* > SHA256SUMS.agents )
echo "==> Terminé : $OUT"
ls -lh "$OUT" | grep sentinel-fim-agent
