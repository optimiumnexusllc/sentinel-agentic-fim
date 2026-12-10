#!/usr/bin/env bash
# Recette hors ligne : l'extraction d'une archive agent ne doit jamais remplacer
# les liens symboliques d'un système « merged-/usr » (/lib, /bin, /sbin → /usr/…).
# Usage : tools/check_package_layout.sh archive.tar.gz [...]
set -euo pipefail
fail=0
for a in "$@"; do
  R=$(mktemp -d)
  mkdir -p "$R/usr/lib" "$R/usr/bin" "$R/usr/sbin"
  ln -s usr/lib "$R/lib"; ln -s usr/bin "$R/bin"; ln -s usr/sbin "$R/sbin"
  tar --keep-directory-symlink --no-overwrite-dir -xzf "$a" -C "$R"
  for l in lib bin sbin; do
    if [ ! -L "$R/$l" ]; then echo "ÉCHEC $a : /$l remplacé par un répertoire"; fail=1; fi
  done
  if tar -tzf "$a" | grep -qE '^\./(lib|bin|sbin)/'; then echo "ÉCHEC $a : contient /lib, /bin ou /sbin (utiliser /usr/…)"; fail=1; fi
  [ $fail -eq 0 ] && echo "OK $(basename "$a")"
  rm -rf "$R"
done
exit $fail
