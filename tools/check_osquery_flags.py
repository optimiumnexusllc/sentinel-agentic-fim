#!/usr/bin/env python3
"""Recette hors ligne : chaque option osqueryd utilisée par les installeurs
SENTINEL-AGENTIC-FIM doit exister dans le code source osquery épinglé
(upstream/osquery). Une option inconnue empêche le démarrage de l'agent."""
import pathlib, re, sys

root = pathlib.Path(__file__).resolve().parent.parent
src = root / "upstream" / "osquery"
defined = set()
pat = re.compile(r'\b(?:CLI_FLAG|FLAG|HIDDEN_FLAG|EXTENSION_FLAG|SHELL_FLAG|DECLARE_\w+)?\s*\(\s*\w+\s*,\s*(\w+)\s*,')
for p in list(src.rglob("*.cpp")) + list(src.rglob("*.h")):
    try:
        t = p.read_text(errors="ignore")
    except OSError:
        continue
    for m in re.finditer(r'\b(?:CLI_FLAG|FLAG|HIDDEN_FLAG|EXTENSION_FLAG|SHELL_FLAG|DEFINE_\w+)\s*\(\s*\w+\s*,\s*(\w+)\s*,', t):
        defined.add(m.group(1))
    for m in re.finditer(r'FLAG_ALIAS\s*\(\s*\w+\s*,\s*(\w+)\s*,', t):
        defined.add(m.group(1))
if len(defined) < 200:
    sys.exit(f"sources osquery introuvables ou incomplètes ({len(defined)} options) : {src}")

files = [root / "server/internal/saf/web/install/windows.ps1",
         root / "packaging/linux/sentinel-fim-configure",
         root / "packaging/linux/systemd/sentinel-fim-agent.service"]
bad = 0
for f in files:
    text = f.read_text()
    # flag-file lines ("--name=value" at line start) and the service command line
    used = set(re.findall(r'(?m)^--([a-z][a-z0-9_]*)(?==|\s*$)', text))
    for cmd in re.findall(r'BinaryPathName\s+"(.*?)"\s+-StartupType', text) + re.findall(r'(?m)^ExecStart=\S*agentd\S*(.*)$', text):
        used |= set(re.findall(r'(?<![\w-])--?([A-Za-z][A-Za-z0-9_]*)', cmd))
    used -= {"flagfile"}  # gflags built-in
    unknown = sorted(u for u in used if u not in defined)
    print(f"{f.relative_to(root)} : {len(used)} option(s)", "OK" if not unknown else f"INCONNUES : {', '.join(unknown)}")
    bad += len(unknown)
# The white-label binary is not named "osqueryd": without -D, osquery starts as
# an interactive shell (as a Windows service: immediate crash, 0xc0000374).
for f, pat in ((root / "server/internal/saf/web/install/windows.ps1", r'\$cmd = "`"\$bin`" (.*)"'),
               (root / "packaging/linux/systemd/sentinel-fim-agent.service", r'(?m)^ExecStart=\S*agentd(.*)$')):
    for args in re.findall(pat, f.read_text(encoding="utf-8-sig")):
        if "-D" not in args.split() and "flagfile" in args:
            print(f"{f.relative_to(root)} : démon osquery lancé sans -D ({args.strip()})")
            bad += 1
sys.exit(1 if bad else 0)
