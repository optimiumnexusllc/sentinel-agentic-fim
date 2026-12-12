#!/usr/bin/env python3
"""Client de recette SENTINEL-AGENTIC-FIM (bibliothèque standard uniquement).
Connexion avec MFA réel (TOTP, enrôlé au premier appel), commandes de
déploiement de la console, attente d'événements.

  safctl.py deploy linux|windows
  safctl.py wait-event --q PATTERN [--source ebpf] [--need-process] [--timeout 180]
  safctl.py host-preflight
  safctl.py agent-command scan|diagnostics|restart|unprotect|restore_audit|upgrade
  safctl.py agent-status
  safctl.py scm [--drift CONTROLE] [--timeout 300]   (évaluation de configuration ; --drift : régression attendue)
  safctl.py netdev-add FICHIER.json | netdev-key | netdev-collect NOM [--expect ok|error|hostkey]
  safctl.py secret-create GROUPE | k8s-manifest GROUPE IMAGE SERVEUR FICHIER | wait-agents N [--timeout 300]
  safctl.py directory-setup FICHIER.json        (annuaire AD/LDAP : réglages fusionnés puis test)
  safctl.py directory-test [--login U --password P]
  safctl.py directory-login U P [--role analyst | --refused]
Variables : SAF_URL (https://localhost:8443), SAF_USER (admin), SAF_PASSWORD,
SAF_NEW_PASSWORD (remplace le mot de passe initial à usage unique)."""
import urllib.parse
import argparse, base64, hashlib, hmac, http.cookiejar, json, os, pathlib, ssl, struct, sys, time, urllib.request

URL = os.environ.get("SAF_URL", "https://localhost:8443").rstrip("/")
USER = os.environ.get("SAF_USER", "admin")
PASSWORD = os.environ["SAF_PASSWORD"]
STATE = pathlib.Path(os.environ.get("SAF_E2E_STATE", pathlib.Path.home() / ".saf-e2e.json"))

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE  # recette : le client de test n'est pas un agent
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(jar))


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(URL + path, data=data, method=method, headers={"Content-Type": "application/json", "X-SAF-Request": "1"})
    try:
        with op.open(req, timeout=30) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"error": raw.decode(errors="replace")}


def totp(secret, t=None):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    msg = struct.pack(">Q", int((t or time.time()) // 30))
    h = hmac.new(key, msg, hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def fresh_code(secret):
    # the server refuses a step already used: wait for the next 30 s window if needed
    st = json.loads(STATE.read_text()) if STATE.exists() else {}
    step = int(time.time() // 30)
    if st.get("last_step") == step:
        time.sleep(31 - time.time() % 30)
        step = int(time.time() // 30)
    st["last_step"] = step
    STATE.write_text(json.dumps({**st, "secret": secret}))
    return totp(secret)


def login():
    code, me = call("POST", "/api/auth/login", {"username": USER, "password": PASSWORD})
    if code != 200:
        sys.exit(f"connexion refusée : {me}")
    if me.get("mfa_required"):
        secret = json.loads(STATE.read_text())["secret"]
        code, me = call("POST", "/api/auth/mfa", {"mfa_token": me["mfa_token"], "code": fresh_code(secret)})
        if code != 200:
            sys.exit(f"MFA refusée : {me}")
    if me.get("must_change"):
        # compte initial à usage unique (installeur) : nouveau mot de passe obligatoire
        new = os.environ.get("SAF_NEW_PASSWORD")
        if not new:
            sys.exit("changement de mot de passe exigé : définir SAF_NEW_PASSWORD")
        code, r = call("POST", "/api/auth/password", {"current": PASSWORD, "new": new})
        if code != 200:
            sys.exit(f"changement de mot de passe refusé : {r}")
        print("mot de passe initial remplacé", file=sys.stderr)
        globals()["PASSWORD"] = new
        code, me = call("POST", "/api/auth/login", {"username": USER, "password": new})
        if code != 200:
            sys.exit(f"connexion refusée après changement : {me}")
    if me.get("mfa_setup_required"):
        _, s = call("POST", "/api/auth/mfa/setup")
        assert "qr_svg" in s, "le QR code d'enrôlement MFA doit être fourni"
        code, me = call("POST", "/api/auth/mfa/enable", {"code": fresh_code(s["secret"])})
        if code != 200:
            sys.exit(f"activation MFA refusée : {me}")
        print("MFA TOTP activée pour", USER, file=sys.stderr)
    return me


def main():
    for f in (sys.stdout, sys.stderr):  # Windows consoles (cp1252): never fail on « ≥ » or « … »
        try:
            f.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("deploy"); d.add_argument("platform", choices=["linux", "windows", "macos"])
    w = sub.add_parser("wait-event")
    w.add_argument("--q", required=True); w.add_argument("--source", default="")
    w.add_argument("--need-process", action="store_true"); w.add_argument("--timeout", type=int, default=180)
    w.add_argument("--diff-contains", default="", help="la différence de contenu capturée doit contenir ce texte")
    sub.add_parser("host-preflight")
    c = sub.add_parser("agent-command"); c.add_argument("kind"); c.add_argument("--timeout", type=int, default=180)
    sub.add_parser("agent-status")
    sc = sub.add_parser("scm"); sc.add_argument("--drift", default=""); sc.add_argument("--timeout", type=int, default=300)
    na = sub.add_parser("netdev-add"); na.add_argument("file")
    sub.add_parser("netdev-key")
    nc = sub.add_parser("netdev-collect"); nc.add_argument("name"); nc.add_argument("--expect", default="ok")
    rb = sub.add_parser("rollback"); rb.add_argument("q"); rb.add_argument("--action", default="modified"); rb.add_argument("--timeout", type=int, default=300)
    ga = sub.add_parser("git-add"); [ga.add_argument(x) for x in ("name", "url", "branch", "repo_dir", "host_dir", "hosts")]
    gs = sub.add_parser("git-check"); gs.add_argument("name"); gs.add_argument("--expect", default=""); gs.add_argument("--timeout", type=int, default=240)
    scr = sub.add_parser("secret-create"); scr.add_argument("group")
    km = sub.add_parser("k8s-manifest"); km.add_argument("group"); km.add_argument("image"); km.add_argument("server"); km.add_argument("out")
    wa = sub.add_parser("wait-agents"); wa.add_argument("n", type=int); wa.add_argument("--timeout", type=int, default=300)
    sub.add_parser("hosts")
    w.add_argument("--need-identity", action="store_true")
    w.add_argument("--action", default=""); w.add_argument("--finding", default="")
    w.add_argument("--contains", default="", help="champ=sous-chaîne (ex. cmdline=ransom-sim)")
    pm = sub.add_parser("policy-merge"); pm.add_argument("file")
    pf = sub.add_parser("profile-merge"); pf.add_argument("profile"); pf.add_argument("file")
    sub.add_parser("inventory-check")
    ds = sub.add_parser("directory-setup"); ds.add_argument("file")
    dt = sub.add_parser("directory-test"); dt.add_argument("--login", default=""); dt.add_argument("--password", default="")
    dl = sub.add_parser("directory-login"); dl.add_argument("user"); dl.add_argument("pw")
    dl.add_argument("--role", default=""); dl.add_argument("--refused", action="store_true")
    a = ap.parse_args()
    if a.cmd == "directory-login":
        # a directory account signs in on its own (fresh cookie jar, no MFA enrolment)
        code, me = call("POST", "/api/auth/login", {"username": a.user, "password": a.pw})
        print(json.dumps({"status": code, **{k: me.get(k) for k in ("username", "role", "directory", "directory_dn", "auth_method", "error")}}, ensure_ascii=False))
        if a.refused:
            if code == 200:
                sys.exit(f"{a.user} : connexion acceptée alors qu'elle doit être refusée")
            return
        if code != 200:
            sys.exit(f"{a.user} : connexion refusée")
        if a.role and me.get("role") != a.role:
            sys.exit(f"{a.user} : rôle {me.get('role')}, attendu {a.role}")
        if not me.get("directory"):
            sys.exit(f"{a.user} : compte non rattaché à l'annuaire")
        return
    login()
    if a.cmd == "deploy":
        _, dep = call("GET", "/api/deploy")
        print(dep["groups"][0][a.platform])
    elif a.cmd == "wait-event":
        end = time.time() + a.timeout
        while time.time() < end:
            _, evs = call("GET", "/api/events?limit=100&q=" + urllib.request.quote(a.q))
            hits = [e for e in evs if a.source in e.get("source", "") and (e.get("process") or not a.need_process) and (e.get("identity") or not a.need_identity)
                    and (not a.action or e.get("action") == a.action)
                    and (not a.finding or any(f.get("code") == a.finding for f in (e.get("findings") or [])))
                    and (not a.contains or a.contains.split("=", 1)[1].lower() in str(e.get(a.contains.split("=", 1)[0], "")).lower())]
            if hits and a.diff_contains:
                ok = []
                for e in hits:
                    if not e.get("version_id"):
                        continue
                    _, v = call("GET", f"/api/versions/{e['version_id']}")
                    if a.diff_contains in (v.get("diff") or ""):
                        print(v.get("diff"))
                        ok.append(e)
                hits = ok
            if hits:
                for e in hits[:5]:
                    print(json.dumps({k: e.get(k) for k in ("source", "path", "action", "process", "user", "severity", "risk", "pid", "cmdline", "identity", "directory", "reasons", "changes", "findings", "package", "signature", "ransomware", "meta", "prev_meta", "category", "mitre", "diff_summary", "pod", "container")}))  # ASCII: safe on any console
                return
            time.sleep(4)
        sys.exit(f"aucun événement « {a.q} » (source {a.source or 'toutes'}) en {a.timeout} s")
    elif a.cmd == "policy-merge":
        _, d = call("GET", "/api/agent-policies")
        pol = (d.get("policies") or {}).get("*") or {}
        pol.update(json.loads(pathlib.Path(a.file).read_text(encoding="utf-8")))
        code, r = call("PUT", "/api/agent-policies", {"group": "*", "policy": pol})
        if code != 200 or (isinstance(r, dict) and r.get("approval")):
            sys.exit(f"politique refusée ({code}) : {r}")
        print(json.dumps({k: r.get(k) for k in ("locks", "auto_restore", "ransomware_response", "decoy_dirs", "no_origin_check", "databases")}))
    elif a.cmd == "profile-merge":
        _, d = call("GET", "/api/profiles")
        lst = d.get("profiles", d) if isinstance(d, dict) else d
        prof = next((p for p in lst if p.get("id") == a.profile), None)
        if not prof:
            sys.exit(f"profil {a.profile} introuvable")
        patch = json.loads(pathlib.Path(a.file).read_text(encoding="utf-8"))
        for k in ("paths", "inventories"):  # lists are extended, not replaced
            if k in patch:
                prof[k] = (prof.get(k) or []) + patch.pop(k)
        prof.update(patch)
        code, r = call("PUT", f"/api/profiles/{a.profile}", prof)
        if code != 200:
            sys.exit(f"profil refusé ({code}) : {r}")
        print(json.dumps({"inventories": r.get("inventories")}))
    elif a.cmd == "inventory-check":
        _, hosts = call("GET", "/api/hosts")
        hosts = hosts.get("hosts", hosts) if isinstance(hosts, dict) else hosts
        for h in hosts:
            code, r = call("POST", f"/api/hosts/{h['id']}/inventory-check", {})
            print(h.get("hostname"), code, r)
    elif a.cmd == "agent-command":
        # signed remote command to every native agent, then wait for the acknowledgement
        _, fleet = call("GET", "/api/agents")
        if not fleet:
            sys.exit("aucun agent natif")
        ids = {}
        for h in fleet:
            st, r = call("POST", f"/api/hosts/{h['id']}/agent-command", {"kind": a.kind})
            if st != 200:
                sys.exit(f"commande refusée ({st}) : {r}")
            ids[h["id"]] = None
        end = time.time() + a.timeout
        while time.time() < end and any(v is None for v in ids.values()):
            for hid in ids:
                _, d = call("GET", f"/api/hosts/{hid}")
                cmds = [c for c in d["host"].get("agent_commands", []) if c["kind"] == a.kind]
                if cmds and cmds[-1]["status"] != "pending":
                    ids[hid] = cmds[-1]
            time.sleep(4)
        for hid, c in ids.items():
            print(json.dumps({"host": hid, **(c or {"status": "sans réponse"})}, ensure_ascii=False))
        if any(c is None or c["status"] != "done" for c in ids.values()):
            sys.exit(1)
    elif a.cmd == "scm":
        # configuration assessment of every native agent, then (optionally) a
        # regression detected as drift after an "assess" command
        _, fleet = call("GET", "/api/agents")
        if not fleet:
            sys.exit("aucun agent natif")
        if a.drift:
            before = {x["id"] for x in call("GET", "/api/alerts?q=scm:")[1] or []}
            for h in fleet:
                st, r = call("POST", f"/api/hosts/{h['id']}/agent-command", {"kind": "assess"})
                if st != 200:
                    sys.exit(f"commande assess refusée ({st}) : {r}")
        end = time.time() + a.timeout
        view = {}
        while time.time() < end:
            _, view = call("GET", "/api/scm")
            hosts = {h["host_id"]: h for h in view.get("hosts") or []}
            if all(h["id"] in hosts for h in fleet):
                if not a.drift:
                    break
                found = None
                for al in call("GET", "/api/alerts?q=scm:")[1] or []:
                    if al.get("kind") == "config" and al["id"] not in before and a.drift in json.dumps(al, ensure_ascii=False):
                        found = al
                if found:
                    print(json.dumps({"alerte": found["title"], "sévérité": found["severity"], "chemin": found.get("path")}, ensure_ascii=False))
                    _, d = call("GET", f"/api/scm/checks/{a.drift}")
                    for r in d.get("hosts", []):
                        print(f"  {r['hostname']} : {r['status']} — {r['evidence']}")
                    if not any(r["status"] == "fail" for r in d.get("hosts", [])):
                        sys.exit(f"{a.drift} non signalé non conforme")
                    break
            time.sleep(5)
        else:
            print(json.dumps(view, ensure_ascii=False)[:3000])
            sys.exit("évaluation ou dérive non reçue dans le délai")
        for h in view["hosts"]:
            print(f"{h['hostname']} ({h['benchmark']}) : score {h['score']} %, {h['pass']} conformes, {h['fail']} non conformes ({h['fail_high']} haute), {h['na']} N/A, {h['errors']} erreur(s)")
            _, d = call("GET", f"/api/scm/hosts/{h['host_id']}")
            bench = next(b for b in view["benchmarks"] if b["id"] == h["benchmark"])
            items = d.get("items") or []
            for it in items:
                if it["effective"] in ("fail", "error"):
                    print(f"   {it['effective']:5} {it['id']:16} {it['evidence'][:140]}")
            if len(items) != bench["checks"]:
                sys.exit(f"{len(items)} résultats pour {bench['checks']} contrôles")
            if h["errors"]:
                sys.exit("contrôles en erreur sur un hôte réel")
    elif a.cmd == "secret-create":
        code, r = call("POST", "/api/secrets", {"name": "Secret " + a.group, "group": a.group})
        if code != 200:
            sys.exit(f"secret refusé ({code}) : {r}")
        print(json.dumps({"group": r.get("group"), "id": r.get("id")}))
    elif a.cmd == "k8s-manifest":
        req = urllib.request.Request(URL + "/api/deploy/kubernetes?" + urllib.parse.urlencode({"group": a.group, "image": a.image, "server": a.server}), headers={"X-SAF-Request": "1"})
        with op.open(req, timeout=30) as r:
            pathlib.Path(a.out).write_bytes(r.read())
        print("manifeste écrit :", a.out)
    elif a.cmd == "wait-agents":
        end = time.time() + a.timeout
        while time.time() < end:
            _, fleet = call("GET", "/api/agents")
            on = [h for h in fleet or [] if h.get("online")]
            if len(on) >= a.n:
                for h in on:
                    print(h["hostname"], h["group"], h["platform"])
                return
            time.sleep(5)
        sys.exit(f"moins de {a.n} agent(s) en ligne")
    elif a.cmd == "netdev-add":
        code, r = call("POST", "/api/netdevices", json.loads(pathlib.Path(a.file).read_text(encoding="utf-8")))
        if code != 200:
            sys.exit(f"équipement refusé ({code}) : {r}")
        print(json.dumps({k: r.get(k) for k in ("id", "name", "vendor", "host", "port", "user")}))
    elif a.cmd == "netdev-key":
        _, r = call("GET", "/api/netdevices")
        print(r["public_key"])
    elif a.cmd == "rollback":
        # last event on the path, wait until its previous content is captured, roll back, wait for the agent
        end = time.time() + a.timeout
        ev = None
        while time.time() < end:
            _, evs = call("GET", "/api/events?limit=50&q=" + urllib.request.quote(a.q))
            ev = next((e for e in evs if e.get("action") == a.action), None)
            if ev:
                _, plan = call("GET", f"/api/events/{ev['id']}/rollback")
                if plan.get("possible"):
                    break
                print("  en attente :", plan.get("reason"))
            time.sleep(10)
        else:
            sys.exit("retour arrière impossible : " + (json.dumps(plan, ensure_ascii=False) if ev else "événement absent"))
        print("  plan :", plan["summary"])
        code, r = call("POST", f"/api/events/{ev['id']}/rollback")
        if code != 200:
            sys.exit(f"demande refusée : {r}")
        while time.time() < end:
            _, plan = call("GET", f"/api/events/{ev['id']}/rollback")
            cmd = next((c for c in plan.get("commands") or [] if c["id"] == r["command"]), None)
            if cmd and cmd["status"] != "pending":
                print(f"  agent : {cmd['status']} — {cmd.get('detail', '')}")
                if cmd["status"] != "done":
                    sys.exit(1)
                break
            time.sleep(5)
        else:
            sys.exit("l'agent n'a pas exécuté le retour arrière")
    elif a.cmd == "git-add":
        code, r = call("POST", "/api/gitsources", {"name": a.name, "url": a.url, "branch": a.branch, "repo_dir": a.repo_dir, "host_dir": a.host_dir, "hosts": a.hosts, "enabled": True, "interval_min": 60})
        if code != 200:
            sys.exit(f"source refusée : {r}")
        print(json.dumps({"id": r["id"], "name": r["name"]}))
    elif a.cmd == "git-check":
        # sync now, then wait for every host's drift check; --expect kind:path,... must all be present
        _, r = call("GET", "/api/gitsources")
        src = next((x for x in r["sources"] if x["name"] == a.name), None)
        if not src:
            sys.exit(f"source {a.name} inconnue")
        code, r = call("POST", f"/api/gitsources/{src['id']}/sync")
        if code != 200:
            sys.exit(f"synchronisation : {r}")
        print(f"commit {r['commit'][:10]} · {r['file_count']} fichier(s) · {r['hosts_queried']} hôte(s) interrogé(s)")
        end = time.time() + a.timeout
        while time.time() < end:
            _, d = call("GET", f"/api/gitsources/{src['id']}")
            res = d.get("results") or []
            if res and all(x["status"] in ("conform", "drift", "error") for x in res):
                for x in res:
                    print(f"  {x['hostname']} : {x['status']} · {x['conform']} conforme(s)" + (f" · {x['error']}" if x.get("error") else ""))
                    for dr in x.get("drift") or []:
                        print(f"    {dr['kind']:9} {dr['path']}")
                got = {f"{dr['kind']}:{dr['path']}" for x in res for dr in (x.get("drift") or [])}
                want = {w for w in a.expect.split(",") if w}
                if want - got:
                    sys.exit(f"écarts attendus absents : {sorted(want - got)}")
                if any(x["status"] == "error" for x in res):
                    sys.exit("contrôle en échec")
                break
            time.sleep(5)
        else:
            sys.exit("contrôle de dérive Git non terminé")
    elif a.cmd == "netdev-collect":
        _, r = call("GET", "/api/netdevices")
        d = next((x for x in r["devices"] if x["name"] == a.name), None)
        if not d:
            sys.exit(f"équipement {a.name} inconnu")
        code, r = call("POST", f"/api/netdevices/{d['id']}/collect")
        dev = r.get("device", r)
        print(json.dumps({k: dev.get(k) for k in ("name", "last_status", "last_error", "lines", "host_key_fp", "last_sha256")}, ensure_ascii=False))
        if (dev.get("last_status") or "error") != a.expect:
            sys.exit(f"état {dev.get('last_status')} au lieu de {a.expect}")
    elif a.cmd in ("directory-setup", "directory-test"):
        _, st = call("GET", "/api/settings")
        st = st["settings"]
        d = st.get("directory") or {}
        login_, pw = getattr(a, "login", ""), getattr(a, "password", "")
        if a.cmd == "directory-setup":
            d.update(json.loads(pathlib.Path(a.file).read_text()))
            st["directory"] = d
            code, r = call("PUT", "/api/settings", st)
            if code != 200:
                sys.exit(f"réglages de l'annuaire refusés ({code}) : {r}")
        code, r = call("POST", "/api/settings/directory/test", {"directory": d, "login": login_, "password": pw})
        for step in r.get("steps", []):
            print(json.dumps(step, ensure_ascii=False))
        if code != 200 or not r.get("ok"):
            sys.exit(f"test de l'annuaire en échec : {r.get('error', '')}")
    elif a.cmd == "agent-status":
        _, fleet = call("GET", "/api/agents")
        for h in fleet or []:
            print(json.dumps({"host": h["hostname"], **(h.get("status") or {})}, ensure_ascii=False))
    elif a.cmd == "hosts":
        _, hosts = call("GET", "/api/hosts")
        for h in hosts if isinstance(hosts, list) else hosts.get("hosts", []):
            if not h.get("virtual"):
                print(json.dumps({k: h.get(k) for k in ("hostname", "platform", "agent_kind", "last_seen", "agent_version", "health")}, ensure_ascii=False))
    elif a.cmd == "host-preflight":
        _, hosts = call("GET", "/api/hosts")
        for h in hosts if isinstance(hosts, list) else hosts.get("hosts", []):
            if h.get("preflight"):
                print(json.dumps({"host": h["hostname"], **{k: h["preflight"][k] for k in ("kernel", "monitoring", "blocking")}}, ensure_ascii=False))


if __name__ == "__main__":
    main()
