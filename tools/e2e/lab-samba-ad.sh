#!/usr/bin/env bash
# Recette : contrôleur de domaine Active Directory réel (Samba AD DC) avec
# LDAPS et StartTLS, groupe imbriqué, compte désactivé, administrateur du
# domaine. Écrit dans $OUT : ad.json et ad-starttls.json (réglages console).
set -euo pipefail
OUT=${OUT:-/tmp/lab}
ADMIN_PW=${AD_ADMIN_PASSWORD:-Ad-Admin-2026!x}
USER_PW=${AD_USER_PASSWORD:-Alice-Pass-2026!}
mkdir -p "$OUT"

sudo debconf-set-selections <<'EOF'
krb5-config krb5-config/default_realm string CORP.TEST
krb5-config krb5-config/kerberos_servers string
krb5-config krb5-config/admin_server string
EOF
sudo apt-get update -q >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q samba ldb-tools krb5-user winbind >/dev/null
sudo systemctl stop smbd nmbd winbind samba-ad-dc 2>/dev/null || true
sudo systemctl disable smbd nmbd winbind 2>/dev/null || true
sudo rm -f /etc/samba/smb.conf

# The DC's name, as it appears in the certificate Samba generates (<host>.corp.test).
HOST=$(hostname -s | tr '[:upper:]' '[:lower:]' | cut -c1-15)
FQDN="$HOST.corp.test"
grep -q " $FQDN" /etc/hosts || echo "127.0.0.1 $FQDN" | sudo tee -a /etc/hosts >/dev/null
sudo samba-tool domain provision --realm=CORP.TEST --domain=CORP --server-role=dc --dns-backend=NONE \
  --use-rfc2307 --adminpass="$ADMIN_PW" --host-name="$HOST" | tail -5
# Certificat du contrôleur émis par une AC de recette (avec subjectAltName)
cd "$OUT"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=Recette CA AD" \
  -keyout ad-ca.key -out ad-ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$FQDN" -keyout dc.key -out dc.csr 2>/dev/null
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$FQDN" > dc-ext.cnf
openssl x509 -req -in dc.csr -CA ad-ca.pem -CAkey ad-ca.key -CAcreateserial -days 7 -extfile dc-ext.cnf -out dc.crt 2>/dev/null
sudo install -d -m 700 /var/lib/samba/private/tls-recette
sudo install -m 600 dc.key /var/lib/samba/private/tls-recette/key.pem
sudo install -m 644 dc.crt /var/lib/samba/private/tls-recette/cert.pem
sudo install -m 644 ad-ca.pem /var/lib/samba/private/tls-recette/ca.pem
sudo sed -i '/^\[global\]/a\\ttls enabled = yes\n\ttls keyfile = /var/lib/samba/private/tls-recette/key.pem\n\ttls certfile = /var/lib/samba/private/tls-recette/cert.pem\n\ttls cafile = /var/lib/samba/private/tls-recette/ca.pem' /etc/samba/smb.conf
cd - >/dev/null
sudo samba-tool domain passwordsettings set --complexity=off --history-length=0 --min-pwd-age=0 >/dev/null
sudo systemctl unmask samba-ad-dc 2>/dev/null || true
sudo systemctl restart samba-ad-dc
for _ in $(seq 60); do (echo > /dev/tcp/127.0.0.1/636) 2>/dev/null && break; sleep 1; done

st() { sudo samba-tool "$@" >/dev/null; }
st group add FIM-Analystes
st group add "SOC Niveau 1"
st group addmembers FIM-Analystes "SOC Niveau 1"     # groupe imbriqué
for u in alice bob carol eve; do
  st user create "$u" "$USER_PW" --given-name="${u^}" --surname=Recette --mail-address="$u@corp.test" --job-title="Poste $u" --department=SOC
done
st group addmembers "SOC Niveau 1" alice              # analyste par imbrication
st group addmembers FIM-Analystes bob
st user disable bob                                   # compte désactivé : refusé
st group addmembers "Domain Admins" carol             # administrateur du domaine
st user create svc-fim "$ADMIN_PW" --description="Compte de service FIM (lecture)"

openssl s_client -connect 127.0.0.1:636 -servername "$FQDN" -CAfile "$OUT/ad-ca.pem" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -ext subjectAltName 2>/dev/null || true

python3 - "$OUT" "$FQDN" "$ADMIN_PW" <<'EOF'
import json, pathlib, sys
out, fqdn, pw = sys.argv[1:]
ca = (pathlib.Path(out) / "ad-ca.pem").read_text()
base = {"enabled": True, "kind": "ad", "ca_pem": ca, "server_name": fqdn,
        "bind_dn": "CN=svc-fim,CN=Users,DC=corp,DC=test", "bind_password": pw, "base_dn": "DC=corp,DC=test",
        "nested": True, "role_map": "FIM-Analystes=analyst\nDomain Admins=admin", "default_role": "",
        "timeout_sec": 5, "enrich_events": True, "domain_names": "CORP corp.test"}
(pathlib.Path(out) / "ad.json").write_text(json.dumps({**base, "urls": f"ldaps://{fqdn}"}))
(pathlib.Path(out) / "ad-starttls.json").write_text(json.dumps({**base, "urls": f"ldap://{fqdn}", "start_tls": True}))
EOF
echo "Samba AD DC prêt : ldaps://$FQDN"
