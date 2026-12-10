#!/usr/bin/env bash
# Recette : annuaire OpenLDAP réel (slapd) en LDAPS et StartTLS, comptes POSIX,
# groupes groupOfNames, puis SSSD sur le même hôte (comptes d'annuaire visibles
# par getent, comme sur un serveur de la banque rattaché à l'annuaire).
# Écrit dans $OUT : ca.pem et ldap.json (réglages de l'annuaire pour la console).
set -euo pipefail
OUT=${OUT:-/tmp/lab}
ADMIN_PW=${LDAP_ADMIN_PASSWORD:-Ldap-Admin-2026!}
USER_PW=${LDAP_USER_PASSWORD:-Dave-Pass-2026!}
FQDN=ldap.corp.test
mkdir -p "$OUT"
grep -q " $FQDN" /etc/hosts || echo "127.0.0.1 $FQDN" | sudo tee -a /etc/hosts >/dev/null

# --- slapd, sans question interactive
sudo debconf-set-selections <<EOF
slapd slapd/no_configuration boolean false
slapd slapd/domain string corp.test
slapd shared/organization string Banque Recette
slapd slapd/password1 password $ADMIN_PW
slapd slapd/password2 password $ADMIN_PW
slapd slapd/purge_database boolean true
slapd slapd/move_old_database boolean true
EOF
sudo apt-get update -q >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q slapd ldap-utils sssd-ldap libnss-sss libpam-sss >/dev/null

# --- autorité de certification et certificat du serveur LDAP
cd "$OUT"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=Recette CA LDAP" \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$FQDN" -keyout ldap.key -out ldap.csr 2>/dev/null
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$FQDN" > ext.cnf
openssl x509 -req -in ldap.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -extfile ext.cnf -out ldap.crt 2>/dev/null
sudo install -d -m 750 -o openldap -g openldap /etc/ldap/tls
sudo install -m 640 -o openldap -g openldap ca.pem ldap.crt ldap.key /etc/ldap/tls/
sudo ldapmodify -Q -Y EXTERNAL -H ldapi:/// <<EOF
dn: cn=config
changetype: modify
replace: olcTLSCACertificateFile
olcTLSCACertificateFile: /etc/ldap/tls/ca.pem
-
replace: olcTLSCertificateFile
olcTLSCertificateFile: /etc/ldap/tls/ldap.crt
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: /etc/ldap/tls/ldap.key
EOF
sudo sed -i 's#^SLAPD_SERVICES=.*#SLAPD_SERVICES="ldap:/// ldaps:/// ldapi:///"#' /etc/default/slapd
sudo systemctl restart slapd

# --- arbre : comptes POSIX et groupes
hash=$(slappasswd -s "$USER_PW")
ldapadd -x -H ldapi:/// -D cn=admin,dc=corp,dc=test -w "$ADMIN_PW" >/dev/null <<EOF
dn: ou=people,dc=corp,dc=test
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=corp,dc=test
objectClass: organizationalUnit
ou: groups

dn: uid=dave,ou=people,dc=corp,dc=test
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
uid: dave
cn: Dave Martin
sn: Martin
displayName: Dave Martin
mail: dave@corp.test
title: Auditeur interne
departmentNumber: Conformité
uidNumber: 20001
gidNumber: 20001
homeDirectory: /home/dave
loginShell: /bin/bash
userPassword: $hash

dn: uid=erin,ou=people,dc=corp,dc=test
objectClass: inetOrgPerson
objectClass: posixAccount
uid: erin
cn: Erin Petit
sn: Petit
uidNumber: 20002
gidNumber: 20001
homeDirectory: /home/erin
userPassword: $hash

dn: cn=FIM-Auditeurs,ou=groups,dc=corp,dc=test
objectClass: groupOfNames
cn: FIM-Auditeurs
member: uid=dave,ou=people,dc=corp,dc=test

dn: cn=staff,ou=groups,dc=corp,dc=test
objectClass: posixGroup
cn: staff
gidNumber: 20001
memberUid: dave
memberUid: erin
EOF

# --- SSSD : comptes de l'annuaire résolus par le système (getent, sudo)
sudo tee /etc/sssd/sssd.conf >/dev/null <<EOF
[sssd]
services = nss, pam
domains = corp.test

[domain/corp.test]
id_provider = ldap
auth_provider = ldap
ldap_uri = ldaps://$FQDN
ldap_search_base = dc=corp,dc=test
ldap_tls_cacert = /etc/ldap/tls/ca.pem
ldap_tls_reqcert = demand
cache_credentials = false
enumerate = false
EOF
sudo chmod 600 /etc/sssd/sssd.conf
sudo systemctl restart sssd
for _ in $(seq 20); do getent passwd dave >/dev/null && break; sleep 1; done
getent passwd dave
echo "dave ALL=(ALL) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/dave >/dev/null

python3 - "$OUT" "$FQDN" "$ADMIN_PW" <<'EOF'
import json, pathlib, sys
out, fqdn, pw = sys.argv[1:]
ca = (pathlib.Path(out) / "ca.pem").read_text()
base = {"enabled": True, "kind": "ldap", "ca_pem": ca, "bind_dn": "cn=admin,dc=corp,dc=test", "bind_password": pw,
        "base_dn": "dc=corp,dc=test", "role_map": "FIM-Auditeurs=auditor", "default_role": "", "timeout_sec": 5,
        "enrich_events": True, "domain_names": "corp.test"}
(pathlib.Path(out) / "ldap.json").write_text(json.dumps({**base, "urls": f"ldaps://{fqdn}", "start_tls": False}))
(pathlib.Path(out) / "ldap-starttls.json").write_text(json.dumps({**base, "urls": f"ldap://{fqdn}", "start_tls": True}))
(pathlib.Path(out) / "ldap-plain.json").write_text(json.dumps({**base, "urls": f"ldap://{fqdn}", "start_tls": False}))
EOF
echo "OpenLDAP prêt : ldaps://$FQDN (LDAPS) et ldap://$FQDN (StartTLS)"
