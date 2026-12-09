# Déploiement

## 1. Serveur

Prérequis : Linux x86_64, 4 vCPU, 8 Go de RAM, 100 Go de disque pour ~2 000 agents (à ajuster selon le volume d'événements).

```bash
make build
sudo install -m 0755 bin/sentinel-fim-server /usr/local/bin/
sudo useradd --system --home /var/lib/sentinel-fim sentinel-fim
sudo install -d -o sentinel-fim -m 0700 /var/lib/sentinel-fim
sudo -u sentinel-fim SAF_ADMIN_PASSWORD='…' sentinel-fim-server \
  -data /var/lib/sentinel-fim -listen :8443 -public-host fim.banque.local
```

| Option | Variable | Défaut | Rôle |
|---|---|---|---|
| `-data` | `SAF_DATA` | `/var/lib/sentinel-fim` | Répertoire de données |
| `-listen` | `SAF_LISTEN` | `:8443` | Écoute HTTPS |
| `-public-host` | `SAF_PUBLIC_HOST` | `localhost` | Nom(s) DNS/IP des agents (séparés par des virgules) : inclus dans le certificat |
| `-tls-cert` / `-tls-key` | `SAF_TLS_CERT` / `SAF_TLS_KEY` | PKI interne | Certificat de la PKI de la banque |
| `-admin-password` | `SAF_ADMIN_PASSWORD` | généré et affiché | Mot de passe initial (premier démarrage) |
| `-brand` | `SAF_BRAND` | charte par défaut | Marque blanche |

Docker : `docker compose up -d` (voir `docker-compose.yml`).

## 2. Paquets agents

```bash
make agent-linux        # télécharge osquery 5.25.0 et Tetragon 1.8.0 officiels, produit dist/
packaging/build-windows-agent.sh /chemin/osqueryd.exe dist
sudo install -d /var/lib/sentinel-fim/dist && sudo cp dist/* /var/lib/sentinel-fim/dist/
```

Les paquets sont alors servis par le serveur sous `/download/` (téléchargement authentifié par la CA épinglée). Pour les réseaux sans accès Internet, téléchargez les archives amont sur un poste de rebond et vérifiez leurs empreintes publiées par les projets.

## 3. Agents

La commande exacte (secret et empreinte de CA inclus) est affichée dans **Console → Déploiement**, par groupe.

**Linux** (root) :
```bash
curl -fsSk https://fim.banque.local:8443/install/linux.sh | SAF_SECRET='…' SAF_CA_SHA256='…' bash
```
Options : `SAF_REALTIME=auto|on|off` (capteur eBPF, auto = si le noyau expose BTF), `SAF_AUDIT=on` (attribution par le sous-système audit ; **incompatible avec auditd**, à réserver aux hôtes sans eBPF), `SAF_PACKAGE=/chemin/archive.tar.gz` (hors ligne). Le `curl -k` initial sert uniquement à récupérer la CA ; le script vérifie son empreinte avant d'écrire le secret puis télécharge le paquet en TLS authentifié.

**Windows** (PowerShell administrateur) : commande affichée dans la console ; service `SentinelFimAgent`.

**Déploiement de masse** : les mêmes scripts s'intègrent dans Ansible, SCCM/Intune, Puppet ou les GPO (variables d'environnement identiques).

Services Linux : `sentinel-fim-agent`, `sentinel-fim-sensor`, `sentinel-fim-relay`. Shell SQL local : `sentinel-fim-shell`.

## 4. Intégrations

### ServiceNow
Business Rule (après insertion/mise à jour sur `change_request`) ou étape REST de Flow Designer :
```
POST https://fim.banque.local:8443/api/itsm/servicenow
X-SAF-Token: <jeton affiché dans Déploiement>
{"number":"CHG0034871","short_description":"…","approval":"approved",
 "start_date":"2026-12-10 20:00:00","end_date":"2026-12-10 23:00:00",
 "u_fim_hosts":"srv-corebanking-*","u_fim_paths":"/usr/bin/**,/etc/ssh/**",
 "requested_by":"…","approved_by":"CAB"}
```
Dates en UTC. Créez les champs `u_fim_hosts` / `u_fim_paths` sur le formulaire de changement (ou utilisez `cmdb_ci`).

### Jira
Automation → « Send web request » vers `/api/itsm/jira` avec le même en-tête, corps `{"key","summary","status","start","end","hosts","paths"}` ; ou webhook natif avec des lignes `hosts:`, `paths:`, `start:`, `end:` dans la description.

### SIEM
Paramètres → Intégrations → syslog CEF (QRadar, ArcSight, Splunk, Microsoft Sentinel via agent syslog, Elastic).

### LLM interne (optionnel)
Paramètres → Agent IA : URL `/v1/chat/completions` d'un modèle hébergé dans le périmètre de la banque. Aucun appel sortant si le champ est vide.

### Pages de paiement
Console → Pages de paiement : le serveur doit joindre la page (proxy via `HTTPS_PROXY`). Pour les rapports CSP des navigateurs, exposez **uniquement** le chemin `/csp/` du serveur sur Internet via le reverse-proxy, puis ajoutez l'en-tête proposé par la console.

### Premiers pas de sécurité
1. Connexion `admin` → activation du MFA (obligatoire).
2. Créer un second administrateur : le principe des quatre yeux devient effectif.
3. Basculer le syslog en TLS et renseigner l'autorité du SIEM.

## 5. Exploitation

- Santé : `GET /healthz`.
- Sauvegarde : répertoire de données (voir ARCHITECTURE.md).
- Mise à jour du serveur : remplacer le binaire et redémarrer ; le journal est rejoué et compacté au démarrage.
- Rotation du secret d'un groupe : créer un nouveau secret, redéployer, révoquer l'ancien (les agents enrôlés ne sont pas affectés).
