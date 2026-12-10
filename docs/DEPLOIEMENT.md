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

Deux éditions (détails et comparaison : [AGENTS.md](AGENTS.md)) : l'**agent natif SENTINEL** (par défaut) et l'édition osquery + Tetragon (`SAF_EDITION=osquery`, pour le blocage eBPF). Construire les paquets natifs avec `packaging/native/build-native-agent.sh <données>/dist`.

La commande exacte (secret et empreinte de CA inclus) est affichée dans **Console → Déploiement**, par groupe.

**Linux** (root) :
```bash
curl -fsSk --pinnedpubkey 'sha256//…' https://fim.banque.local:8443/install/linux.sh | sudo SAF_SECRET='…' SAF_CA_SHA256='…' bash
```
Le script d'installation est authentifié avant exécution (`--pinnedpubkey` : empreinte de la clé du serveur), puis il vérifie l'empreinte de l'autorité avant d'écrire le secret et télécharge le paquet en TLS authentifié.
Options : `SAF_REALTIME=auto|on|off` (capteur eBPF ; `auto` exécute le pré-contrôle et n'active le capteur que si le noyau le permet), `SAF_AUDIT=on` (attribution par le sous-système audit ; **incompatible avec auditd**, à réserver aux hôtes sans eBPF), `SAF_PACKAGE=/chemin/archive.tar.gz` (hors ligne).

**Pré-contrôle eBPF** (avant ou après installation) : `sudo /opt/sentinel-fim/bin/sentinel-fim-relay -preflight` (ajouter `-json` pour un traitement automatisé). Code retour 2 = noyau incompatible. Contrôles : version du noyau, `CONFIG_BPF_SYSCALL`, `CONFIG_KPROBES`, `CONFIG_KPROBE_EVENTS`, BTF, tracefs, symbole `security_file_permission`, mode lockdown, capacité de blocage (kprobe override ou BPF LSM), memlock, cgroup v2, capteur et politique chargés. Le relais le rejoue toutes les 6 heures ; le résultat apparaît dans **Parc → hôte → Capteur noyau**, et un capteur inopérant déclenche une alerte de santé.

**Windows** (PowerShell administrateur, 5.1 ou 7) : commande affichée dans la console ; elle compile un petit vérificateur TLS qui épingle l'autorité du serveur avant de télécharger le script (pas de « faire confiance à tout »). Le script contrôle les prérequis, vérifie la signature Authenticode du binaire osquery officiel, applique les ACL par SID (compatible Windows en français), crée le service `SentinelFimAgent` et attend son démarrage.
Variables : `SAF_DRY_RUN=1` (prérequis seulement, pour la recette), `SAF_UNINSTALL=1`, `SAF_PACKAGE` + `SAF_PACKAGE_SHA256` (hors ligne).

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

### IA on-premise (optionnelle)
Paramètres → Agent IA : URL d'un serveur d'inférence interne compatible OpenAI (Ollama, vLLM, llama.cpp…), modèle, autorité interne, puis « Tester la connexion ». Aucun appel sortant si l'URL est vide. Modèles, dimensionnement, garde-fous : [IA.md](IA.md).

### Connexion unique (SSO OpenID Connect)
Paramètres → Connexion unique. Chez le fournisseur (Entra ID, ADFS, Okta, Ping, Keycloak…), créer une application web confidentielle avec l'URL de redirection affichée (`https://<console>/api/auth/sso/callback`) et l'émission des groupes dans le jeton (`groups`, ou `roles` pour Entra ID avec rôles d'application).
- **Correspondance** groupe → rôle, une ligne par groupe ; le rôle le plus élevé l'emporte et il est recalculé à chaque connexion (un départ du groupe retire le droit). Sans groupe correspondant, l'accès est refusé (recommandé).
- **MFA** : par défaut, le jeton doit attester un second facteur (`amr` : `mfa`, `otp`, `hwk`…, ou une valeur `acr` déclarée). « Faire confiance au fournisseur » est réservé aux tenants dont l'accès conditionnel impose déjà le MFA.
- **SSO obligatoire** : le mot de passe local n'est plus accepté, sauf pour les comptes marqués « de secours » (break-glass), qui gardent mot de passe + TOTP. Au moins un administrateur de secours est exigé.
- Les comptes sont créés à la première connexion (provisionnement juste-à-temps) ; un compte local de même identifiant n'est jamais rattaché automatiquement. La déconnexion termine aussi la session du fournisseur quand il publie `end_session_endpoint`.
- Toute modification qui affaiblit le dispositif (SSO non obligatoire, MFA présumé, rôle par défaut, changement de fournisseur) est soumise au principe des quatre yeux.

### Pages de paiement
Console → Pages de paiement. Trois angles, cumulables :
1. **HTML servi** : le serveur doit joindre la page (proxy via `HTTPS_PROXY`).
2. **Client synthétique** (case « Analyse dans un navigateur réel ») : nécessite Chromium sur le serveur (`dnf install chromium` / `apt install chromium`, ou chemin dans Paramètres → Intégrations). Le navigateur charge la page, saisit une carte de test (`4111…`, jamais soumise) et enregistre tous les scripts exécutés et toutes les destinations. Exécutez le serveur sous un compte non root : le bac à sable de Chromium reste alors actif. Les services d'arrière-plan du navigateur (mises à jour de composants, comptes, navigation sécurisée) sont désactivés ou redirigés vers une adresse nulle ; quelques tentatives résiduelles peuvent subsister selon la version de Chromium : faites passer le navigateur par le proxy sortant (Paramètres → Intégrations) et n'y autorisez que les domaines des pages surveillées et de leurs ressources.
3. **Navigateurs des clients** : déployez `sentinel-fim-collector` en DMZ (binaire autonome, sans base de données) :
   ```bash
   head -c 32 /dev/urandom | base64 > /etc/sentinel-fim/collector.token
   sentinel-fim-collector -listen :8445 -tls-cert dmz.pem -tls-key dmz.key \
     -pull-token-file /etc/sentinel-fim/collector.token -pull-from 10.20.0.0/16
   ```
   Publiez-le sur Internet (ex. `https://rapports.banque.fr`) et déclarez-le dans Paramètres → Intégrations (adresse de relève côté interne, adresse publique, jeton, autorité). Le serveur le relève chaque minute par une connexion **sortante** et accuse réception ; les rapports sont conservés sur disque dans l'intervalle. Ajoutez ensuite l'en-tête CSP et la balise de la sentinelle proposés sur la fiche de la page. La sentinelle ne lit jamais les valeurs saisies ; une alerte n'est levée qu'à partir de N clients distincts (3 par défaut) pour écarter les extensions de navigateur isolées.

### Premiers pas de sécurité
1. Connexion `admin` → activation du MFA (obligatoire).
2. Créer un second administrateur : le principe des quatre yeux devient effectif.
3. Basculer le syslog en TLS et renseigner l'autorité du SIEM.

### Références dorées
Références signées → ouvrir la version signée d'un hôte représentatif → « Référence dorée ». Tous les hôtes du même profil et du même groupe y sont comparés (contenu, présence, droits), avec exclusion des fichiers propres à chaque hôte (`/etc/hostname`, clés d'hôte SSH…). Chaque nouvel agent reçoit automatiquement sa propre référence signée à l'enrôlement (désactivable dans Paramètres → Général).

## 5. Recette

- Hors ligne (chaque CI) : `python3 tools/check_osquery_flags.py` (options osqueryd ↔ sources épinglées), `tools/validate_tracingpolicy.py` (politiques ↔ schéma CRD Tetragon).
- De bout en bout : workflows GitHub Actions `e2e-linux-ebpf` et `e2e-windows` (déclenchement manuel, hebdomadaire et à chaque étiquette de version). Ils installent les paquets officiels par la commande de la console, avec MFA réel, et vérifient la détection. `tools/e2e/safctl.py` permet de rejouer les mêmes étapes sur les images de la banque.
- Windows sans modification : `SAF_DRY_RUN=1` exécute uniquement le contrôle des prérequis.

## 6. Exploitation

- Santé : `GET /healthz`.
- Sauvegarde : répertoire de données (voir ARCHITECTURE.md).
- Mise à jour du serveur : remplacer le binaire et redémarrer ; le journal est rejoué et compacté au démarrage.
- Rotation du secret d'un groupe : créer un nouveau secret, redéployer, révoquer l'ancien (les agents enrôlés ne sont pas affectés).
