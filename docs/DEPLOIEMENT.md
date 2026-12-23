# Déploiement

## 1. Serveur tout-en-un

Un seul paquet par architecture, `sentinel-agentic-fim-server-<version>-linux-<amd64|arm64>.tar.gz`, contient :
- le serveur et la console ;
- le collecteur DMZ et le simulateur ;
- **tous les agents natifs** : Linux deb, rpm et tar.gz (amd64, arm64), Windows zip et MSI ;
- l'installeur, les unités systemd et la documentation.

Une fois le serveur installé, **Console → Déploiement** installe les agents sans aucun autre fichier. Aucun accès Internet n'est nécessaire.

Prérequis :
- Linux x86_64 ou arm64 avec systemd. La recette automatique couvre Ubuntu 22.04 et 24.04 (x64, arm64). L'installeur n'utilise que des commandes standard (useradd, systemctl, firewalld ou ufw) : il est conçu pour RHEL, Rocky, Alma, Debian et SUSE, mais doit être recetté sur les images de la banque ;
- 4 vCPU, 8 Go de RAM et 100 Go de disque pour environ 2 000 agents (à ajuster selon le volume d'événements) ;
- `curl`, `openssl`, `tar`, horloge synchronisée (NTP).

### Tout-en-un depuis GitHub : une seule commande (`deploy.sh`)

`deploy.sh`, à la racine du dépôt, enchaîne tout :
1. il récupère la plateforme par **git clone**, par la **publication GitHub** (empreinte SHA-256 vérifiée) ou par un **paquet hors ligne** ;
2. si besoin, il installe **Go à part** (version de `go.mod`, empreinte vérifiée sur go.dev, jamais à la place du Go du système) et **construit le paquet** ;
3. il **installe** le serveur, la console, la sauvegarde, l'agent de la machine et l'habillage ;
4. en option, il **importe une marque** et **déploie les agents** par SSH ;
5. il affiche l'état final.

Relancé, il **met à jour** : sauvegarde préalable, retour arrière automatique en cas d'échec. Un verrou empêche deux déploiements simultanés. Tout est journalisé dans `/var/log/sentinel-fim-deploy.log`.

```bash
# dépôt public : rien d'autre à installer que curl
curl -fsSL https://raw.githubusercontent.com/optimiumnexusllc/sentinel-agentic-fim/main/deploy.sh \
  | sudo bash -s -- --public-host fim.banque.local --open-firewall -y

# depuis un clone (ou « make deploy ARGS="…" »)
git clone https://github.com/optimiumnexusllc/sentinel-agentic-fim.git && cd sentinel-agentic-fim
sudo ./deploy.sh --public-host fim.banque.local --open-firewall -y

# tout en une fois : marque de la banque, agents de production, environnement affiché
sudo ./deploy.sh --public-host fim.banque.local --env-label PRODUCTION \
  --brand-pack marque-banque.json --brand-activate \
  --deploy-hosts serveurs.txt --deploy-group production --ssh-key /root/.ssh/deploy -y
```

| Option | Effet |
|---|---|
| `--from source \| release \| bundle` | source (défaut : le clone courant s'il existe, sinon la dernière publication si elle existe, sinon git clone) |
| `--repo URL`, `--ref BRANCHE\|ÉTIQUETTE`, `--dir DOSSIER` | dépôt (miroir interne possible, ex. GitLab de la banque), révision, dossier du clone (`/opt/sentinel-fim-src`) |
| `--version X.Y.Z` | publication à installer (défaut : la dernière) |
| `--bundle FICHIER` | paquet hors ligne, pour un réseau isolé |
| `--brand-pack F [--brand-activate]` | importe un pack de marque exporté de la console |
| `--deploy-hosts F [--deploy-group G] [--ssh-key K]` | déploie et joint les agents (une cible `utilisateur@hôte[:port]` par ligne) |
| `--check` | pré-contrôles seulement, aucune modification |
| `--keep-go` | conserve le Go de construction (sinon retiré après usage) |
| `--go-download` | construit avec le Go officiel exact de `go.mod`, téléchargé et vérifié (ignore le Go du système) |
| toute autre option | transmise à l'installeur : `--public-host`, `--tls-cert`, `--tls-key`, `--port`, `--branding`, `--env-label`, `--agent-group`, `--no-local-agent`, `--brand`, `--backup-gpg`, `--open-firewall`, `--with-browser`, `-y`… |

**Dépôt privé.** Passez un jeton en lecture seule par la variable `GITHUB_TOKEN`. Le jeton voyage dans un en-tête HTTP : jamais dans une URL, un argument visible dans la liste des processus ou `.git/config`.

```bash
export GITHUB_TOKEN=github_pat_…   # droits : Contents (lecture)
curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" \
  https://raw.githubusercontent.com/optimiumnexusllc/sentinel-agentic-fim/main/deploy.sh \
  | sudo --preserve-env=GITHUB_TOKEN bash -s -- --public-host fim.banque.local -y
```

**Recette.** La tâche `oneliner` de la recette `e2e-server` le vérifie sur une machine vierge où Go est absent pour root :
- git clone, installation de Go, construction, installation, import et activation d'une marque, déploiement d'un agent par SSH ;
- puis la même commande passée par `| sudo bash`, qui met à jour avec sauvegarde préalable ;
- puis le mode hors ligne `--bundle` avec `--check`, et le refus d'un paquet invalide. Le Go du runner y est ignoré (`--go-download`) : le téléchargement et la vérification de Go sont recettés aussi.

### Installation en une commande (paquet déjà téléchargé)

```bash
tar -xzf sentinel-agentic-fim-server-1.9.0-linux-amd64.tar.gz
cd sentinel-agentic-fim-server-1.9.0-linux-amd64
sudo ./install.sh --public-host fim.banque.local --open-firewall
```

L'installeur :
1. vérifie l'intégrité du paquet (`SHA256SUMS`) ;
2. lance les pré-contrôles : architecture, systemd, mémoire, disque, port libre, NTP, cohérence du certificat et de la clé ;
3. crée le compte de service `sentinel-fim` ;
4. installe la version dans `/opt/sentinel-fim-server/releases/<version>`, rendue active par un lien `current` ;
5. écrit `/etc/sentinel-fim-server/server.env` (répertoires propres au serveur : un agent peut être installé sur la même machine pour surveiller le serveur lui-même, comme l'exige PCI DSS) ;
6. installe le service durci `sentinel-fim-server` et la sauvegarde quotidienne (`sentinel-fim-backup.timer`) ;
7. démarre le service, attend `/healthz`, puis affiche l'URL de la console, l'empreinte de l'autorité et le compte initial.

Le **mot de passe initial** est généré et conservé dans `/etc/sentinel-fim-server/admin-initial-password` (lisible par root et par le compte de service seulement). Il est à usage unique : son changement est exigé à la première connexion, suivi de l'activation du MFA. Supprimez ensuite le fichier ; `status` le signale tant qu'il existe.

| Option | Variable | Défaut | Rôle |
|---|---|---|---|
| `--public-host` | `SAF_PUBLIC_HOST` | FQDN et IP de la machine | Nom(s) DNS ou IP utilisés par les agents (séparés par des virgules), inscrits dans le certificat |
| `--port` / `--listen` | `SAF_PORT` / `SAF_LISTEN` | `8443` | Port HTTPS (un port < 1024 n'accorde que la capacité `CAP_NET_BIND_SERVICE`) |
| `--tls-cert` / `--tls-key` | `SAF_TLS_CERT` / `SAF_TLS_KEY` | PKI interne générée | Certificat de la PKI de la banque (copié dans `/etc/sentinel-fim-server`) |
| `--brand` | `SAF_BRAND` | charte par défaut | Marque blanche |
| `--admin-password-file` | `SAF_ADMIN_PASSWORD_FILE` | généré | Mot de passe initial imposé (toujours à usage unique) |
| `--data-dir` | `SAF_DATA` | `/var/lib/sentinel-fim-server` | Données |
| `--backup-dir`, `--backup-keep` | `SAF_BACKUP_DIR`, `SAF_BACKUP_KEEP` | `/var/backups/sentinel-fim-server`, 14 | Sauvegardes et rétention |
| `--backup-gpg` | `SAF_BACKUP_GPG_RECIPIENT` | — | Chiffre chaque sauvegarde pour ce destinataire GPG |
| `--open-firewall` | `SAF_OPEN_FIREWALL=1` | non | Ouvre le port dans firewalld ou ufw |
| `--with-browser` | `SAF_WITH_BROWSER=1` | non | Installe Chromium (client synthétique des pages de paiement) |
| `-y` | `SAF_YES=1` | — | Sans question (automatisation) |

**Idempotent** : relancer l'installeur ne modifie que ce qui diffère. Une option omise reprend la valeur en place.

### Mise à jour et retour arrière

Pour mettre à jour, il suffit d'exécuter le `install.sh` de la nouvelle version, sans option. L'installeur :
1. fait une **sauvegarde préalable** `sentinel-fim-<date>-avant-<version>.tar.gz` ;
2. installe la nouvelle version à côté des précédentes (trois sont conservées) et bascule le lien `current` ;
3. redémarre le service et vérifie `/healthz`.

Si la nouvelle version ne répond pas, il **revient automatiquement** à la version précédente et à ses données.

Pour revenir en arrière manuellement : `sudo sentinel-fim-server-setup rollback`. La version précédente est réactivée et la sauvegarde préalable restaurée.

Les agents se mettent à jour depuis la console (commande signée « Mettre à jour ») : les binaires livrés avec la nouvelle version sont servis automatiquement.

### Exploitation

```
sudo sentinel-fim-server-setup status          version, service, santé, URL, empreinte de l'autorité, dernière sauvegarde (code retour ≠ 0 si le serveur ne répond pas)
sudo sentinel-fim-server-setup backup          sauvegarde cohérente (arrêt de quelques secondes ; les agents conservent leurs événements)
sudo sentinel-fim-server-setup restore FICHIER restauration (empreinte vérifiée ; anciennes données conservées à côté)
sudo sentinel-fim-server-setup rollback        retour à la version précédente
sudo sentinel-fim-server-setup check           pré-contrôles seuls, sans modification
sudo sentinel-fim-server-setup uninstall [--purge]
sudo sentinel-fim-server-setup agents          agents joints (l'agent du serveur est joint d'office à l'installation)
sudo sentinel-fim-server-setup deploy admin@srv1 …   installe et joint l'agent sur d'autres machines Linux par SSH
sudo sentinel-fim-server-setup join-command [--group G] [--os windows]
sudo sentinel-fim-server-setup branding status | apply | revert   habillage du système (GRUB, démarrage, bannières, shell)
journalctl -u sentinel-fim-server              journaux du service ; installeur : /var/log/sentinel-fim-server-setup.log
```

Le serveur et l'agent sont des services systemd **activés au démarrage** et relancés après une panne : ils reviennent seuls après chaque redémarrage de la machine. Jointure des agents, démarrage automatique et habillage du système : [APPLIANCE.md](APPLIANCE.md).

**Sauvegardes** : elles sont quotidiennes, programmées à 02 h 30 avec un décalage aléatoire.
- Chaque archive contient les données, les clés et la configuration (y compris le certificat de la banque), en droits 0600, avec un fichier `.sha256` à côté.
- Elles peuvent être chiffrées par GPG avec `--backup-gpg`.
- Les sauvegardes préalables aux mises à jour sont conservées en dehors de la rétention.
- Externalisez le répertoire de sauvegarde, par exemple vers la sauvegarde d'entreprise ou un stockage immuable.

**Service durci** :
- `ProtectSystem=strict` (écriture limitée au répertoire de données), `NoNewPrivileges` ;
- aucune capacité, noyau et cgroups protégés, familles d'adresses restreintes ;
- le bac à sable de Chromium reste fonctionnel pour le client synthétique.

`systemd-analyze security sentinel-fim-server` en donne l'évaluation.

### Automatisation

- **Ansible** : [`deploy/ansible`](../deploy/ansible). Le rôle `sentinel_fim_server` est idempotent : il n'exécute l'installeur que si la version ou la configuration change.

  ```bash
  make bundle
  ansible-playbook -i deploy/ansible/inventaire.exemple.ini deploy/ansible/site.yml
  ```

  Ses variables reprennent les options de l'installeur. Le certificat, la clé et le mot de passe initial proviennent du contrôleur (Ansible Vault recommandé) et sont effacés du serveur après l'installation.
- **Docker** : `make agents && docker compose --profile allinone up -d --build`. L'image `allinone` contient le serveur, Chromium et tous les agents. Le profil par défaut fournit le serveur seul.
- **Paquets de livraison** : le workflow `release` produit les paquets tout-en-un amd64 et arm64 à chaque push sur `main` (artefacts), et les publie sur GitHub avec leurs empreintes à chaque étiquette `v*`.
- **Recette** : le workflow `e2e-server` rejoue tout le cycle sur de vraies machines systemd (Ubuntu 22.04, 24.04, arm64) :
  - installation, puis réinstallation idempotente ;
  - compte initial à usage unique ;
  - agent déployé par la console, avec détection attribuée ;
  - sauvegarde, mise à jour, retour arrière et restauration ;
  - désinstallation.

### Installation manuelle (sans l'installeur)

```bash
make build
sudo install -m 0755 bin/sentinel-fim-server /usr/local/bin/
sudo useradd --system --home /var/lib/sentinel-fim-server sentinel-fim
sudo install -d -o sentinel-fim -m 0700 /var/lib/sentinel-fim-server
sudo -u sentinel-fim SAF_ADMIN_PASSWORD='…' sentinel-fim-server \
  -data /var/lib/sentinel-fim-server -listen :8443 -public-host fim.banque.local -agents-dir /chemin/agents
```

Options du binaire : `-data`, `-listen`, `-public-host`, `-tls-cert`/`-tls-key`, `-admin-password`, `-admin-password-file` (à usage unique), `-brand`, `-agents-dir` (paquets d'agents servis sous `/download/` ; `<données>/dist` est prioritaire), avec les variables `SAF_*` correspondantes.

## 2. Paquets agents

Les agents natifs sont **inclus dans le paquet serveur**. Pour les reconstruire : `make agents` (sortie `build/agents`). Un paquet déposé dans `<données>/dist/` remplace celui qui est livré, par exemple un binaire signé par la banque.

Édition osquery + Tetragon (facultative) :

```bash
make agent-linux        # télécharge osquery 5.25.0 et Tetragon 1.9.0 officiels, produit dist/
packaging/build-windows-agent.sh /chemin/osqueryd.exe dist
sudo cp dist/* /var/lib/sentinel-fim-server/dist/
```

Les paquets sont servis sous `/download/` (téléchargement authentifié par l'autorité épinglée). Pour les réseaux sans accès Internet, téléchargez les archives amont sur un poste de rebond et vérifiez leurs empreintes publiées par les projets.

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
- Serveur : workflow `e2e-server` (installation tout-en-un, mise à jour, retour arrière, sauvegarde et restauration sur machines systemd réelles).
- De bout en bout : workflows GitHub Actions `e2e-native`, `e2e-linux-ebpf`, `e2e-windows` et `e2e-llm` (déclenchement manuel, hebdomadaire, à chaque étiquette de version et à chaque push sur la branche `recette`). Ils installent les paquets officiels par la commande de la console, avec MFA réel, et vérifient la détection. `tools/e2e/safctl.py` permet de rejouer les mêmes étapes sur les images de la banque.
- Windows sans modification : `SAF_DRY_RUN=1` exécute uniquement le contrôle des prérequis.

## 6. Exploitation

- Santé : `GET /healthz`.
- Sauvegarde : `sentinel-fim-server-setup backup` (quotidienne par défaut), restauration `restore`.
- Mise à jour du serveur : `install.sh` de la nouvelle version (sauvegarde préalable, retour arrière automatique) ; le journal est rejoué et compacté au démarrage.
- Rotation du secret d'un groupe : créer un nouveau secret, redéployer, révoquer l'ancien (les agents enrôlés ne sont pas affectés).

## 7. Haute disponibilité (actif / passif)

> Pour une **bascule automatique**, en **actif / actif** ou en actif / passif, avec trois votants (deux serveurs et un arbitre), voir le **cluster** : [HAUTE-DISPONIBILITE.md](HAUTE-DISPONIBILITE.md). Ce qui suit décrit le secours répliqué à deux serveurs et bascule manuelle.

Deux serveurs : un **principal** et un **secours** qui copie en continu les données du principal (toutes les 10 s). En cas de panne, l'exploitation promeut le secours ; les agents basculent seuls.

**Prérequis.**
- Les deux noms (et adresses) figurent dans `--public-host` des deux installations : le secours présente le certificat du principal.
- Port 8443 ouvert du secours vers le principal.

**Mise en place.**

```bash
# sur le principal
sudo sentinel-fim-server-setup ha token --peer secours.banque.local:8443   # affiche le jeton JETON:EMPREINTE_AC
sudo sentinel-fim-server-setup ha agents principal.banque.local:8443,secours.banque.local:8443

# sur le second serveur (installé normalement, avec --no-local-agent)
sudo sentinel-fim-server-setup ha standby --primary principal.banque.local:8443 --token-file ha-token
sudo sentinel-fim-server-setup ha status    # rôle, époque, retard de réplication
```

**Ce qui est copié.** Tout le répertoire de données : base, événements, archive scellée, audit, autorité de certification, clé de signature des politiques, marque.
- Exclus : jetons locaux, état HA, verrous.
- Le secours épingle l'empreinte de l'autorité du principal : un faux principal est refusé.
- Le jeton de réplication est comparé en temps constant ; sans lui, `/api/repl/*` répond 403.

**Agents.** La liste des serveurs est transmise dans la politique signée (Ed25519) et conservée par l'agent (`servers.json`).
- Les agents déjà installés l'apprennent sans réinstallation.
- Un agent passe au serveur suivant sur erreur réseau ou sur réponse « secours » (503, `X-SAF-Role: standby`), et le journalise.
- Pendant la panne, les événements restent dans la file locale de l'agent : rien n'est perdu.

**Bascule.**

```bash
# sur le secours, quand le principal est hors service
sudo sentinel-fim-server-setup ha promote          # devient principal, époque +1
# sur l'ancien principal, une fois réparé : il refuse de redémarrer en principal
sudo sentinel-fim-server-setup ha demote --primary secours.banque.local:8443 --token-file ha-token
```

**Anti double principal.** Chaque promotion incrémente l'époque (`ha.json`). Un serveur dont le pair (`SAF_PEER`) est principal avec une époque supérieure refuse de démarrer en principal.

**Supervision.** `GET /healthz` donne `role`, `epoch` et, sur le secours, `lag_seconds`, `last_sync`, `last_error`.

Recette : `e2e-ha`. Le principal est sur la machine de recette, le secours dans une VM, avec un agent réel. Elle vérifie :
- la réplication ;
- la bascule de l'agent et la promotion ;
- le refus de l'ancien principal ;
- son retour comme secours.
