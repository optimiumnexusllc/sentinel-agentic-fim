# Agents SENTINEL-AGENTIC-FIM

La surveillance d'intégrité des fichiers d'un serveur ou d'un poste exige un composant installé sur la machine : c'est lui qui voit les écritures, calcule les empreintes et vérifie l'état réel du disque. Seules les **pages de paiement** sont surveillées sans agent (client synthétique et navigateurs des clients).

Deux éditions d'agent sont fournies. Elles parlent le même protocole et sont gérées de la même façon par la console.

| | **Agent natif SENTINEL** (édition par défaut) | Édition osquery + Tetragon |
|---|---|---|
| Code | 100 % Optimium Nexus, Go, bibliothèque standard uniquement | osquery 5.25 (Linux), 5.24.1 (Windows : la 5.25.0 n'est pas publiée pour Windows) et Tetragon 1.8 renommés (Apache-2.0, GPL-2.0 pour le BPF) |
| Plateformes | Linux amd64 et arm64, Windows x64, macOS (arm64, Intel) ; AIX et Solaris en analyses périodiques | Linux amd64, Windows x64 |
| Taille | un binaire de 6 à 7 Mo | environ 60 Mo (Linux) |
| Détection temps réel | inotify (Linux), ReadDirectoryChangesW (Windows) | inotify / audit, journal USN NTFS |
| Attribution du processus — Linux | **fanotify** (4.20+) : écritures, et depuis 5.1 **créations, suppressions, renommages et droits** (mode FID) ; exécutable et son empreinte SHA-256, PID, parent, ligne de commande, compte, compte humain derrière `sudo` (loginuid), conteneur | audit, ou eBPF via Tetragon |
| Attribution du processus — Windows | **audit NTFS (événement 4663)** : programme, PID, parent, compte, type d'accès ; SACL fusionnée et réversible | non : le journal USN signale le changement sans son auteur (vérifié en recette) |
| Blocage des écritures | **verrouillage de fichiers** : attribut immuable (Linux), refus d'écriture avec tentatives attribuées (Windows), restauration automatique | oui (eBPF, sélectif par programme, si le noyau le permet) |
| Contrôles avancés | **ACL, propriétaire, flux alternatifs (Windows) ; xattr, SELinux, capacités, immuable (Linux) ; liens, horodatage falsifié, origine paquet/Authenticode, rançongiciel, leurres** | non |
| État d'intégrité persistant | oui : empreinte précédente jointe à chaque événement | non |
| Changements faits agent arrêté | **détectés au redémarrage** | seulement au prochain contrôle de dérive |
| Analyse de rattrapage | horaire, débit plafonné (40 Mo/s par défaut) | non |
| Registre Windows | oui (clés Run, Winlogon, LSA, IFEO…) | oui |
| Références, dérive, capture de contenu, investigation | oui | oui |
| Requêtes SQL libres | sous-ensemble (tables file, hash, processes, logged_in_users, listening_ports, last, registry, users, system_info…) ; toute autre table est refusée explicitement | complètes |
| Tampon disque si le serveur est injoignable | oui | oui |
| Politique centrale signée, commandes à distance, télémétrie | **oui** (Ed25519) | configuration osquery |
| Protection contre l'arrêt (Windows) | **oui** | non |

Recommandation : agent natif partout, en particulier sous Windows où lui seul dit quel programme a modifié un fichier ; édition osquery + Tetragon sur les serveurs Linux où le **blocage** temps réel est exigé. Les deux éditions passent leurs recettes de bout en bout sous Linux et Windows.

## Paquets

Construits par `packaging/native/build-native-agent.sh` (aucune dépendance externe) :

| Fichier | Usage |
|---|---|
| `sentinel-fim-agent-linux-amd64.tar.gz`, `-arm64.tar.gz` | archive universelle (installeur de la console, toutes distributions systemd) |
| `sentinel-fim-agent_<ver>_amd64.deb`, `_arm64.deb` | Debian, Ubuntu (dépôt APT interne) |
| `sentinel-fim-agent-<ver>-1.x86_64.rpm`, `.aarch64.rpm` | RHEL, Rocky, Alma, Oracle Linux, SUSE (dépôt Satellite / Spacewalk) |
| `sentinel-fim-agent-windows-amd64.zip` | installeur PowerShell de la console |
| `sentinel-fim-agent-<ver>-x64.msi` | GPO, Intune, SCCM/MECM : installe l'agent et le service `SentinelFimAgent` |

Déposer les archives dans `<données du serveur>/dist/` pour qu'elles soient servies sous `/download/`.

**Signature (obligatoire avant la production bancaire)** : à la construction, par le workflow `release` : Authenticode de l'exécutable et du MSI Windows (Azure Artifact Signing), GPG des paquets rpm et deb et de `SHA256SUMS`, Developer ID et notarisation Apple des binaires macOS. Chaque signature s'active dès que ses moyens sont fournis : [SIGNATURE-LIVRAISONS.md](SIGNATURE-LIVRAISONS.md).

## Installation

Commande affichée dans **Console → Déploiement** (secret du groupe, empreinte de l'autorité et épinglage TLS inclus) :

- Linux : `curl … | sudo SAF_SECRET=… SAF_CA_SHA256=… bash` — installe l'agent natif, écrit `/etc/sentinel-fim/agent.json`, active `sentinel-fim-agent.service`, puis lance le **contrôle de recette** de l'agent. `SAF_EDITION=osquery` installe l'autre édition.
- Windows : commande PowerShell (5.1 ou 7) — installe dans `C:\Program Files\SENTINEL-FIM`, configuration et état dans `C:\ProgramData\SENTINEL-FIM` (ACL SYSTEM + Administrateurs, par SID), service automatique avec redémarrage sur échec, contrôle de recette.
- MSI (déploiement de masse Windows) : `msiexec /i sentinel-fim-agent-<ver>-x64.msi /qn`, puis déposer `agent.json`, `ca.pem` et `enroll_secret` dans `%ProgramData%\SENTINEL-FIM` (GPO « Fichiers » ou script Intune) et démarrer le service.
- Paquets deb/rpm : installer, puis `sudo /opt/sentinel-fim/sbin/sentinel-fim-configure --server fim.banque.local:8443` (après dépôt de `ca.pem` et `enroll_secret` dans `/etc/sentinel-fim`). Pour Ansible : ces trois étapes, idempotentes.

## Exploitation

```
sentinel-fim-agent selftest       contrôle de recette (secret, TLS épinglé, enrôlement, périmètre, capacités)
sentinel-fim-agent scan           une analyse d'intégrité complète, puis sortie
sentinel-fim-agent run            premier plan (systemd)
sentinel-fim-agent install        Windows : crée le service (démarrage auto, redémarrage sur échec) ; Linux : active l'unité
sentinel-fim-agent uninstall      retire le service (Windows : restaure d'abord l'audit)
sentinel-fim-agent uninstall -purge  idem, puis efface clés, état, coffre et file d'envoi (mise hors service, docs/MISE-HORS-SERVICE.md)
sentinel-fim-agent start | stop | status
sentinel-fim-agent audit-restore  Windows : retire uniquement les entrées d'audit ajoutées par l'agent
sentinel-fim-agent release        lève les verrous posés par l'agent et retire les fichiers leurres (désinstallation)
sentinel-fim-agent service        point d'entrée du service Windows
sentinel-fim-agent version
```

## Qui a modifié le fichier : attribution

**Linux.** inotify voit chaque changement ; fanotify dit qui l'a fait. Les écritures sont attribuées depuis Linux 4.20 ; depuis 5.1, un second groupe fanotify en mode FID attribue aussi les **créations, suppressions, renommages et changements de droits**. Chaque événement porte l'exécutable, son **empreinte SHA-256** (rapprochée de la réputation : un programme malveillant connu élève l'alerte), le PID, le parent, la ligne de commande, le compte, le compte humain derrière `sudo` et l'identifiant du conteneur. Un processus terminé avant identification est rapporté par son nom et son parent (« rm (terminé) »).

**Windows.** L'agent active la sous-catégorie d'audit « Système de fichiers » et **ajoute** aux répertoires surveillés une entrée SACL d'audit des écritures (`(AU;OICISA;0xd0116;;;WD)`) : les entrées d'audit déjà posées par la banque ne sont jamais remplacées. Il s'abonne à l'événement de sécurité 4663 et rattache chaque changement au programme, au PID, au parent, au compte et au type d'accès. Ce qu'il a ajouté est noté dans `audit-state.json` et retiré par `audit-restore` ou à la désinstallation (la stratégie d'audit n'est remise en l'état que si l'agent l'avait changée). Si une GPO impose la stratégie d'audit, la configurer côté GPO ; la politique « Attribution Windows : désactivée » arrête l'usage de l'audit.

## Qui est l'utilisateur : identité de l'auteur

Chaque événement porte aussi le bloc `identity` : compte (local, domaine Active Directory, annuaire LDAP via SSSD/winbind/nslcd, Entra ID, service, système), SID ou UID, type de session (console, SSH, RDP, réseau, service, tâche), origine d'une session distante (adresse, poste), authentification (Kerberos, NTLM) et contrôleur, personne réelle derrière `sudo`/`su`/`pkexec`/`doas`/`run0`. Sous Windows : sujet de l'événement 4663, session LSA, événement 4624 de la session, client RDP. Sous Linux : comptes du système et de l'annuaire, session logind, environnement du processus. Détail et enrichissement par l'annuaire : [ANNUAIRE-IDENTITES.md](ANNUAIRE-IDENTITES.md).

## Contrôles avancés et protection active

Droits complets, attributs, liens, dates, entropie, origine des fichiers (paquet dpkg/rpm, Authenticode), détection des rançongiciels avec réponse automatique, fichiers leurres, verrouillage et restauration, inventaire des répertoires sensibles : [INTEGRITE-AVANCEE.md](INTEGRITE-AVANCEE.md).

## Partages réseau (NAS)

Un NAS (NetApp, Isilon, Synology, Windows Server de fichiers) ne reçoit pas d'agent : ses partages sont surveillés depuis un serveur qui les monte. Il suffit d'ajouter le chemin du partage à un profil, par exemple `/mnt/nas/finance/%%` ou `\\nas01\finance\%%`.

**Linux** : un montage SMB ou NFS ne signale pas les modifications faites par les autres clients.
- Les racines situées sur un système de fichiers réseau (`cifs`, `smb3`, `nfs`, `nfs4`, `sshfs`, `glusterfs`, `ceph`…) ont leur propre analyse, plus fréquente : 15 min par défaut, de 1 à 1440 dans la politique d'agent, champ « Partages réseau ».
- Les modifications sont signalées avec la source « partage réseau ».

**Windows** :
- les chemins UNC et les lecteurs réseau sont surveillés en temps réel (notification de modification SMB), plus l'analyse périodique ;
- l'audit d'accès n'est pas posé sur le partage : il relève du serveur de fichiers.

**Attribution.** L'auteur d'une modification faite par un autre client ne peut pas être identifié depuis le client qui monte le partage. Sur un serveur de fichiers Windows, installer l'agent sur le serveur lui-même donne l'attribution complète.

Recette : `e2e-native` vérifie :
- Linux : un partage Samba monté en CIFS, modifié côté serveur ;
- Windows : un partage SMB lu par son chemin UNC.

## macOS, AIX et Solaris

**macOS 12 et plus (Apple Silicon et Intel).** La console affiche une troisième commande d'installation par groupe. Elle :

- vérifie l'empreinte de l'autorité de certification ;
- dépose le binaire dans `/usr/local/sentinel-fim/bin` ;
- installe le démon launchd `com.optimiumnexus.sentinel-fim-agent` (redémarrage automatique, priorité basse).

```bash
curl -fsSk --pinnedpubkey '…' https://fim.banque.local/install/macos.sh | sudo SAF_SECRET='…' SAF_CA_SHA256='…' bash
```

La détection en temps réel passe par kqueue (un descripteur par fichier surveillé, plafonné à 8 000 ; au-delà, l'analyse périodique prend le relais). Les attributs BSD (`uchg`/`schg`, `uappnd`) entrent dans l'état d'intégrité et le verrouillage utilise `chflags`.

Le profil intégré « macOS — socle critique » couvre :

- sudoers, PAM et SSH ;
- les démons et agents launchd (persistance) ;
- `/usr/local/bin` et `/usr/local/etc`.

Le programme auteur d'une modification n'est pas attribué : cela demanderait le framework Endpoint Security et un droit Apple signé. Le binaire publié est signé Developer ID et notarisé par Apple dès que le certificat de l'éditeur est fourni ([SIGNATURE-LIVRAISONS.md](SIGNATURE-LIVRAISONS.md)) ; l'installateur retire de toute façon l'attribut de quarantaine.

**AIX (ppc64) et Solaris (amd64).** Les binaires sont produits par `build-native-agent.sh` et compilés à chaque intégration continue, mais ils ne sont pas validés sur une machine réelle. Ils n'ont pas de surveillance en temps réel : l'intégrité repose sur les analyses périodiques (contenu, propriétaire, droits, liens), à l'intervalle fixé par la politique. Le verrouillage, l'attribution et les contrôles CIS ne sont pas disponibles sur ces systèmes. Installation manuelle : copier le binaire, écrire `agent.json` comme sous Linux, puis lancer `sentinel-fim-agent run` depuis le gestionnaire de services du système (SRC pour AIX, SMF pour Solaris).

## Gestion centrale

**Console → Paramètres → Agents** : une politique par groupe (et une par défaut) — période de l'analyse de rattrapage, débit et taille de hachage, regroupement des rafales, fréquence de télémétrie, attribution Windows, protection contre l'arrêt, exclusions supplémentaires, **suspension planifiée** (maintenance, 72 h au plus). La politique est **signée Ed25519** par le serveur ; l'agent la vérifie avec la clé épinglée à l'enrôlement et rejette toute politique non signée (alerte d'altération). Toute réduction de la surveillance (protection levée, audit désactivé, suspension, exclusions ajoutées, analyse espacée) passe par le **principe des quatre yeux** dès que deux administrateurs existent.

**Parc → hôte → Agent** : télémétrie (version, empreinte du binaire, mode d'attribution, fichiers suivis, file et tampon, mémoire, dernière analyse) et **commandes à distance signées**, à usage unique, expirant après 24 h, avec compte rendu : analyse complète, diagnostic, redémarrage, **mise à jour** (option « correctifs de sécurité uniquement » : seuls les agents de la même ligne x.y sont mis à jour ; binaire publié dans `dist/`, empreinte SHA-256 dans la commande signée, remplacement atomique, l'ancien binaire est conservé en `.old`), levée de la protection contre l'arrêt, retrait de l'audit Windows. Les commandes de groupe (analyse, mise à jour) sont disponibles depuis l'éditeur de politique.

Alertes émises par la plateforme : **arrêt du service** de l'agent (hors fenêtre de maintenance), **altération de l'état local** ou politique non signée (critique), agent silencieux (contrôle de santé).

## Sécurité de l'agent

- Canal : TLS 1.2+ avec autorité épinglée (empreinte vérifiée à l'installation) ; aucun port en écoute sur l'hôte.
- Secrets : clé d'agent et clé de signature du serveur en 0600 sous Linux ; **chiffrées DPAPI (portée machine)** sous Windows. Le secret d'enrôlement est **effacé** après l'enrôlement (`keep_secret: true` pour le conserver, par exemple sur une image maîtresse).
- État d'intégrité **scellé HMAC-SHA-256** (clé dérivée de la clé d'agent) : une modification de `state.json` hors de l'agent est détectée, signalée en alerte critique, et l'état est réappris.
- Linux : refus de démarrer si la configuration, le secret, l'autorité ou le répertoire de données sont modifiables par un autre compte que root. Windows : l'installeur restreint `C:\ProgramData\SENTINEL-FIM` à SYSTEM et Administrateurs (par SID).
- Windows : protection contre l'arrêt (DACL du service : les administrateurs locaux ne peuvent ni arrêter, ni reconfigurer, ni supprimer le service ; levée par commande signée depuis la console). Linux : unité systemd durcie (`NoNewPrivileges`, `ProtectKernel*`, `RestrictAddressFamilies`, plafonds CPU et mémoire) ; un `systemctl stop` par root reste possible et produit l'alerte d'arrêt.
- Mise à jour : uniquement un binaire dont l'empreinte figure dans une commande signée.

Configuration locale (`agent.json`) : `server`, `ca_file`, `secret_file`, `data_dir`, `log_file`, `proxy`, `keep_secret` ; `hash_max_mb`, `scan_mbps`, `scan_minutes` forcent localement une valeur (sinon la politique centrale s'applique).

Données locales : `node_key`, `server_key`, `state.json` (scellé), `vault/` (copies de référence des fichiers verrouillés, AES-256-GCM), `locks.json`, `decoys.json`, `spool.jsonl` (événements en attente), `registry.json` et `audit-state.json` (Windows), `unprotected` (levée de protection scellée), `commands.log` (commandes déjà exécutées, contre le rejeu), `status.json` (dernière télémétrie, lisible localement).

Impact : priorité CPU et E/S basses, plafond CPU 25 % et mémoire 512 Mo (systemd), hachage à débit plafonné, aucune modification d'horodatage d'accès (O_NOATIME). Sous Linux, l'installeur porte `fs.inotify.max_user_watches` à 262 144.

## Limites connues

- Windows : l'attribution repose sur le journal de sécurité ; s'il est saturé ou purgé, les événements restent détectés mais sans auteur. Dimensionner le journal Security (≥ 256 Mo recommandé). Recette `e2e-native` réussie sur Windows Server 2022 et 2025 (attribution, commandes signées, protection contre l'arrêt, nettoyage de l'audit).
- Linux : un processus très bref peut se terminer avant d'être identifié ; l'agent rapporte alors son nom et son **parent**. Sur un noyau antérieur à 5.1, créations et suppressions ne sont pas attribuées.
- Linux : root peut arrêter le service (alerte émise) ; seul un module de sécurité (SELinux/AppArmor) ou l'édition eBPF empêche cela.
- Édition osquery sous Windows : le binaire renommé doit être lancé avec `-D` (mode démon), sinon osquery démarre en shell et plante en service ; l'installeur le fait et la CI le vérifie.
- macOS : pas d'attribution du programme auteur (Endpoint Security non utilisé) ; AIX et Solaris : pas de temps réel ni de verrouillage (voir plus haut).
