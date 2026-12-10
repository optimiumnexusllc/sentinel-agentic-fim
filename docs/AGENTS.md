# Agents SENTINEL-AGENTIC-FIM

La surveillance d'intégrité des fichiers d'un serveur ou d'un poste exige un composant installé sur la machine : c'est lui qui voit les écritures, calcule les empreintes et vérifie l'état réel du disque. Seules les **pages de paiement** sont surveillées sans agent (client synthétique et navigateurs des clients).

Deux éditions d'agent sont fournies. Elles parlent le même protocole et sont gérées de la même façon par la console.

| | **Agent natif SENTINEL** (édition par défaut) | Édition osquery + Tetragon |
|---|---|---|
| Code | 100 % Optimium Nexus, Go, bibliothèque standard uniquement | osquery 5.25 et Tetragon 1.8 renommés (Apache-2.0, GPL-2.0 pour le BPF) |
| Plateformes | Linux amd64 et arm64, Windows x64 | Linux amd64, Windows x64 |
| Taille | un binaire de 6 à 7 Mo | environ 60 Mo (Linux) |
| Détection temps réel | inotify (Linux), ReadDirectoryChangesW (Windows) | inotify / audit, journal USN NTFS |
| Attribution du processus | **fanotify** (Linux 4.20+) : exécutable, PID, parent, ligne de commande, compte et compte humain derrière `sudo` (loginuid) | audit, ou eBPF via Tetragon |
| Blocage des écritures | non | oui (eBPF, si le noyau le permet) |
| État d'intégrité persistant | oui : empreinte précédente jointe à chaque événement | non |
| Changements faits agent arrêté | **détectés au redémarrage** | seulement au prochain contrôle de dérive |
| Analyse de rattrapage | horaire, débit plafonné (40 Mo/s par défaut) | non |
| Registre Windows | oui (clés Run, Winlogon, LSA, IFEO…) | oui |
| Références, dérive, capture de contenu, investigation | oui | oui |
| Requêtes SQL libres | sous-ensemble (tables file, hash, processes, logged_in_users, listening_ports, last, registry, users, system_info…) ; toute autre table est refusée explicitement | complètes |
| Tampon disque si le serveur est injoignable | oui | oui |

Recommandation : agent natif partout ; édition osquery + Tetragon sur les serveurs Linux où le **blocage** temps réel est exigé.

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

**Signature (obligatoire avant la production bancaire)** : `SAF_SIGN_PFX` / `SAF_SIGN_PASS` signent l'exécutable et le MSI Windows (Authenticode, osslsigncode) ; signer les paquets rpm/deb avec la clé GPG de l'éditeur. Les binaires livrés dans ce dépôt ne sont pas signés.

## Installation

Commande affichée dans **Console → Déploiement** (secret du groupe, empreinte de l'autorité et épinglage TLS inclus) :

- Linux : `curl … | sudo SAF_SECRET=… SAF_CA_SHA256=… bash` — installe l'agent natif, écrit `/etc/sentinel-fim/agent.json`, active `sentinel-fim-agent.service`, puis lance le **contrôle de recette** de l'agent. `SAF_EDITION=osquery` installe l'autre édition.
- Windows : commande PowerShell (5.1 ou 7) — installe dans `C:\Program Files\SENTINEL-FIM`, configuration et état dans `C:\ProgramData\SENTINEL-FIM` (ACL SYSTEM + Administrateurs, par SID), service automatique avec redémarrage sur échec, contrôle de recette.
- MSI (déploiement de masse Windows) : `msiexec /i sentinel-fim-agent-<ver>-x64.msi /qn`, puis déposer `agent.json`, `ca.pem` et `enroll_secret` dans `%ProgramData%\SENTINEL-FIM` (GPO « Fichiers » ou script Intune) et démarrer le service.
- Paquets deb/rpm : installer, puis `sudo /opt/sentinel-fim/sbin/sentinel-fim-configure --server fim.banque.local:8443` (après dépôt de `ca.pem` et `enroll_secret` dans `/etc/sentinel-fim`). Pour Ansible : ces trois étapes, idempotentes.

## Exploitation

```
sentinel-fim-agent selftest   contrôle de recette (secret, TLS épinglé, enrôlement, périmètre, capacités)
sentinel-fim-agent scan       une analyse d'intégrité complète, puis sortie
sentinel-fim-agent run        premier plan (systemd)
sentinel-fim-agent service    point d'entrée du service Windows
sentinel-fim-agent version
```

Configuration (`agent.json`) : `server`, `ca_file`, `secret_file`, `data_dir`, `log_file`, `hash_max_mb` (256), `scan_mbps` (40), `scan_minutes` (sinon valeur du serveur, 60), `proxy`.

Données locales : `node_key` (identité auprès du serveur, 0600), `state.json` (état d'intégrité), `spool.jsonl` (événements en attente), `registry.json` (Windows).

Impact : priorité CPU et E/S basses, plafond CPU 25 % et mémoire 512 Mo (systemd), hachage à débit plafonné, aucune modification d'horodatage d'accès (O_NOATIME). Sous Linux, l'installeur porte `fs.inotify.max_user_watches` à 262 144.

## Limites connues

- Windows : pas d'attribution du processus auteur (il faudrait ETW ou un pilote) ; l'agent signale qui a pu écrire via les vérifications de sessions et de processus.
- Linux : un processus très bref (redirection de shell) peut se terminer avant d'être identifié ; l'agent rapporte alors son nom et son **parent**. Les suppressions ne sont pas attribuées. Pour une attribution exhaustive, utiliser l'édition eBPF.
- macOS : non couvert par l'agent natif (édition osquery disponible).
