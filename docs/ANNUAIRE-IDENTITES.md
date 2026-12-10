# Annuaires d'entreprise et identification des utilisateurs

SENTINEL-AGENTIC-FIM s'appuie sur l'annuaire de la banque à deux endroits :

1. **la connexion à la console** : les analystes, auditeurs et administrateurs se connectent avec leur compte Active Directory ou LDAP ;
2. **l'identification de l'auteur de chaque changement** : sur chaque machine surveillée, l'agent natif reconnaît le compte (local, domaine, annuaire, Entra ID, service, système), la session et son origine. Le serveur complète avec ce que l'annuaire sait de ce compte.

---

## 1. Connexion à la console par Active Directory, LDAP ou LDAPS

### Configuration

**Configuration → Annuaire AD / LDAP.**

| Champ | Active Directory | OpenLDAP / 389-DS / FreeIPA |
|---|---|---|
| Type | `Active Directory` | `LDAP` |
| URL(s) | `ldaps://dc01.corp.banque.local ldaps://dc02.corp.banque.local` | `ldaps://ldap.banque.local` |
| StartTLS | pour `ldap://…:389` | pour `ldap://…:389` |
| Autorité de certification | AC de l'entreprise (PEM) ; vide = magasin du système | idem |
| Nom TLS attendu | si différent de l'URL (adresse IP, alias DNS) | idem |
| Compte de service | `CN=svc-fim,OU=Services,DC=corp,DC=banque,DC=local` (lecture seule) | `cn=svc-fim,ou=services,dc=banque,dc=local` |
| Base de recherche | `DC=corp,DC=banque,DC=local` | `dc=banque,dc=local` |
| Filtre utilisateur | par défaut : `sAMAccountName` ou `userPrincipalName` | par défaut : `uid` ou `mail` |
| Groupes | `memberOf` et **groupes imbriqués** (règle `LDAP_MATCHING_RULE_IN_CHAIN`) | filtre `member`, `uniqueMember` ou `memberUid` |
| Correspondance | `FIM-Admins=admin`, `FIM-Analystes=analyst`, `FIM-Auditeurs=auditor` (nom du groupe ou DN complet) | idem |
| Rôle par défaut | vide = **refuser** les comptes sans groupe autorisé (recommandé) | idem |

Le bouton **Tester** déroule chaque étape avec un compte réel : connexion chiffrée, compte de service, recherche, état du compte, groupes, rôle obtenu, vérification du mot de passe.

### Sécurité

- **Pas de mot de passe en clair sur le réseau** : `ldaps://` ou StartTLS. Une URL `ldap://` sans StartTLS est refusée. L'option « LDAP sans chiffrement » existe pour un laboratoire ; l'activer demande l'accord d'un second administrateur (quatre yeux).
- Certificat du contrôleur **toujours vérifié** (nom et chaîne), TLS 1.2 minimum. Plusieurs URL : bascule automatique sur le contrôleur suivant.
- Filtres LDAP construits avec échappement (RFC 4515) : aucune injection possible par l'identifiant saisi. Un mot de passe vide est refusé avant tout échange (pas de « bind anonyme » accepté par erreur).
- Mot de passe du compte de service **chiffré au repos** (AES-256-GCM), jamais renvoyé par l'API.
- Toute modification qui élargit l'accès (activation, correspondance des groupes, périmètre, rôle par défaut) passe par les **quatre yeux**.

### Cycle de vie des comptes

- **Première connexion** : le compte est créé dans la console avec le rôle déduit de ses groupes (journalisé `user.provisioned`). À chaque connexion suivante, le rôle est recalculé (`user.role.synced`).
- **Révocation** : toutes les 10 minutes, la console revérifie les comptes de l'annuaire qui ont une session ouverte. Un compte **désactivé, verrouillé, expiré, supprimé ou retiré de ses groupes** perd ses sessions immédiatement.
- Refus explicites, issus des codes Active Directory : mot de passe incorrect, compte désactivé, verrouillé, expiré, mot de passe expiré ou à changer, connexion hors des heures autorisées ou depuis un poste non autorisé.
- La MFA TOTP de la console s'ajoute si elle est exigée. Un **compte local de secours** (administrateur d'urgence) reste utilisable si l'annuaire est indisponible ; les comptes de l'annuaire sont alors refusés avec le code HTTP 503 (jamais avec un mot de passe local).
- Si le SSO OIDC est **imposé**, la connexion par l'annuaire est refusée : un seul chemin d'authentification.

---

## 2. Identification précise de l'auteur d'un changement

Chaque événement de l'agent natif porte un bloc `identity` :

| Champ | Exemple | Signification |
|---|---|---|
| `account` | `CORP\j.martin`, `root`, `dave` | compte effectif qui a écrit |
| `id` | `S-1-5-21-…-1105`, `0`, `20001` | SID Windows ou UID Linux |
| `kind` | `local`, `domain`, `directory`, `entra`, `service`, `system`, `unknown` | nature du compte |
| `domain`, `upn` | `corp.banque.local`, `j.martin@corp.banque.local` | domaine et UPN |
| `human`, `human_kind` | `dave` / `directory` | **personne réelle** derrière une élévation |
| `elevation` | `sudo`, `su`, `pkexec`, `doas`, `run0` | mode d'élévation |
| `logon` | `console`, `graphical`, `ssh`, `rdp`, `network`, `service`, `batch`, `cron`, `runas`, `cached` | type de session |
| `session` | `0x3e7a1f`, `12` | identifiant de session (LUID Windows, session logind) |
| `remote`, `remote_host` | `10.20.30.40`, `PC-COMPTA-12` | **origine** d'une session distante |
| `auth`, `logon_server` | `Kerberos` / `NTLM`, `DC01` | authentification et contrôleur de domaine |
| `logon_time` | | ouverture de la session |
| `tty`, `service` | `pts/2`, `nginx.service` | terminal ou unité systemd |

### Windows

- **Compte** : SID, nom et domaine du sujet de l'événement d'audit NTFS 4663. Classement par SID : `S-1-5-18` système, `S-1-5-19/20` et `S-1-5-80-…` (NT SERVICE) service, `S-1-12-1-…` Entra ID, `S-1-5-21-…` local (domaine = nom de la machine) ou domaine.
- **Session** : `LsaGetLogonSessionData` sur l'identifiant de session de l'événement : type d'ouverture, protocole, contrôleur, domaine DNS, UPN, heure.
- **Origine** : l'événement 4624 de la même session dans le journal Sécurité (adresse IP, nom du poste, protocole), puis, pour le Bureau à distance, l'adresse du client RDP (WTS).
- Résultats mis en cache par session : coût négligeable même sous forte charge.

### Linux

- **Compte** : `/etc/passwd`, puis la résolution du système (`getent`) pour les comptes d'annuaire : **SSSD** (AD ou LDAP), **winbind** (Samba), **nslcd**. Le domaine provient de la configuration (`sssd.conf`, `smb.conf`). Les comptes sous `UID_MIN` (`login.defs`) sont des comptes de service.
- **Session** : session `systemd-logind` du processus (service PAM `sshd`, `login`, `gdm`, `xrdp`, `cron`…), terminal, adresse distante ; sinon unité systemd, ou `SSH_CONNECTION` de l'environnement.
- **Personne réelle** : le compte qui s'est authentifié auprès du `sudo` le plus proche (`SUDO_USER`/`SUDO_UID`), sinon l'UID de connexion d'audit (`loginuid`), avec la chaîne d'élévation (`sudo`, `su`, `pkexec`, `doas`, `run0`).

### Enrichissement par l'annuaire (serveur)

Si **« Enrichir les événements »** est activé, le serveur interroge l'annuaire pour l'auteur (ou la personne réelle derrière `sudo`) lorsque c'est un compte de domaine ou d'annuaire **servi par cet annuaire** (champ « Domaines servis » : `CORP corp.banque.local`). Résultats en cache 15 minutes, requêtes hors du verrou d'ingestion.

Facteurs de risque ajoutés au score explicable :

| Situation | Effet |
|---|---|
| Compte **désactivé, verrouillé ou expiré** dans l'annuaire, mais actif sur l'hôte | +30, sévérité au moins « haute », MITRE T1078.002 |
| Compte de domaine **introuvable** dans l'annuaire | +10 |
| **Compte de service** utilisé en session interactive (console, RDP, SSH) | +15, MITRE T1078 |
| Modification par une **session réseau** (partage SMB, WinRM) avec son origine | +10 |
| Session SSH ou RDP sur un fichier critique | +5, origine indiquée |
| Compte inconnu de l'hôte et de ses annuaires | +10 |
| Membre de **groupes privilégiés** (Domain Admins, Enterprise Admins, Administrators…) | signalé dans l'explication |

Dans la console, le panneau **Identité de l'auteur** de chaque événement présente tout cela, et les listes affichent « personne réelle → compte · type de session · origine ».

---

## 3. Recette

`e2e-directory` (GitHub Actions), à chaque version, contre des **annuaires réels** :

- **OpenLDAP** (slapd) : LDAPS, StartTLS, refus de `ldap://` sans StartTLS ; connexion d'un auditeur ; mauvais mot de passe, compte sans groupe autorisé et tentative d'injection de filtre refusés. L'hôte est rattaché à l'annuaire par **SSSD** et l'agent natif est installé : un compte de l'annuaire modifie un fichier via `sudo`, l'événement indique `root` comme compte effectif, **la personne réelle (compte d'annuaire)** et l'élévation `sudo`, et porte la fiche de l'annuaire (groupes).
- **Samba AD DC** (contrôleur de domaine Active Directory) : LDAPS et StartTLS, **groupe imbriqué** (`SOC Niveau 1` ⊂ `FIM-Analystes`), formes `compte`, `DOMAINE\compte` et UPN, administrateur du domaine, compte désactivé, mauvais mot de passe, compte désactivé après coup.
- `e2e-native` (Windows Server 2022 et 2025) vérifie l'identité Windows : SID, compte, nature, type de session et identifiant de session.

Les tests unitaires (`go test ./...`) couvrent en plus un annuaire simulé complet (BER, filtres, imbrication, codes AD 525/52e/530/531/532/533/701/773/775), la révocation des sessions, l'enrichissement et le classement des comptes Windows.
