# Contrôles d'intégrité avancés et protection active

Version 1.6.0. Ces contrôles sont faits par l'**agent natif** (Linux et Windows) et évalués par le serveur. Chaque constat ajoute au score de risque une part explicable, une sévérité minimale et les techniques MITRE ATT&CK correspondantes. Il apparaît dans le panneau **« Contrôles d'intégrité avancés »** de l'événement : constats, attributs avant/après, origine du fichier, preuves de rançongiciel.

---

## 1. Ce que l'agent enregistre pour chaque fichier

| | Linux | Windows |
|---|---|---|
| Contenu | SHA-256, taille, **entropie** (1er Mio), type d'exécutable (ELF, PE, Mach-O, script) | idem |
| Droits | mode (dont SUID/SGID/sticky), uid/gid, **ACL POSIX** | **propriétaire (SID)**, **DACL complète (SDDL)**, attributs lecture seule/caché/système |
| Attributs | **attribut immuable / ajout seul** (chattr), **attributs étendus** (empreinte de chaque valeur), **étiquette SELinux/SMACK**, **capacités** (getcap) | **flux de données alternatifs** (nom, taille, contenu exécutable) |
| Liens | **cible des liens symboliques**, **nombre de liens physiques** | cible des liens et points d'analyse, liens physiques |
| Dates | modification, **changement d'inode** | modification, **création**, **changement NTFS** |

Le temps réel couvre le contenu, les droits, le propriétaire, les ACL, les attributs étendus, les capacités, les flux alternatifs et les liens symboliques. Deux changements ne sont pas notifiés par le noyau Linux à un répertoire surveillé : la pose ou le retrait de l'**attribut immuable** et la création d'un **lien physique**. Ils sont constatés par l'analyse d'intégrité. Pour les fichiers verrouillés, le verrou est contrôlé **chaque minute**.

L'analyse de rattrapage compare aussi la date de changement : une modification d'ACL, d'attribut étendu ou de capacité faite agent arrêté est retrouvée.

Les états enregistrés par un agent antérieur à 1.6 sont complétés sans fausse alerte, au premier passage.

## 2. Constats

| Code | Situation | Sévérité minimale | MITRE |
|---|---|---|---|
| `setuid` / `setgid` | programme SUID/SGID créé ou bit ajouté | critique / haute | T1548.001 |
| `world_writable` | fichier modifiable par tous (mode o+w, ou écriture accordée à Tout le monde / Utilisateurs / Utilisateurs authentifiés / Anonyme) | haute | T1222 |
| `exec_dropped` | exécutable déposé dans un emplacement surveillé | haute | T1105 |
| `acl_changed`, `owner_changed` | ACL ou propriétaire modifiés | moyenne / haute | T1222 |
| `ads_added`, `ads_executable` | flux alternatif ajouté ; **exécutable caché dans un flux** | moyenne / critique | T1564.004 |
| `caps_added` | capacités du noyau accordées (critique pour cap_sys_admin, cap_setuid, cap_dac_override, cap_sys_ptrace, cap_bpf…) | haute | T1548 |
| `label_changed` | étiquette SELinux changée | haute | T1562.001 |
| `xattr_changed` | attributs étendus modifiés | faible | — |
| `immutable_removed` / `immutable_added` | attribut immuable retiré / posé (un logiciel malveillant le pose pour empêcher sa suppression) | haute / moyenne | T1222.002 |
| `symlink_retarget`, `symlink_replaced` | lien redirigé ; **fichier remplacé par un lien** | haute / critique | T1574 |
| `hardlink_added` | lien physique supplémentaire (ex. `/etc/shadow` exposé sous un autre nom) | haute | T1003.008 |
| `timestomp` | date de modification reculée, ou contenu changé sans changement de date | haute | T1070.006 |
| `entropy_jump` | contenu devenu aléatoire : chiffrement probable | haute | T1486 |
| `ransom_extension`, `ransom_note` | extension de rançongiciel (≈ 90 familles), note de rançon | haute | T1486 |
| `package_mismatch` | fichier d'un paquet dpkg/rpm différent du fichier livré (critique si exécutable) | haute | T1554 |
| `config_modified` | configuration d'un paquet modifiée localement (information) | — | — |
| `unowned_binary` | exécutable hors de tout paquet | moyenne | T1105 |
| `unsigned_binary`, `signature_invalid`, `signature_untrusted` | exécutable Windows non signé ; **signature invalide (fichier modifié après signature)** ; signataire non approuvé | haute / critique / haute | T1036, T1553.002 |
| `decoy_touched` | fichier leurre modifié | critique | T1486, T1083 |
| `ransomware` | comportement de rançongiciel (voir §4) | critique | T1486, T1490 |
| `write_blocked`, `lock_removed`, `lock_bypassed`, `restored` | protection active (voir §5) | haute / critique | T1565.001 |

**Légitimité établie.** Un fichier identique au fichier livré par son paquet, ou un exécutable signé par Microsoft, voit ses constats SUID, exécutable déposé et capacités **ramenés à faible**. Le score baisse aussi (-35 pour un paquet, -25 pour une signature Microsoft) : c'est une mise à jour, pas une altération.

**Changements approuvés.** Un changement approuvé ne masque jamais : un rançongiciel, un leurre touché, un exécutable caché dans un flux, une signature invalide, un horodatage falsifié, une note de rançon, un verrou retiré ou contourné.

## 3. Origine des fichiers

- **Debian/Ubuntu** : la base dpkg est lue directement (`info/*.md5sums`, et `status` pour les fichiers de configuration), sans lancer de commande. Les deux emplacements usrmerge (`/bin` et `/usr/bin`) sont pris en compte.
- **RHEL, Rocky, Alma, Oracle Linux, SUSE** : `rpm -V`, une fois par paquet et par minute au plus.
- **Windows** : Authenticode par WinVerifyTrust, **sans accès réseau**. La signature intégrée est vérifiée d'abord, puis les **catalogues Windows** (cas de la plupart des fichiers système). Le nom du signataire est relevé.
- Désactivable par groupe (**Paramètres → Agents → Vérifier l'origine des fichiers**). Désactiver passe par les quatre yeux.

## 4. Rançongiciel

L'agent suit le comportement **de chaque programme** sur une fenêtre glissante de 60 secondes. L'alerte unique et consolidée se déclenche :
- dès qu'un **fichier leurre** est modifié ;
- quand au moins 20 fichiers sont changés et qu'au moins 10 d'entre eux voient leur contenu devenir aléatoire ;
- quand au moins 10 fichiers sont renommés avec une extension de rançongiciel ;
- quand des notes de rançon apparaissent dans au moins 3 répertoires ;
- quand au moins 50 fichiers sont changés, avec au moins 25 renommages ou suppressions et au moins 5 contenus devenus aléatoires.

L'alerte donne : le déclencheur, les compteurs, un échantillon des fichiers, le programme, le compte et la session.

**Réponse automatique** (par groupe) :
- **alerter** (par défaut) ;
- **suspendre le programme** (SIGSTOP, NtSuspendProcess) : il peut être repris ou analysé ;
- **l'arrêter**.

Les processus essentiels du système ne sont jamais touchés (systemd, sshd, lsass, csrss, services, svchost, winlogon, explorer, l'agent…).

**Fichiers leurres.** Ils sont placés dans les répertoires choisis : un tableur plausible, caché, unique par répertoire et par hôte. Personne n'a de raison légitime d'y toucher. Ils sont recréés s'ils disparaissent, et retirés quand le répertoire n'est plus listé ou à la désinstallation.

## 5. Protection active : verrouillage et restauration

**Paramètres → Agents → Fichiers verrouillés** : chemins ou motifs glob, dans le périmètre surveillé, 16 Mo maximum par fichier.

| | Linux | Windows |
|---|---|---|
| Verrou | **attribut immuable** : aucune écriture, aucun renommage ni suppression, root compris, tant que l'attribut n'est pas retiré | **entrée « refuser »** placée en tête de la DACL pour Tout le monde (écriture, ajout, attributs, suppression), SYSTEM et administrateurs compris |
| Tentative bloquée | refus par le noyau (non journalisé) | **événement 4656 en échec** : la tentative remonte comme « Écriture bloquée », avec le programme, le compte, la session et l'origine |
| Verrou retiré | constat `immutable_removed` / `lock_removed`, **verrou remis** | constat `lock_removed`, **verrou remis** |
| Contournement | contenu de référence **restauré** depuis le coffre, verrou remis | idem |

- **Coffre local** : une copie de référence de chaque fichier verrouillé, **chiffrée et authentifiée** (AES-256-GCM, clé dérivée de la clé de l'agent). Un coffre altéré est refusé.
- **Maintenance** : une suspension planifiée (politique signée) lève les verrous pour les correctifs. À la fin de la fenêtre, le nouveau contenu devient la référence.
- **Désinstallation** : les verrous et les leurres sont toujours retirés, par `sentinel-fim-agent release` (appelé par le désinstalleur Windows, le MSI, les paquets deb/rpm et la commande `uninstall`). Un fichier ne reste jamais verrouillé sans agent.
- Retirer un verrou, désactiver la restauration, réduire la réponse au rançongiciel ou retirer des leurres passe par les **quatre yeux**.

**Limites.**
- Un administrateur peut toujours retirer le verrou. C'est détecté, annulé et signalé, mais ce n'est pas impossible.
- Sous Windows, le droit « supprimer les sous-dossiers et fichiers » sur le répertoire parent permet encore la suppression. Le fichier est alors restauré.
- Pour un blocage sélectif par programme, en temps réel et dans le noyau, il faut l'édition eBPF sous Linux. Sous Windows, il faudrait un pilote minifiltre signé, non fourni.

## 6. Inventaire des répertoires sensibles

**Profils → Inventaire des répertoires sensibles**, une ligne par répertoire : `répertoire | noms autorisés (glob) | fichiers requis`.
- Tout fichier créé ou déplacé dans le répertoire sans être autorisé : **« Fichier inattendu »** (+25, sévérité haute, T1543/T1053).
- Un fichier requis supprimé ou déplacé : **« Fichier requis absent »** (+30, haute).
- **Inventaire complet** de chaque hôte une fois par jour, et à la demande (**Parc → hôte → Agent → Contrôler l'inventaire des répertoires**). Les fichiers présents mais non autorisés, et les fichiers requis manquants, deviennent des événements.
- Profils fournis : `/etc/sudoers.d` (Linux) et le dossier **Démarrage** de tous les utilisateurs (Windows, seul `desktop.ini` autorisé). Ajoutez-y vos fichiers approuvés.
- Élargir une liste blanche ou retirer un inventaire passe par les quatre yeux.

## 7. Surveillance des lectures (vol de secrets)

L'intégrité voit les modifications ; le vol d'un secret est une **lecture**. La politique d'agent liste les fichiers sensibles dont toute lecture est signalée, avec le programme, le compte et la session :
- empreintes de mots de passe ;
- clés privées SSH, TLS ou PFX ;
- exports de données de carte ;
- fichiers de configuration contenant des secrets.

**Linux.**
- `fanotify`, une marque par fichier, permission `FAN_ACCESS_PERM` : le lecteur attend la réponse de l'agent. Même un programme bref (`cat`, un script) est décrit pendant qu'il existe encore.
- La réponse est toujours « autoriser ». Elle part dès la description, avant le calcul de l'empreinte du programme.
- Si l'agent s'arrête, le noyau laisse passer les lectures en attente.

**Windows.** Entrée d'audit `ReadData` posée sur chaque fichier, puis événements 4663. Elle est retirée quand le fichier sort de la liste et lors de la restauration de l'audit (commande `restore_audit` ou désinstallation).

**Lecteurs légitimes.**
- Les programmes de la liste « lecteurs légitimes » ne sont pas signalés (`unix_chkpwd`, `sshd`, `login`, `sudo`, `lsass.exe`…).
- Une lecture par un autre programme est signalée au plus une fois toutes les 10 minutes par fichier et par programme.

**Analyse.** L'événement « Lecture » est de criticité 4 et reçoit +30 points de risque (T1005). Lire `/etc/shadow` hors des lecteurs légitimes est escaladé en sévérité haute (règle intégrée, T1003.008).

**Affaiblissement.** Retirer un fichier de la liste, ou ajouter un lecteur légitime, est soumis au principe des quatre yeux.

Recette : `e2e-native` (Ubuntu 22.04 et 24.04, Windows Server 2022 et 2025). Un export de cartes et une clé PFX sont lus par un programme non autorisé ; la lecture doit être signalée avec le programme lecteur.

## 8. Recette

`e2e-integrity` (GitHub Actions) provoque chaque situation sur des hôtes réels, avec l'agent installé par la commande de la console.

**Ubuntu 24.04 :**
- écriture refusée sur le fichier verrouillé ;
- verrou retiré puis fichier modifié : constat, restauration, verrou remis ;
- SUID, capacités, fichier modifiable par tous ;
- fichier inattendu et fichier requis absent ;
- attribut immuable, attributs étendus ;
- lien symbolique redirigé, lien physique vers `/etc/shadow` ;
- horodatage falsifié ;
- binaire différent de son paquet dpkg ;
- fichier leurre ;
- rançongiciel simulé (chiffrement, renommage `.lockbit`, notes), **suspendu** par l'agent ;
- inventaire à la demande ;
- libération des verrous et des leurres.

**Windows Server 2022 et 2025 :**
- écriture refusée et **tentative bloquée attribuée** ;
- restauration après retrait du verrou ;
- exécutable caché dans un flux alternatif ;
- ACL élargie à Tout le monde, propriétaire changé ;
- horodatage falsifié ;
- exécutable non signé dans le Démarrage, avec l'inventaire ;
- signature Microsoft reconnue par catalogue ;
- leurre ;
- rançongiciel simulé **suspendu** ;
- désinstallation propre.

Les tests unitaires couvrent en plus le décodage des capacités et des ACL POSIX, l'entropie, les ACL Windows (SDDL), le coffre et sa falsification, la maintenance, le détecteur de rançongiciel (sans faux positif sur une mise à jour de paquets), les inventaires et la notation serveur.
