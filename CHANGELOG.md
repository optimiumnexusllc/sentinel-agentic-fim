# Journal des versions

Toutes les versions de SENTINEL-AGENTIC-FIM. Chaque version est validée par les recettes de bout en bout (voir [README](README.md#validé-en-conditions-réelles)). Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ; numérotation [SemVer](https://semver.org/lang/fr/).

## [Non publié]

### Corrigé
- Console, Journal d'audit, « Vérifier » les sceaux sur une installation neuve (aucun jour encore scellé) : erreur JavaScript au lieu du message « aucun segment complet ». Le serveur renvoie une liste vide, la console la tolère.

## [1.9.0] — 2026-12-23 · Cluster haute disponibilité, Cyber Resilience Act et signature des livraisons

### Ajouté
- **Cluster haute disponibilité, actif / actif ou actif / passif** ([HAUTE-DISPONIBILITE.md](docs/HAUTE-DISPONIBILITE.md)) :
  - trois votants ou plus (serveurs et arbitres sans données) ; meneur élu à la majorité, pré-vote, vote écrit sur disque avant d'être donné, candidat refusé si ses données sont moins récentes ;
  - bascule automatique en quelques secondes (ou manuelle, `--failover manual`) ; bail du meneur et fidélité des votants : deux meneurs ne servent jamais en même temps ; un meneur sans majorité cesse de servir et redémarre en suiveur ;
  - actif / actif : chaque serveur sert agents et console, relaie l'écriture au meneur (TLS épinglé, adresse du client signée) et sert les paquets d'agents depuis sa copie ; actif / passif : les suiveurs renvoient vers le meneur ;
  - arrêt ordonné du meneur (arrêt du service, mise à jour, `cluster stepdown`) sans perte : il attend qu'un suiveur ait copié ses écritures ; un enrôlement d'agent n'est acquitté qu'une fois copié ;
  - copie continue toutes les 2 s (empreintes d'en-tête mises en cache) ; un ancien meneur consigne le nombre exact d'écritures non copiées (`cluster-divergence.log`) ; journaux coupés en cours de copie réparés avant l'ouverture ;
  - échanges entre nœuds authentifiés HMAC-SHA-256 dans les deux sens, horodatés, à usage unique ; configuration comparée par empreinte ;
  - `sentinel-fim-server-setup cluster init | join | witness | status | promote | stepdown | leave` ; les données d'un serveur installé seul sont mises de côté, jamais effacées ;
  - deux clés dérivées du secret : messages et copie des données ; un arbitre ne reçoit que celle des messages et ne peut pas lire les données ;
  - avant de prolonger une copie par sa fin, le suiveur vérifie qu'elle est le début du fichier du meneur (sinon copie complète) ;
  - console : **Paramètres → Haute disponibilité** (meneur, mandat, votants, retard de copie, bail) ;
  - recette `e2e-cluster` sur trois machines réelles avec un agent.
- **Signature des livraisons** ([procédure](docs/SIGNATURE-LIVRAISONS.md)), chacune activée dès que ses moyens sont fournis à GitHub :
  - Windows : Authenticode de l'agent `.exe` et du `.msi` par Azure Artifact Signing (clé dans un HSM FIPS 140-2 niveau 3 de Microsoft, identité fédérée OIDC, aucun secret stocké) ; certificat PKCS#12 accepté pour l'existant. Le binaire est signé avant d'être mis dans le MSI, le zip et le paquet serveur ;
  - Linux : paquets rpm et deb signés GPG (`rpm -K`, `debsig-verify`) ; empreintes `SHA256SUMS.asc` et clé publique `sentinel-fim-release-key.asc` jointes à la publication ;
  - macOS : agents signés Developer ID, exécution renforcée, notarisés par Apple (`codesign`, `notarytool`) sur un exécuteur macOS, aux étiquettes `v*` ;
  - `SAF_SIGN_REQUIRED=1` (variable du dépôt) : une publication dont un livrable n'est pas signé échoue au lieu de partir ; les notes de publication disent ce qui a été signé.
- **Cyber Resilience Act (règlement (UE) 2024/2847)** ([analyse d'écart et position](docs/CRA.md)). Produit important de classe II (HIDS/HIPS). Écarts de l'annexe I corrigés dans le produit :
  - période de support jusqu'en décembre 2031, affichée dans la console ; un revendeur peut la prolonger, jamais la raccourcir ;
  - informations destinées à l'utilisateur (annexe II) sous `/api/product/lifecycle` ;
  - `/.well-known/security.txt` (RFC 9116) et politique de divulgation coordonnée sous `/security/policy` : délais, coordination CSIRT, signalement de l'art. 14, sphère de sécurité ;
  - avis de sécurité CSAF 2.0 (`/security/advisories/`, métadonnées de fournisseur). Premier avis : SAF-2026-001 ;
  - nomenclature logicielle CycloneDX 1.5 de tous les binaires livrés, publiée, signée et attestée avec chaque version. Celle du serveur en marche est servie aux utilisateurs authentifiés sous `/api/product/sbom` ;
  - mises à jour d'agents « correctifs de sécurité uniquement », refusées hors de la ligne x.y ;
  - mise hors service sécurisée ([procédure](docs/MISE-HORS-SERVICE.md)) : `sentinel-fim-server -decommission` et `sentinel-fim-agent uninstall -purge` écrasent les secrets, puis effacent toutes les données ;
  - nouveaux champs de charte : `security_contact`, `support_end`, `eu_contact`, `docs_url`, `doc_url`.
- **Dossier CSPN** ([cible de sécurité](docs/cspn/CIBLE-DE-SECURITE.md)) : périmètre, hypothèses, biens, menaces et fonctions de sécurité, avec leurs preuves de test. Évaluation par un CESTI agréé à engager par l'éditeur.
- **Chaîne de signature des livraisons** ([détails](docs/SIGNATURE-LIVRAISONS.md)) : `SHA256SUMS` est signé par Sigstore sans clé, avec l'identité du workflow et une inscription au journal Rekor. Chaque paquet porte une attestation de provenance SLSA. Les MSI et EXE reçoivent une signature Authenticode quand le certificat est fourni.
- **Mandants (MSSP)** ([détails](docs/MANDANTS.md)) : un compte limité à des groupes d'hôtes ne voit que leurs alertes, événements et hôtes. Toute autre fonction lui est refusée par défaut, et un objet d'un autre mandant répond 404. Un test vérifie chaque route de l'API.
- **Tenue en charge à 10 000 agents** ([détails](docs/PERFORMANCE.md)) : générateur `sentinel-fim-load` et recette `perf`. Le moteur est 7 fois plus rapide grâce aux index d'événements, d'alertes, de requêtes et de captures, aux références groupées et à un journal allégé. Mesure de référence : 0 erreur, p99 de 1,09 s.
- **Analyses de sécurité en intégration continue** : govulncheck, staticcheck, OWASP ZAP (analyse de base de la console).
- **Attestation TPM 2.0 et IMA** ([détails](docs/ATTESTATION.md)) : citation des registres de démarrage et IMA avec un nonce du serveur, signée par une clé d'attestation épinglée. Le journal IMA est rejoué sur le PCR 10. Alertes : citation invalide, journal altéré, programme malveillant exécuté, clé changée, chaîne de démarrage modifiée. Vérification en bibliothèque standard, testée contre swtpm.
- **Serveur MCP** ([détails](docs/MCP.md)) : un assistant IA interroge la plateforme par le Model Context Protocol (événements, alertes, hôtes, historiques, campagnes, intégrité de l'archive ; notes d'alerte avec le rôle analyste). Jetons révocables stockés en empreinte, appels audités, pont stdio `sentinel-fim-mcp` avec épinglage de l'autorité.
- **Réduction du bruit apprise** ([détails](docs/BRUIT.md)) : les changements récurrents et bénins (même chemin normalisé, même programme, même action) sont appris puis proposés. Après approbation d'un analyste, avec le principe des quatre yeux, ils abaissent le risque de 20 points ; jamais pour un interpréteur, une suppression critique, une empreinte malveillante ou un constat élevé. Un incident confirmé retire l'habitude.
- **Retour arrière universel** ([détails](docs/RETOUR-ARRIERE.md)) : depuis un événement, la version précédente est restaurée (fichier modifié ou supprimé), ou le fichier créé est mis en quarantaine.
  - Le contenu est une copie exacte, scellée, transmise dans la politique signée avec son empreinte.
  - L'agent n'écrase jamais un changement plus récent et refuse tout chemin hors profil.
  - Principe des quatre yeux quand il est actif.
  - Linux, Windows, macOS ; l'agent Linux reçoit CAP_CHOWN pour conserver le propriétaire.
- **Campagnes de changement** ([détails](docs/CAMPAGNES.md)) : un même contenu sur plusieurs hôtes est regroupé et jugé dans son ensemble. Une copie sans justification à côté d'une copie justifiée relève probablement du même déploiement, hors périmètre ; un contenu inexpliqué sur trois hôtes en moins d'une heure est une propagation latérale (T1570, au moins haute). Événements consultables par empreinte.
- **Provenance logicielle** ([détails](docs/PROVENANCE.md)) :
  - import de SBOM CycloneDX et SPDX ;
  - import de paquets Sigstore (signature d'artefact, provenance SLSA), vérifiés hors ligne : autorité Fulcio, horodatage signé Rekor, identité du pipeline ; instance publique ou privée ;
  - un contenu de provenance connue est signalé avec le pipeline, le dépôt et le commit ;
  - un binaire sans provenance est signalé dans les répertoires qui l'exigent.
- **Dérive Git** ([détails](docs/DERIVE-GIT.md)) : une branche revue d'un dépôt décrit l'état attendu d'un répertoire de serveurs. Une modification identique à Git est reconnue comme le déploiement d'un commit, avec son auteur ; toute autre est une dérive. Le contrôle de dérive liste les fichiers modifiés, absents et hors Git. Accès HTTPS par jeton ou SSH par clé de déploiement ; clone nu, crochets désactivés.
- **Preuve à long terme de l'archive** ([détails](docs/PREUVE-LONG-TERME.md)) :
  - chaque sceau quotidien est aussi signé en **SLH-DSA-SHA2-128s** (FIPS 205, post-quantique, validé contre les vecteurs NIST) ;
  - il est horodaté par une **autorité RFC 3161** (prestataire eIDAS ou autorité interne) ;
  - un export pour l'auditeur et l'outil `sentinel-fim-sealverify` permettent de vérifier hors plateforme ;
  - les signatures Ed25519 des sceaux sont désormais contrôlées à chaque vérification.
- **Agent macOS** (Apple Silicon et Intel) :
  - surveillance kqueue, attributs BSD, verrouillage `chflags` ;
  - inventaire par les outils système ;
  - démon launchd, commande d'installation dans la console, profil « macOS — socle critique » ;
  - recette sur macOS 14 (arm64) et macOS 13 (Intel).
- **AIX et Solaris** : binaires compilés à chaque intégration continue, intégrité par analyses périodiques. Non validés sur une machine réelle.
- **Kubernetes** : agent natif en DaemonSet, manifeste généré par la console.
  - Profil des nœuds : pods statiques, PKI, kubelet, runtime, CNI.
  - Règles « pod statique déposé » et « PKI modifiée ».
  - Chaque modification est attribuée au pod auteur (espace de noms, pod, conteneur, image ; containerd, CRI-O, Docker).
  - Recette `e2e-kubernetes` sur un cluster kind de deux nœuds. Voir [docs/KUBERNETES.md](docs/KUBERNETES.md).
- **Partages réseau (NAS)** : chemins sur un montage SMB/NFS (Linux) ou UNC (Windows).
  - Analyse dédiée et fréquente des racines réseau, réglable dans la politique d'agent.
  - Notification SMB en temps réel sous Windows.
  - Voir [docs/AGENTS.md](docs/AGENTS.md#partages-réseau-nas).
- **Intégrité des équipements réseau, sans agent** : Cisco IOS, NX-OS, Arista EOS, Junos, FortiOS et équipements génériques.
  - Configuration lue par SSH, lignes volatiles retirées, différence de configuration.
  - Clé d'hôte épinglée ; interception possible signalée en alerte critique.
  - Risque relevé pour les comptes, SNMP, `permit any any`, la journalisation désactivée et telnet.
  - Voir [docs/RESEAU.md](docs/RESEAU.md).
- **Surveillance des lectures de fichiers sensibles (vol de secrets).**
  - Linux : fanotify en mode permission, qui attribue même les lecteurs brefs.
  - Windows : audit `ReadData` (4663).
  - Lecteurs légitimes exclus ; criticité 4 et T1005 ; retrait soumis aux quatre yeux.
- **Console en anglais.**
  - Choix par utilisateur : menu du compte, page de connexion ou `?lang=en` ; langue du navigateur par défaut.
  - Dictionnaire de 1 566 entrées couvrant 100 % des textes de la console, les règles, les profils, les raisons du score et les analyses du système expert.
  - Réglage de la langue des réponses de l'IA.
  - Contrôle de couverture en CI (`tools/i18n/build.py --check`) ; [README en anglais](README.en.md).
- **Intégrité des bases de données** : PostgreSQL, MySQL/MariaDB, SQL Server et Oracle.
  - Tables, vues, procédures, fonctions, déclencheurs, rôles, privilèges et mots de passe (empreinte seule).
  - Différence du code d'une procédure dans la console ; risque relevé pour l'élévation de privilèges et le code qui sort de la base.
  - SQL intégré à l'agent ; mots de passe sur l'hôte uniquement ; bases locales par défaut.
  - Recette `e2e-database` sur les quatre moteurs réels. Voir [docs/BASES-DE-DONNEES.md](docs/BASES-DE-DONNEES.md).
- **Évaluation de la configuration (durcissement CIS)** : 78 contrôles Linux et 55 contrôles Windows, évalués en lecture seule par l'agent à partir de tests déclaratifs signés.
  - Score par hôte, tendance, constats et remédiations.
  - Alerte de dérive quand un contrôle conforme ne l'est plus.
  - Exceptions justifiées et datées, soumises aux quatre yeux.
  - Rapport HTML pour l'auditeur et export CSV.
  - Voir [docs/DURCISSEMENT.md](docs/DURCISSEMENT.md).
- **Haute disponibilité actif / passif** (`sentinel-fim-server-setup ha …`).
  - Le secours copie en continu tout le répertoire de données du principal : envoi des seuls ajouts, suppressions propagées.
  - Jeton de réplication et autorité épinglée.
  - Promotion en une commande ; époques contre le double principal ; l'ancien principal redevient secours.
  - Agents multi-serveurs : la liste arrive par la politique signée, et la bascule est automatique.
  - Recette `e2e-ha` sur deux serveurs réels. Voir [DEPLOIEMENT §7](docs/DEPLOIEMENT.md#7-haute-disponibilité-actif--passif).
- **Archive des événements consultable sur toute la durée de rétention.**
  - Le journal des événements cherche au-delà de la fenêtre en mémoire : période libre, texte, hôte, action.
  - Résumé par jour (volumes, hôtes, actions, mots présents) : une recherche saute les jours qui ne peuvent pas correspondre.
  - Lecture des jours en parallèle.
  - Segments scellés compressés après 7 jours (réglable), environ 10 fois plus petits. Le sceau couvre le contenu d'origine : la vérification reste identique.
  - Identifiants d'événements datés : un événement ancien est relu directement dans son segment.
  - Mesuré : 200 000 événements sur 40 jours, recherche plein texte en 30 ms avec les résumés.
- **`deploy.sh` : déploiement tout-en-un en une seule commande.**
  - Sources : git clone, publication GitHub vérifiée (SHA256SUMS) ou paquet hors ligne.
  - Go installé à part si nécessaire, empreinte vérifiée ; construction du paquet.
  - Installation complète ; import de la marque ; déploiement des agents par SSH ; mise à jour en relançant la même commande.
  - Dépôt privé par `GITHUB_TOKEN`, transmis en en-tête HTTP uniquement ; verrou ; journal `/var/log/sentinel-fim-deploy.log`.
- `make deploy ARGS="…"` ; recette `e2e-server` / `oneliner`.
- Les publications reprennent les notes de ce journal.

### Modifié
- Paquets deb compressés en xz (au lieu de zstd) : installables sur Debian 11 et signables par debsigs.
- Une réinstallation de la même version fait aussi une sauvegarde préalable.
- Service de l'agent Linux : `CAP_SETUID` et `CAP_SETGID` ajoutés pour lancer un client de base de données sous son compte local (authentification *peer*).
- Console : en-têtes d'isolation inter-origines (`Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, `Cross-Origin-Resource-Policy`) ; `guard.js` reste chargeable par les pages de paiement de la banque.
- Intégration continue : actions GitHub en version 7 (checkout, setup-go, upload-artifact) ; une exécution en attente est remplacée par le push suivant sur la même branche ; `ci` et `security` ne tournent plus en double sur `recette`.

### Corrigé
- Les exécutables Windows contenus dans le paquet serveur et dans le MSI n'étaient pas signés : la signature était appliquée après l'empaquetage. Elle l'est désormais à la construction.
- Installation de l'agent macOS : la réinstallation ou la mise à jour échouait parfois avec « Bootstrap failed: 5: Input/output error », car launchd termine l'arrêt du service de façon asynchrone. Le démarrage est désormais retenté pendant 15 s au plus. Observé en recette sur macOS 15 Intel.
- Recette `security` : rapport OWASP ZAP écrit dans un dossier accessible au conteneur ; remarques staticcheck corrigées (API dépréciées, constantes BER, littéral HTTP).
- Page Durcissement : erreur de la console quand aucune évaluation n'existe.
- **Agent Linux arm64** : fanotify refusait de démarrer (« invalid argument »). La valeur x86 de `O_LARGEFILE` (0x8000) vaut `O_DIRECTORY` sur arm64 ; l'agent utilise désormais la valeur propre à l'architecture. Rétablit l'attribution des écritures et la surveillance des lectures sur arm64.
- **Agent Windows, partages UNC** : la racine `\\serveur\partage` perdait un antislash et n'était surveillée que par l'analyse périodique ; elle est désormais surveillée en temps réel.
- Recette `e2e-native` (Windows) : la protection contre l'arrêt est levée à nouveau avant l'arrêt du service, car une levée ne vaut que pour la version de politique en cours.
- **Dérive Git** : quand le contrôle de dérive venait de signaler un fichier absent, sa création par l'agent quelques secondes plus tard était fusionnée dans cette « suppression » : un déploiement conforme à Git apparaissait comme une suppression. Une suppression et une écriture ne sont plus jamais fusionnées.
- **Dérive Git, plusieurs dépôts sur un même répertoire** : un fichier n'est plus déclaré « absent du dépôt Git de référence » tant qu'un autre dépôt du même répertoire le versionne.
- Recette `e2e-native` : le dépôt Git de test appartient à root comme le serveur (Git refuse de cloner un dépôt local d'un autre compte).
- Recette `security` : govulncheck (v1.11.0) et staticcheck (2026.1) figés sur des versions précises.
- Recette `e2e-native` : macOS 15 (Apple Silicon et Intel), car GitHub a retiré les images macOS 13 et 14 (le 2/11/2026 pour macOS 14).
- Désinstallation de l'agent : un échec de levée des verrous ou de restauration de l'audit Windows est désormais signalé, avec la commande à relancer. Il était auparavant ignoré sans message.

### Accessibilité
- **Console conforme WCAG 2.2 AA (EN 301 549)** :
  - 35 champs, listes et cases à cocher identifiés seulement par un texte indicatif reçoivent un nom accessible, traduit en anglais ;
  - les fenêtres et panneaux latéraux sont annoncés comme dialogues modaux : le focus y est placé à l'ouverture, maintenu par Tab, puis rendu au bouton d'origine à la fermeture ;
  - focus clavier visible sur tous les liens et boutons ;
  - contraste du texte secondaire relevé à 4,8:1 (thème sombre) et 5,4:1 (thème clair), au lieu de 4,1:1 et 4,2:1 ;
  - animations et transitions réduites quand le système le demande.

### Sécurité
- **Revue de sécurité des ajouts CRA et de la surface exposée** :
  - l'en-tête Host n'est plus repris dans security.txt, la politique CVD et les avis CSAF, sauf pour un nom public du serveur ou d'un profil de marque. Sans ce filtre, une réponse mise en cache aurait pu détourner les signalements de vulnérabilités vers un site tiers ;
  - la SBOM du serveur en marche (version exacte de la chaîne, révision) est réservée aux utilisateurs authentifiés ;
  - effacement des données : aucun écrasement à travers un lien symbolique, et refus d'effacer une racine ou un répertoire système (`data_dir` mal configuré) ;
  - serveur MCP : chaque résultat d'outil est signalé comme donnée non fiable (injection de consigne indirecte par un nom de fichier, une ligne de commande ou un contenu), lots limités à 20 requêtes ;
  - console : nom d'une campagne ou d'une source Git échappé dans le titre du panneau latéral (un nom de fichier observé sur un hôte injectait du HTML ; la CSP bloquait déjà l'exécution de script) ;
  - workflow de publication : actions tierces à jeton OIDC épinglées par empreinte de commit ; `.dockerignore` (ni .git ni paquets dans le contexte de construction) ;
  - échecs silencieux corrigés (revue par agents spécialisés) :
    - `uninstall -purge` refuse de commencer si la configuration est illisible ou si son `data_dir` n'est pas celui d'un agent. Il n'efface que les fichiers de l'agent : un `log_file` pointant vers `/var/log/syslog` est laissé en place et signalé. Il se termine en erreur si un élément reste sur l'hôte ;
    - la SBOM échoue si un binaire est illisible au lieu de l'omettre. AIX, hors SBOM faute d'informations de construction lisibles, est exclu par son nom ;
    - `SHA256SUMS` n'est plus écrit vide ni partiel avant signature ;
    - « correctifs de sécurité uniquement » ne fait jamais revenir un agent à un correctif plus ancien, et signale à part les agents de version inconnue ;
    - `-decommission` est refusé là où aucun verrou ne prouve l'arrêt du serveur (Windows) ;
    - une date de support mal formée bloque le démarrage ; un avis CSAF invalide est journalisé ; un résultat MCP non sérialisable devient une erreur ;
  - fuzzing en intégration continue de l'assainisseur SVG, de l'import de SBOM et des motifs de chemins (aucune anomalie en 1,6 million d'exécutions).
- **Chaîne de compilation Go 1.26.12** (au lieu de Go 1.24, qui n'est plus maintenu depuis février 2026). govulncheck relevait **40 vulnérabilités de la bibliothèque standard atteignables** depuis le code, toutes corrigées dans Go 1.26.12. Exemples : échappements XSS de `html/template`, failles TLS et X.509, dénis de service HTTP/1 et HTTP/2, connexion HTTP/2 partagée derrière un mandataire HTTPS. `go.mod` déclare la langue Go 1.26 et la chaîne `go1.26.12`. `deploy.sh` installe exactement cette version, comme l'image Docker et toutes les recettes. **Les serveurs et agents déjà déployés doivent être reconstruits** (mise à jour par `deploy.sh`, puis mise à jour des agents depuis la console).

## [1.8.0] — 2026-12-12 · Marque blanche

### Ajouté
- **Module de marque blanche** dans la console (Configuration → Marque blanche).
  - Identité, logos, police, six couleurs, thème sombre / clair / automatique, densité, arrière-plan.
  - Page de connexion : mise en page, mention légale à accepter.
  - Console : classification, bandeau, libellés du menu, CSS personnalisé.
  - Communications : rapports (filigrane, pied de page), notifications, SIEM (CEF), MFA.
  - Système de l'appliance.
- **Aperçu en direct** : console, connexion, menu GRUB, écran de démarrage, terminal ; contrôle de lisibilité WCAG 2.1.
- **Profils de marque** : un actif, d'autres servis par nom d'hôte ; révisions, retour arrière, journal d'audit.
- **Champs verrouillés** par le fichier de charte de l'éditeur (`locked`).
- **Packs de marque signés Ed25519** : `sentinel-fim-server-setup brand list | export | import | activate | sync`.
- Le système de l'appliance suit la marque active seul (`sentinel-fim-branding-sync.path`) : GRUB, Plymouth, bannières, accueil, invite.
- Visuels de démarrage dessinés depuis la marque (fond GRUB, logo et nom Plymouth).

### Sécurité
- Fichiers déposés contrôlés (type réel, taille, dimensions), SVG assainis, CSS borné, valeurs système neutralisées deux fois.
- La console ne peut être encadrée que par elle-même, pour l'aperçu uniquement.

### Corrigé
- Un fichier leurre modifié hors temps réel est aussi signalé par l'analyse périodique.

## [1.7.0] — 2026-12-12 · Appliance tout-en-un

### Ajouté
- L'agent du serveur est installé et joint d'office.
- Services activés au démarrage et relancés après panne.
- Déploiement en masse avec jointure vérifiée : `deploy` (SSH, parallèle), `Deploy-SentinelAgents.ps1` (PowerShell Remoting), API locale du serveur.
- Habillage réversible du système : thème GRUB, écran Plymouth (phrase de passe LUKS), bannière légale console et SSH, accueil dynamique, invite du shell.
- Recette `e2e-appliance` : vraie VM qui redémarre, démarrage vérifié sur les images.

### Corrigé
- Thème GRUB refusé (pourcentage décimal) et écran Plymouth en mode texte avec une console série.

## [1.6.0] — 2026-12-12 · Contrôles d'intégrité avancés

### Ajouté
- ACL, propriétaire, flux alternatifs (Windows) ; xattr, SELinux, capacités, immuable, ACL POSIX (Linux) ; liens, dates, entropie.
- Constats MITRE ATT&CK : SUID, modifiable par tous, exécutable caché, lien redirigé, horodatage falsifié.
- Origine : comparaison au paquet dpkg/rpm, signature Authenticode.
- Rançongiciel : comportement par programme, leurres, suspension ou arrêt automatique.
- Protection active : verrou, tentatives bloquées attribuées, coffre AES-GCM, restauration.
- Inventaires des répertoires sensibles ; recette `e2e-integrity`.

## [1.5.0] — 2026-12-10 · Annuaires et identités

### Ajouté
- Connexion à la console par Active Directory, OpenLDAP, 389-DS, FreeIPA (LDAPS, StartTLS, groupes imbriqués, révocation des sessions).
- Identité de l'auteur de chaque changement : compte local, domaine, annuaire, Entra ID, session, origine distante, personne réelle derrière `sudo`.
- Enrichissement par l'annuaire et facteurs de risque ; recette `e2e-directory` sur OpenLDAP et Samba AD réels.

## [1.4.1] — 2026-12-10
### Corrigé
- Édition osquery validée sous Windows ; documentation et recettes à jour.

## [1.4.0] — 2026-12-10 · Serveur tout-en-un
### Ajouté
- Paquet unique par architecture (serveur, console, collecteur, simulateur, tous les agents).
- `install.sh` : intégrité, pré-contrôles, service systemd durci, sauvegarde quotidienne, mot de passe initial à usage unique.
- Mise à jour avec sauvegarde et retour arrière automatique ; rôle Ansible ; image Docker ; recettes `release` et `e2e-server`.

## [1.3.1] — 2026-12-10
### Corrigé
- Correctifs issus des recettes réelles (Windows, Ubuntu 24.04).

## [1.3.0] — 2026-12-10 · Attribution et gestion centrale
### Ajouté
- Attribution Windows (événement 4663, SACL fusionnée et réversible) et Linux (fanotify FID).
- Politiques par groupe et commandes à distance signées Ed25519, télémétrie.
- État scellé HMAC, secrets DPAPI, protection contre l'arrêt du service Windows, quatre yeux.

## [1.2.0] — 2026-12-10 · Agents natifs et IA on-premise
### Ajouté
- Agent natif Go : Linux amd64/arm64, Windows x64 ; paquets tar.gz, deb, rpm, zip, MSI.
- IA on-premise agentique (Ollama, vLLM, llama.cpp, Azure privé) avec garde-fous.
- MFA par QR code, SSO OpenID Connect, client synthétique des pages de paiement, collecteur DMZ, références dorées.

## [1.0.0] — 2026-12-09
### Ajouté
- Première version : serveur Go sans dépendance, console, moteur de risque, ITSM, références signées, rapports réglementaires, audit chaîné, édition osquery + Tetragon.

[1.8.0]: https://github.com/optimiumnexusllc/sentinel-agentic-fim/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/optimiumnexusllc/sentinel-agentic-fim/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/optimiumnexusllc/sentinel-agentic-fim/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/optimiumnexusllc/sentinel-agentic-fim/compare/v1.4.1...v1.5.0
[1.4.1]: https://github.com/optimiumnexusllc/sentinel-agentic-fim/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/optimiumnexusllc/sentinel-agentic-fim/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/optimiumnexusllc/sentinel-agentic-fim/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/optimiumnexusllc/sentinel-agentic-fim/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/optimiumnexusllc/sentinel-agentic-fim/compare/v1.0.0...v1.2.0
[1.0.0]: https://github.com/optimiumnexusllc/sentinel-agentic-fim/releases/tag/v1.0.0
