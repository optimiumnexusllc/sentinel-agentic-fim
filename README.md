<p align="center">
  <img src="docs/images/banner.svg" alt="SENTINEL-AGENTIC-FIM — surveillance d'intégrité des fichiers pour la banque" width="100%">
</p>

<p align="center">
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/releases"><img src="https://img.shields.io/badge/version-1.9.0-22d3ee" alt="version 1.9.0"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/ci.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/ci.yml/badge.svg?branch=main" alt="ci"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-native.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-native.yml/badge.svg?branch=recette" alt="e2e-native"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-appliance.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-appliance.yml/badge.svg?branch=recette" alt="e2e-appliance"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-kubernetes.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-kubernetes.yml/badge.svg?branch=recette" alt="e2e-kubernetes"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-network.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-network.yml/badge.svg?branch=recette" alt="e2e-network"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-database.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-database.yml/badge.svg?branch=recette" alt="e2e-database"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-ha.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-ha.yml/badge.svg?branch=recette" alt="e2e-ha"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-cluster.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-cluster.yml/badge.svg?branch=recette" alt="e2e-cluster"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-server.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-server.yml/badge.svg?branch=recette" alt="e2e-server"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-integrity.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-integrity.yml/badge.svg?branch=recette" alt="e2e-integrity"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-directory.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-directory.yml/badge.svg?branch=recette" alt="e2e-directory"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-linux-ebpf.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-linux-ebpf.yml/badge.svg?branch=recette" alt="e2e-linux-ebpf"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-windows.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-windows.yml/badge.svg?branch=recette" alt="e2e-windows"></a>
  <a href="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-llm.yml"><img src="https://github.com/optimiumnexusllc/sentinel-agentic-fim/actions/workflows/e2e-llm.yml/badge.svg?branch=recette" alt="e2e-llm"></a>
</p>

<p align="center">
  <b>Ce qui a changé · qui l'a fait · si c'était prévu · si c'est grave · et la preuve pour l'auditeur.</b><br>
  Linux (x64, arm64), Windows, macOS, Kubernetes, bases de données, équipements réseau — 100 % on-premise, réseau isolé, 10 000 agents par serveur — marque blanche.<br>
  Un produit d'Optimium Nexus LLC. · <a href="README.en.md">English</a>
</p>

<p align="center">
  <a href="#en-un-coup-dœil">En un coup d'œil</a> ·
  <a href="#ce-quaucun-fim-du-marché-ne-fait">Exclusivités</a> ·
  <a href="#les-atouts-de-sentinel-agentic-fim">Atouts</a> ·
  <a href="#12-haute-disponibilité--cluster-actif--actif-ou-actif--passif">Haute disponibilité</a> ·
  <a href="#visite-de-la-console">Console</a> ·
  <a href="#validé-en-conditions-réelles">Validation</a> ·
  <a href="#démarrage-rapide">Démarrage</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="CHANGELOG.md">Versions</a>
</p>

<p align="center">
  <img src="docs/images/console-tableau-de-bord.png" alt="Centre de commande : posture de sécurité, alertes, activité d'intégrité sur 24 h, conformité continue" width="100%">
</p>

> **Version 1.9.0 publiée le 23/12/2026** ([télécharger](https://github.com/optimiumnexusllc/sentinel-agentic-fim/releases/tag/v1.9.0)) :
> - **Cluster haute disponibilité actif / actif ou actif / passif**, bascule automatique en quelques secondes ([captures](#12-haute-disponibilité--cluster-actif--actif-ou-actif--passif), [détails](docs/HAUTE-DISPONIBILITE.md)) ;
> - **Cyber Resilience Act** : période de support affichée, avis de sécurité CSAF, SBOM, politique de divulgation, mise hors service ([détails](docs/CRA.md)) ;
> - **signature des livraisons** intégrée : Authenticode, GPG, notarisation Apple ([détails](docs/SIGNATURE-LIVRAISONS.md)).
>
> Et huit fonctions qu'aucun FIM du marché n'offre : archive inviolable sur dix ans (post-quantique, horodatage tiers), configuration attendue lue dans Git, binaires reliés à leur pipeline (SBOM, Sigstore), retour arrière en un clic, propagations multi-serveurs, bruit appris sous contrôle humain, attestation TPM, serveur MCP. [Voir les exclusivités](#ce-quaucun-fim-du-marché-ne-fait) · [toutes les versions](CHANGELOG.md)

---

## En bref

Un outil FIM classique produit des milliers d'alertes « fichier modifié ». L'équipe SOC doit ensuite retrouver qui a fait la modification, vérifier si un changement était approuvé, puis juger si c'est grave.

SENTINEL-AGENTIC-FIM fait ce travail à sa place, **sur l'infrastructure de la banque, sans qu'aucune donnée ne sorte** :

```
 /usr/bin/sudo modifié sur srv-paiement-02 à 02:47
 ├─ Qui      : /usr/bin/curl (PID 48211), lancé par bash, compte root, humain derrière sudo : j.martin
 ├─ Prévu ?  : aucun changement ServiceNow ni Jira ne couvre cet hôte à cette heure
 ├─ Contenu  : l'empreinte ne correspond plus à la référence signée du 03/12
 ├─ Risque   : 96/100 — binaire système, hors heures ouvrées, outil réseau, règle MITRE ATT&CK
 └─ Enquête  : l'agent d'analyse a consulté 7 sources et vérifié l'hôte en direct
               → verdict « malveillant », actions recommandées, chaque étape tracée
```

*(Exemple illustratif. Le scénario reprend celui que le vrai modèle a instruit pendant la recette `e2e-llm`.)*

<p align="center"><img src="docs/images/pipeline.svg" alt="Détection, attribution, rapprochement, score explicable, enquête IA, preuve signée" width="100%"></p>

---

## En un coup d'œil

| | |
|---|---|
| **Détecter** | Agents natifs Linux (x64, arm64), Windows Server et macOS (AIX, Solaris en analyses périodiques) : temps réel, état persistant, changements faits agent arrêté, registre Windows, pages de paiement |
| **Attribuer** | Programme auteur, empreinte, parent, compte, **personne réelle derrière `sudo`**, session, poste d'origine, compte Active Directory / LDAP |
| **Qualifier** | Rapprochement ServiceNow / Jira **et Git**, provenance **SBOM / Sigstore**, campagnes multi-hôtes, score explicable 0–100, MITRE ATT&CK, enquête par une **IA hébergée chez vous** |
| **Protéger** | Fichiers verrouillés et restaurés, tentatives bloquées attribuées, rançongiciel suspendu, fichiers leurres |
| **Corriger** | **Retour arrière en un clic** depuis n'importe quel événement, fichier créé mis en quarantaine, par ordre signé |
| **Prouver** | Références signées Ed25519, archive scellée **post-quantique et horodatée RFC 3161**, attestation **TPM**, rapports **PCI DSS 4.0.1, DORA, ISO 27001, SWIFT CSCF** |
| **Exploiter** | Déploiement en une commande depuis GitHub (`deploy.sh`), appliance tout-en-un hors ligne, **10 000 agents par serveur**, **cluster actif / actif à bascule automatique**, **mandants (MSSP)**, serveur **MCP** |
| **Personnaliser** | Marque blanche de la page de connexion jusqu'au menu GRUB, plusieurs marques par serveur, packs signés |

---

## Ce qu'aucun FIM du marché ne fait

Les solutions du cadran Gartner savent détecter qu'un fichier a changé. SENTINEL-AGENTIC-FIM va plus loin sur huit points.

| | Fonction | En pratique |
|---|---|---|
| 1 | **Archive inviolable sur dix ans** | Chaque journée d'événements est signée en Ed25519 **et en SLH-DSA** (FIPS 205, résiste à l'ordinateur quantique), puis **horodatée RFC 3161** par une autorité tierce. Un administrateur ne peut ni réécrire ni antidater l'historique ; l'auditeur vérifie hors plateforme ([détails](docs/PREUVE-LONG-TERME.md)). |
| 2 | **Dérive Git** | La branche revue d'un dépôt (Ansible, Puppet, Terraform) est la configuration attendue. Un déploiement conforme est reconnu avec son commit et son auteur ; tout le reste est une dérive ([détails](docs/DERIVE-GIT.md)). |
| 3 | **Provenance logicielle** | SBOM CycloneDX et SPDX, signatures **Sigstore** de vos pipelines vérifiées hors ligne. Chaque binaire est relié au pipeline, au dépôt et au commit qui l'ont produit ([détails](docs/PROVENANCE.md)). |
| 4 | **Campagnes de changement** | Un même contenu sur plusieurs serveurs est jugé dans son ensemble : déploiement légitime, déploiement hors périmètre, ou **propagation latérale** dès 3 serveurs en une heure (MITRE T1570) ([détails](docs/CAMPAGNES.md)). |
| 5 | **Retour arrière en un clic** | La version exacte précédente est restaurée, ou le fichier créé est mis en quarantaine, par ordre signé. Un changement plus récent n'est jamais écrasé ([détails](docs/RETOUR-ARRIERE.md)). |
| 6 | **Bruit appris, sous contrôle humain** | Les habitudes de vos serveurs sont apprises puis proposées ; elles n'abaissent le risque qu'après validation d'un analyste, et un incident confirmé les retire ([détails](docs/BRUIT.md)). |
| 7 | **Attestation TPM 2.0 et IMA** | La puce TPM certifie la chaîne de démarrage et tout ce que le noyau a exécuté : un journal falsifié, un bootkit ou un programme malveillant exécuté sont vus même avec un noyau compromis ([détails](docs/ATTESTATION.md)). |
| 8 | **Serveur MCP** | Votre assistant IA (Claude, copilote interne) interroge la plateforme par le Model Context Protocol, en lecture seule, avec des jetons révocables et chaque appel audité ([détails](docs/MCP.md)). |

<table>
<tr>
<td width="50%"><img src="docs/images/console-alerte-propagation.png" alt="Alerte critique : web shell déposé sur trois frontaux en moins d'une heure, propagation latérale T1570"></td>
<td width="50%"><img src="docs/images/console-campagnes.png" alt="Campagne : le même contenu sur trois serveurs web, aucune justification"></td>
</tr>
<tr>
<td align="center"><sub>Le même web shell déposé sur trois frontaux en moins d'une heure : risque 100, propagation T1570</sub></td>
<td align="center"><sub>La campagne correspondante : trois hôtes, aucune justification (ni changement, ni Git, ni paquet)</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/console-derive-git.png" alt="Dérive Git : fichiers modifiés et absents par rapport à la branche main"></td>
<td width="50%"><img src="docs/images/console-provenance.png" alt="Provenance logicielle : SBOM CycloneDX importée, composant et empreinte"></td>
</tr>
<tr>
<td align="center"><sub>Dérive Git : écarts hôte par hôte avec le commit de référence et son auteur</sub></td>
<td align="center"><sub>Provenance logicielle : SBOM importée, composants reconnus par leur empreinte</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/console-sceaux.png" alt="Sceaux de l'archive : intègres, signature post-quantique valide, horodatage reconnu"></td>
<td width="50%"><img src="docs/images/console-bruit.png" alt="Réduction du bruit : habitude proposée, à approuver par un analyste"></td>
</tr>
<tr>
<td align="center"><sub>Archive scellée : chaîne intègre, SLH-DSA valide, horodatage reconnu par l'autorité de la banque</sub></td>
<td align="center"><sub>Habitude apprise (rotation nocturne) proposée à l'analyste, jamais appliquée seule</sub></td>
</tr>
</table>

**Et les prérequis d'une banque** : tenue à **10 000 agents** par serveur mesurée (0 erreur, [détails](docs/PERFORMANCE.md)), **mandants** cloisonnés pour un MSSP ([détails](docs/MANDANTS.md)), livraisons signées **Sigstore et SLSA** ([détails](docs/SIGNATURE-LIVRAISONS.md)), analyses de sécurité continues (govulncheck, staticcheck, OWASP ZAP), **dossier CSPN** préparé ([cible de sécurité](docs/cspn/CIBLE-DE-SECURITE.md)) et **Cyber Resilience Act** : support jusqu'en décembre 2031, SBOM CycloneDX, avis CSAF, security.txt, correctifs de sécurité séparés, mise hors service sécurisée ([analyse d'écart](docs/CRA.md)).

---

## Les atouts de SENTINEL-AGENTIC-FIM

### 1. Il sait qui a modifié le fichier, sur Linux comme sur Windows
Chaque changement est rattaché à son auteur : programme, empreinte SHA-256 du programme, PID, processus parent, ligne de commande, compte, **compte humain derrière `sudo`** et conteneur.
- **Linux** : fanotify attribue les écritures, et aussi les **créations, suppressions, renommages et changements de droits**. Même un processus déjà terminé est identifié par son nom et son parent.
- **Windows** : l'agent s'appuie sur l'audit NTFS (événement 4663). Il **ajoute** sa règle d'audit sans jamais remplacer celles de la banque, et la retire à la désinstallation.
- L'empreinte du programme auteur est comparée au catalogue de réputation : un outil malveillant connu fait monter l'alerte.
- **Identité précise de l'auteur** : compte local, compte de domaine Active Directory, compte d'annuaire LDAP (SSSD, winbind, nslcd), compte Microsoft Entra ID, compte de service ou système, chacun reconnu comme tel. Pour chaque changement : la **session d'ouverture** (console, SSH, Bureau à distance, accès réseau SMB, tâche planifiée, service), **l'adresse et le poste d'origine** d'une session distante, le protocole d'authentification (Kerberos, NTLM), le contrôleur de domaine et **la personne réelle derrière `sudo`, `su`, `pkexec`, `doas` ou `run0`**.
- **L'annuaire de la banque complète le tableau** : nom, fonction, service, groupes (imbriqués), groupes privilégiés. Un changement fait par un compte **désactivé, verrouillé ou expiré** dans l'annuaire, un compte de service utilisé en session interactive ou un accès réseau à un fichier critique font monter le risque.

### 2. Contrôles d'intégrité avancés et protection active
Au-delà de l'empreinte : **ACL, propriétaire et flux de données alternatifs** (Windows), **attributs étendus, étiquette SELinux, capacités, attribut immuable, ACL POSIX** (Linux), **liens symboliques et physiques**, dates de création et de changement. L'agent en tire des constats notés et rattachés à MITRE ATT&CK : programme SUID déposé, fichier modifiable par tous, exécutable caché dans un flux, lien redirigé, `/etc/shadow` exposé par un lien physique, **horodatage falsifié**, fichier système **différent de son paquet** (dpkg/rpm), exécutable Windows **non signé ou à la signature invalide** (Authenticode, catalogues Windows).
- **Rançongiciel** : comportement de chaque programme (contenu devenu aléatoire, extensions, notes de rançon, **fichiers leurres**), alerte consolidée et **suspension ou arrêt automatique** du programme.
- **Protection active** : fichiers verrouillés (attribut immuable sous Linux, refus d'écriture sous Windows avec **chaque tentative bloquée attribuée** à son programme et à son compte), **restauration automatique** depuis un coffre chiffré.
- **Inventaire des répertoires sensibles** : tout fichier inattendu ou fichier requis manquant est signalé, en temps réel et chaque jour.

### 3. Connexion à la console par Active Directory, LDAP et LDAPS
Les analystes se connectent avec leur compte d'entreprise. Client LDAP v3 écrit pour le produit, **sans dépendance** : LDAPS et StartTLS (LDAP en clair refusé), autorité de certification de la banque, bascule entre plusieurs contrôleurs, **groupes imbriqués Active Directory**, correspondance groupe → rôle, création du compte à la première connexion, raisons de refus précises (compte désactivé, verrouillé, expiré, mot de passe à changer…). Un compte désactivé ou retiré de ses groupes dans l'annuaire **perd ses sessions ouvertes en moins de 10 minutes**. Le mot de passe du compte de service est chiffré au repos et toute modification qui affaiblit la configuration passe par les quatre yeux.


<p align="center"><img src="docs/images/console-alerte-analyse.png" alt="Alerte critique : clé SSH autorisée ajoutée sur un serveur, auteur identifié, analyse de l'agent, hypothèses et actions recommandées" width="100%"></p>
<p align="center"><sub>Alerte réelle de l'agent natif Linux : création d'une tâche cron qui télécharge et exécute une charge distante. L'auteur (<code>bash</code>, compte root) est identifié, la suppression par <code>rm</code> aussi. Les lignes ajoutées sont analysées. Analyse produite ici par le système expert embarqué (sans LLM).</sub></p>

### 4. Une IA qui enquête, pas un chatbot, et qui reste chez vous
L'agent d'analyse **mène l'enquête avec des outils en lecture seule** : détails de l'alerte, profil de l'hôte, référence signée, historique du fichier, réputation, changements approuvés, alertes similaires, et vérifications exécutées en direct sur l'hôte. Il rend ensuite un verdict sourcé et des actions recommandées.
- **Modèles ouverts sur le matériel de la banque** : Ollama, vLLM, llama.cpp ou Azure OpenAI privé. **Validé avec un vrai modèle** (Qwen 2.5 3B) : 7 outils appelés, verdict « malveillant » à 96 %, sur un simple processeur.
- **Garde-fous** : un plancher de sécurité empêche l'IA de minimiser une alerte critique ; les noms d'hôtes et de comptes sont pseudonymisés avant d'atteindre le modèle ; l'IA ne modifie rien sur le parc ; chaque étape est tracée.
- **Sans IA**, un système expert embarqué analyse quand même chaque alerte, hors ligne.


<p align="center"><img src="docs/images/console-alertes.png" alt="File de triage : sévérité, risque, verdict de l'agent d'analyse" width="100%"></p>
<p align="center"><sub>File de triage : chaque alerte arrive avec son score de risque et le verdict de l'agent d'analyse (malveillance probable, suspect, probablement légitime).</sub></p>

### 5. Il fait le tri entre changement prévu et intrusion
- Rapprochement automatique avec **ServiceNow** et **Jira**.
- Fenêtres de changement récurrentes (Patch Tuesday, par exemple), et régularisation a posteriori qui ferme les alertes couvertes.
- **Score de risque explicable** de 0 à 100 : chaque point est justifié dans la console (criticité, heure, type de processus, absence de changement, règles MITRE ATT&CK).
- Analyse des **lignes ajoutées** : charge distante, shell inversé, sudo, PAM, clés SSH, web shell…

### 6. Des preuves qu'un auditeur peut vérifier seul
- **Références d'intégrité signées Ed25519**, vérifiables hors ligne avec OpenSSL (le dossier auditeur est un .zip).
- **Référence dorée** par profil, avec un score de conformité de la flotte et les écarts hôte par hôte.
- Journal d'audit de la plateforme **chaîné SHA-256**, avec une tête signée et des sceaux quotidiens.
- Rapports prêts à imprimer pour **PCI DSS v4.0.1, DORA, ISO 27001 et SWIFT CSCF**, plus la qualification d'incident majeur DORA avec ses échéances.


<table>
<tr>
<td width="50%"><img src="docs/images/console-references.png" alt="Références d'intégrité signées Ed25519, créées automatiquement à l'enrôlement"></td>
<td width="50%"><img src="docs/images/console-conformite.png" alt="Rapports PCI DSS v4.0.1, DORA, ISO 27001:2022, SWIFT CSCF"></td>
</tr>
<tr>
<td align="center"><sub>Références signées, créées automatiquement à l'enrôlement de chaque hôte</sub></td>
<td align="center"><sub>Rapports réglementaires horodatés et tracés</sub></td>
</tr>
</table>

### 7. Des agents durcis, pilotés depuis la console
- **Un binaire de 7 Mo**, écrit à 100 % par Optimium Nexus, sans composant tiers, autour de 15 à 30 Mo de mémoire.
- **Rien ne passe inaperçu, même agent arrêté** : l'état d'intégrité est persistant, et les changements faits pendant l'arrêt sont signalés au redémarrage.
- **Politique centrale signée Ed25519** par groupe : l'agent refuse toute politique non signée par la plateforme.
- **Commandes à distance signées**, à usage unique et expirant après 24 h : analyse, diagnostic, redémarrage, **mise à jour** (empreinte vérifiée), levée de protection.
- **Protection contre l'arrêt** sous Windows : un administrateur local ne peut ni arrêter, ni reconfigurer, ni supprimer le service.
- **Protection de l'état local** :
  - l'état d'intégrité est **scellé HMAC**, et toute altération déclenche une alerte critique ;
  - les secrets sont chiffrés **DPAPI** sous Windows ;
  - le secret d'enrôlement est effacé après usage ;
  - l'agent refuse de démarrer si ses fichiers sont modifiables par un autre compte.
- **Alertes de défaillance** : arrêt du service, agent muet (PCI 10.7.2), altération de l'état local.
- **Paquets prêts à déployer** : deb, rpm (x64 et arm64), tar.gz, zip et **MSI** (GPO, Intune, SCCM). L'installation se fait en une commande, avec l'autorité TLS épinglée et un contrôle de recette.


<table>
<tr>
<td width="50%"><img src="docs/images/console-agent.png" alt="Télémétrie de l'agent natif et commandes à distance signées avec compte rendu"></td>
<td width="50%"><img src="docs/images/console-politique-agents.png" alt="Politique d'agents par groupe, signée Ed25519"></td>
</tr>
<tr>
<td align="center"><sub>Agent réel : télémétrie, commandes signées exécutées et leur compte rendu</sub></td>
<td align="center"><sub>Politique par groupe, signée ; toute réduction de surveillance passe par les quatre yeux</sub></td>
</tr>
</table>

### 8. Les pages de paiement aussi (PCI 6.4.3 et 11.6.1)
Les pages de paiement sont surveillées sous trois angles :
- **le code servi** : inventaire justifié des scripts, SHA-256, SRI, en-têtes ;
- **un vrai navigateur piloté par le serveur** : il saisit une carte de test et détecte les scripts injectés à l'exécution, les nouvelles destinations et l'**exfiltration du numéro**, même encodé ;
- **les navigateurs des clients** : CSP et sentinelle en page, relayées par un collecteur en DMZ. Le serveur FIM n'est jamais exposé à Internet.


<table>
<tr>
<td width="50%"><img src="docs/images/console-alerte-eskimming.png" alt="Alerte critique : exfiltration de carte de test détectée par le client synthétique"></td>
<td width="50%"><img src="docs/images/console-paiement.png" alt="Inventaire des scripts de la page de paiement, script injecté à l'exécution, destination non autorisée"></td>
</tr>
<tr>
<td align="center"><sub>Skimmer injecté par un bundle compromis : la carte de test exfiltrée est détectée, risque 100/100</sub></td>
<td align="center"><sub>Inventaire PCI 6.4.3 : le script injecté à l'exécution et sa destination apparaissent « à autoriser »</sub></td>
</tr>
</table>

### 9. Une appliance clé en main : agents joints d'office, démarrage automatique, système habillé
- `sudo ./install.sh` installe le serveur, la console et la sauvegarde, puis **installe et joint l'agent du serveur lui-même**.
- Tout est en service systemd **activé au démarrage et relancé après une panne** (prouvé par un vrai redémarrage en recette).
- **Déploiement en masse** avec vérification de la jointure : `sentinel-fim-server-setup deploy admin@srv1 admin@srv2 …` (Linux, SSH), `Deploy-SentinelAgents.ps1` (Windows, WinRM), MSI pour GPO, Intune et SCCM.
- **Habillage complet et réversible du système** : menu GRUB, écran de démarrage et d'arrêt Plymouth (phrase de passe LUKS comprise), bannière légale avant connexion (console et SSH), accueil dynamique (serveur, agents, alertes, sauvegarde), invite du shell avec l'environnement (PRODUCTION / RECETTE) et journal des commandes en option. Détail : [docs/APPLIANCE.md](docs/APPLIANCE.md).

<p align="center"><img src="docs/images/appliance-grub.png" width="49%" alt="Menu GRUB SENTINEL"> <img src="docs/images/appliance-plymouth.png" width="49%" alt="Écran de démarrage SENTINEL"></p>
<p align="center"><sub>Captures réelles de la VM de recette au redémarrage : menu GRUB, puis écran de démarrage.</sub></p>

### 10. Marque blanche complète, de la console jusqu'au démarrage
- **Tout se règle depuis la console (Configuration → Marque blanche), avec aperçu en direct** de la console, de la connexion, du menu GRUB, de l'écran de démarrage et du terminal :
  - identité, logos, police, couleurs, thème **sombre, clair ou automatique** ;
  - page de connexion (mention légale à accepter) ;
  - classification affichée, bandeau, libellés du menu, CSS ;
  - rapports (filigrane, pied de page), notifications, SIEM (CEF), MFA ;
  - système de l'appliance.
- **Plusieurs marques sur un seul serveur.** Un profil est actif ; d'autres sont servis par nom d'accès (filiales, clients). Chaque enregistrement crée une révision restaurable et journalisée.
- **Contrôlé et sûr.**
  - Fichiers vérifiés (type réel, taille, dimensions), SVG assainis, CSS borné.
  - Lisibilité contrôlée (WCAG 2.1).
  - Champs verrouillés par l'éditeur.
  - Packs de marque signés Ed25519 pour passer de la recette à la production : `sentinel-fim-server-setup brand export|import|activate`.
- **Le système suit seul.** La marque active s'applique d'elle-même au menu GRUB, à l'écran de démarrage, aux bannières, à l'accueil et à l'invite du shell. La recette le vérifie sur les images d'un vrai redémarrage. Détail : [docs/MARQUE-BLANCHE.md](docs/MARQUE-BLANCHE.md).

<p align="center"><img src="docs/images/marque-blanche.png" width="100%" alt="Éditeur de marque blanche avec aperçu en direct"></p>
<p align="center"><sub>Éditeur de marque blanche : profil « Banque A », thème clair, page de connexion en deux panneaux, aperçu en direct.</sub></p>

<table>
<tr>
<td width="50%"><img src="docs/images/console-theme-clair.png" alt="Console sous la marque de test VIGIE, thème clair, classification et libellés du menu personnalisés"></td>
<td width="50%"><img src="docs/images/marque-blanche-demarrage.png" alt="Redémarrage réel de la VM de recette sous la marque VIGIE : menu GRUB et écran de démarrage"></td>
</tr>
<tr>
<td align="center"><sub>La console sous une autre marque : thème clair, classification, libellés du menu</sub></td>
<td align="center"><sub>Recette : redémarrage réel sous la même marque, menu GRUB puis écran de démarrage</sub></td>
</tr>
</table>

### 11. Conçu pour l'exploitation bancaire
- **Déploiement industrialisé** : un paquet tout-en-un hors ligne installé en une commande.
  - Service systemd durci et sauvegardes quotidiennes, chiffrables par GPG.
  - Mise à jour avec sauvegarde préalable et retour arrière automatique.
  - Rôle Ansible idempotent, image Docker tout-en-un.
- **macOS, AIX et Solaris** : agent natif macOS (kqueue, launchd) ; AIX et Solaris en analyses périodiques ([détails](docs/AGENTS.md#macos-aix-et-solaris)).
- **Kubernetes** : agent en DaemonSet ; pods statiques, PKI et kubelet surveillés, chaque modification attribuée au pod auteur ([détails](docs/KUBERNETES.md)).
- **Équipements réseau sans agent** : configurations des routeurs, commutateurs et pare-feux (Cisco, Arista, Juniper, Fortinet) lues par SSH, clé d'hôte épinglée, différence de configuration ([détails](docs/RESEAU.md)).
- **Surveillance des lectures** : toute lecture d'un fichier sensible (empreintes de mots de passe, clés privées, exports de cartes) est signalée avec le programme et le compte, sous Linux comme sous Windows.
- **Intégrité des bases de données** : catalogues PostgreSQL, MySQL, SQL Server et Oracle (procédures, déclencheurs, rôles, privilèges), avec la différence du code ([détails](docs/BASES-DE-DONNEES.md)).
- **Console en français et en anglais** : choix par utilisateur (menu du compte, page de connexion ou `?lang=en`), réponses de l'IA dans la langue réglée.
- **Évaluation du durcissement (CIS)** : 133 contrôles Linux et Windows en lecture seule. Score, dérives alertées, exceptions sous quatre yeux, rapport d'audit ([détails](docs/DURCISSEMENT.md)).
- **Cluster haute disponibilité, actif / actif ou actif / passif** ([détails](docs/HAUTE-DISPONIBILITE.md)) : trois votants ou plus (deux serveurs et un arbitre), meneur élu à la majorité, **bascule automatique en quelques secondes**. En actif / actif, chaque serveur sert agents et opérateurs et relaie l'écriture au meneur ; deux meneurs ne servent jamais en même temps (vote durable, données les plus récentes exigées, bail). Échanges entre nœuds authentifiés HMAC dans les deux sens.
- **Secours répliqué (actif / passif à deux serveurs)** : copie continue (autorité épinglée), promu en une commande. Les agents basculent seuls ; un double principal est impossible grâce aux époques.
  Captures et fonctionnement : [section 12](#12-haute-disponibilité--cluster-actif--actif-ou-actif--passif).

- **Archive consultable sur toute la rétention** : recherche par période, texte, hôte et action. Segments scellés et compressés ; 200 000 événements cherchés en 30 ms.
- **Serveur Go sans aucune dépendance externe**, console sans ressource externe : fonctionne en réseau isolé.
- **SSO OpenID Connect** (Entra ID, ADFS, Okta, Ping, Keycloak), MFA TOTP par QR code, politique de mots de passe PCI 8, RBAC (administrateur, analyste SOC, auditeur).
- **Principe des quatre yeux** sur toute opération qui réduit la surveillance : exclusions, suspension, levée de protection, désactivation de l'audit.
- Intégrations **SIEM** (syslog CEF sur TLS), Teams, Slack et SOAR par webhooks, export CSV.
- **Marque blanche** gérée depuis la console, avec une charte d'éditeur aux champs verrouillables (section 10).

### 12. Haute disponibilité : cluster actif / actif ou actif / passif

Trois votants (deux serveurs et un arbitre, dans trois salles si possible) élisent un **meneur à la majorité**. Lui seul écrit les données, que l'autre serveur copie en continu. Si le meneur tombe, le suiveur à jour est élu en **quelques secondes**, sans intervention. En **actif / actif**, les deux serveurs servent agents et opérateurs : pendant une bascule, les agents restent sur leur serveur. En **actif / passif**, le suiveur les renvoie vers le meneur ([fonctionnement, garanties et limites](docs/HAUTE-DISPONIBILITE.md)).

<p align="center"><img src="docs/images/cluster.svg" width="100%" alt="Cluster SENTINEL : agents et opérateurs servis par les deux serveurs, fim-paris meneur seul à écrire, fim-lyon suiveur qui copie et relaie l'écriture, arbitre qui vote sans données"></p>

<table>
<tr>
<td width="50%"><img src="docs/images/console-haute-disponibilite.png" alt="Console, Paramètres, Haute disponibilité : cluster production-paris en actif / actif, meneur fim-paris, trois votants joignables sur trois, retard de copie du suiveur d'une seconde"></td>
<td width="50%"><img src="docs/images/console-bascule-automatique.png" alt="Console juste après la panne du meneur : fim-paris élu au mandat 9, fim-lyon injoignable, bail valide avec deux votants sur trois"></td>
</tr>
<tr>
<td align="center"><sub>Cluster en service : meneur, mandat, votants joignables, retard de copie, bail</sub></td>
<td align="center"><sub>Juste après la panne brutale du meneur : élection automatique, la majorité (2 sur 3) suffit</sub></td>
</tr>
</table>

<p align="center"><img src="docs/images/terminal-bascule-automatique.png" width="100%" alt="Terminal : le meneur fim-lyon est arrêté brutalement, fim-paris devient meneur au mandat 9 en 4,1 secondes ; cluster status montre fim-lyon absent et l'arbitre en ligne"></p>
<p align="center"><sub>Sortie réelle : panne brutale du meneur, nouveau meneur élu en 4,1 s ; la bascule planifiée qui précédait n'a perdu aucune écriture</sub></p>

```bash
sudo sentinel-fim-server-setup cluster init --name production --mode active-active --node fim-paris \
     --member fim-paris=fim-paris.banque.local:8443 --member fim-lyon=fim-lyon.banque.local:8443 \
     --witness arbitre=arbitre.banque.local:8445          # premier serveur
sudo sentinel-fim-server-setup cluster witness --bundle cluster-witness.conf --node arbitre   # arbitre
sudo sentinel-fim-server-setup cluster join --bundle cluster-join.conf --node fim-lyon        # second serveur
sudo sentinel-fim-server-setup cluster status | stepdown | promote
```

- **Jamais deux meneurs** : chaque voix est écrite sur disque avant d'être donnée ; un candidat aux données moins récentes est refusé ; le meneur ne sert que sous un bail confirmé par la majorité. Lors d'une coupure réseau, seul le côté majoritaire garde un meneur.
- **Arrêt planifié sans perte** (mise à jour, maintenance, `cluster stepdown`) : le meneur attend qu'un suiveur ait copié ses écritures. Un enrôlement d'agent n'est acquitté qu'une fois copié.
- **Panne brutale** : perte limitée aux 2 dernières secondes d'écritures, compensée par la file locale des agents. L'ancien meneur consigne le décompte (`cluster-divergence.log`).
- **Échanges entre nœuds** authentifiés HMAC dans les deux sens, liés à l'expéditeur et au destinataire. L'arbitre ne détient que la clé des votes et ne peut pas lire les données.
- **Recette `e2e-cluster`** sur trois machines réelles avec un agent : bascule automatique, retour de l'ancien meneur, bascule planifiée, perte puis retour de la majorité.

---

## Visite de la console

| | |
|---|---|
| **Centre de commande** | Posture de sécurité, alertes ouvertes, activité d'intégrité sur 24 h, conformité continue, échéances DORA, flux temps réel. |
| **Campagnes de changement** | Contenus identiques sur plusieurs hôtes : déploiements justifiés, hors périmètre, diffusions inexpliquées, propagations. |
| **Alertes** | File de triage, score explicable, analyse de l'agent, hypothèses, actions recommandées, différences de contenu, enquête IA tracée étape par étape, assignation et notes. |
| **Parc surveillé** | Fiche de chaque hôte : événements, alertes, télémétrie et commandes de l'agent, pré-contrôle du capteur noyau. |
| **Investigation live** | Requêtes SQL en direct sur le parc, collecte de fichiers, chronologie. |
| **Pages de paiement** | Inventaire des scripts, destinations réseau, en-têtes, client synthétique, navigateurs des clients. |
| **Gouvernance** | Approbations (quatre yeux), changements ITSM, références signées, **dérive Git**, réputation des empreintes et **provenance logicielle**, conformité, durcissement CIS, journal d'audit chaîné et **sceaux de l'archive**. |
| **Configuration** | Profils FIM, règles de détection, **réduction du bruit**, déploiement (commandes par groupe, déploiement en masse, jointures), politiques des agents, IA et **jetons MCP**, horodatage et Sigstore, SSO, annuaire AD / LDAP, utilisateurs et mandants. |
| **Marque blanche** | Profils de marque, logos et images, couleurs et thème, connexion, console, communications, système de l'appliance, historique ; aperçu en direct. |

<table>
<tr>
<td width="50%"><img src="docs/images/console-evenements.png" alt="Journal des événements d'intégrité : sévérité, auteur, changement, risque"></td>
<td width="50%"><img src="docs/images/console-mcp.png" alt="Jetons MCP : assistant IA externe, rôle, usage, validité"></td>
</tr>
<tr>
<td align="center"><sub>Journal des événements : auteur, autorisation et risque de chaque changement</sub></td>
<td align="center"><sub>Serveur MCP : jetons des assistants IA, rôle, usage et révocation</sub></td>
</tr>
</table>

<sub>Captures réelles de la console 1.9.0 (23/12/2026), servie par un cluster de démonstration à trois votants : le parc du simulateur fourni (<code>sentinel-fim-sim</code>, 16 hôtes) passe par le serveur suiveur, qui relaie au meneur (actif / actif) ; l'alerte de la section 3 et la télémétrie d'agent viennent d'un agent natif réel ; captures de l'appliance : VM de recette <code>e2e-appliance</code>.</sub>

---

## Validé en conditions réelles

Chaque version passe des recettes de bout en bout sur de vraies machines GitHub Actions. Dernière exécution complète : **23/12/2026, commit `4ca6e78` (version 1.9.0 publiée)** : les 17 recettes réussies, macOS compris, Go 1.26.12, 0 vulnérabilité connue (govulncheck).

| Recette | Plateformes | Ce qui est vérifié | Résultat |
|---|---|---|---|
| `ci` | Ubuntu, Windows | Tests Go avec le détecteur de concurrence : vrai navigateur Chromium, **vecteurs NIST ACVP** (SLH-DSA), **TPM logiciel** (swtpm), autorité d'horodatage OpenSSL, paquet Sigstore réel, **isolement des mandants sur chaque route** ; compilation macOS, AIX, Solaris ; syntaxe PowerShell, disposition des paquets | ✅ |
| `e2e-native` | Ubuntu 22.04, 24.04, 24.04 arm64 · **Windows Server 2022, 2025** · **macOS 15 (Apple Silicon et Intel)** | Installation par la commande de la console, détection temps réel, **attribution du programme auteur et identité du compte (SID, session)**, registre, changement fait agent arrêté, commandes signées, **protection contre l'arrêt**, **évaluation CIS complète et dérive détectée**, désinstallation propre | ✅ |
| `e2e-appliance` | VM Ubuntu 24.04 (KVM), Ubuntu 24.04 arm64, Windows Server 2022 | **Vraie VM qui redémarre** : installation tout-en-un, agent du serveur joint d'office, habillage complet (GRUB, Plymouth, bannières, accueil, shell) filmé au démarrage, services et agent de retour seuls après le reboot, menu GRUB et écran Plymouth **vérifiés sur les images**, **marque blanche** importée en pack et appliquée au système (fond GRUB et logo de démarrage vérifiés sur les images d'un second redémarrage), retrait de l'habillage à l'identique ; déploiement et jointure par SSH (arm64) et par PowerShell Remoting (Windows) | ✅ |
| `e2e-kubernetes` | cluster kind, 2 nœuds | **DaemonSet** généré par la console, agents joints sur chaque nœud, pod statique déposé par un pod (critique), écriture attribuée au pod (espace de noms, conteneur, image) | ✅ |
| `e2e-network` | Ubuntu 24.04 + OpenSSH | **Équipements réseau sans agent** : référence et épinglage, lignes volatiles ignorées, compte d'administration et `permit any any` détectés avec la différence, équipement « remplacé » signalé | ✅ |
| `e2e-database` | Ubuntu 24.04 + PostgreSQL 16, MySQL 8, SQL Server 2022, Oracle 23ai | **Intégrité des bases** : référence des catalogues, puis procédures détournées (différence du code vérifiée), superutilisateur, `sysadmin`, `GRANT DBA` et `GRANT ALL` détectés | ✅ |
| `e2e-cluster` | Ubuntu 24.04 + 2 VM Ubuntu 24.04 (KVM) | **Cluster à trois votants réels** (deux serveurs, un arbitre) en actif / actif : fondation, jointure, relais par le suiveur, agent réel, panne du meneur et **élection automatique**, l'agent continue, retour de l'ancien meneur en suiveur, bascule planifiée, perte puis retour de la majorité | ✅ |
| `e2e-ha` | Ubuntu 24.04 + VM Ubuntu 24.04 (KVM) | **Haute disponibilité sur deux serveurs réels** : réplication continue, agent configuré avec les deux serveurs, panne du principal, promotion du secours, bascule automatique de l'agent, refus de l'ancien principal de redémarrer en principal, retour comme secours | ✅ |
| `perf` | Ubuntu 24.04 | **10 000 agents simulés** pendant 5 min (enrôlement, configuration, requêtes, événements). Mesuré le 13/12/2026 : **0 erreur** sur 210 000 requêtes, p99 des envois d'événements **8 ms** (seuil : 2 s), 350 événements/s, 857 Mo de mémoire | ✅ |
| `security` | Ubuntu 24.04 | **govulncheck** (0 vulnérabilité connue atteignable), **staticcheck** 2026.1, **OWASP ZAP** (analyse de base de la console, aucune alerte bloquante) | ✅ |
| `e2e-server` | Ubuntu 22.04, 24.04, 24.04 arm64 | **Déploiement en une seule commande** (`deploy.sh` : git clone, Go installé et vérifié, construction, installation, marque, agents par SSH ; mise à jour par `curl \| sudo bash` ; mode hors ligne). Serveur tout-en-un : installation en une commande, service durci, compte initial à usage unique, agent déployé par la console, sauvegarde, mise à jour, retour arrière, restauration, désinstallation ; durcissement systemd évalué « 3.8 OK » | ✅ |
| `e2e-linux-ebpf` | Ubuntu 22.04, 24.04 | Édition osquery + Tetragon : capteur eBPF réel, pré-contrôle du noyau, détection attribuée | ✅ |
| `e2e-llm` | Ubuntu | Enquête complète menée par un **vrai modèle ouvert** (Qwen 2.5 3B, Ollama) | ✅ |
| `e2e-integrity` | Ubuntu 24.04, Windows Server 2022, 2025 | **Contrôles avancés provoqués pour de vrai** : verrou et restauration, tentative bloquée attribuée, SUID, capacités, flux alternatif exécutable, ACL élargie, liens, horodatage falsifié, binaire différent de son paquet, signature Authenticode, inventaire, leurre, **rançongiciel simulé suspendu** | ✅ |
| `e2e-directory` | Ubuntu 24.04 | **Annuaires réels** : OpenLDAP (LDAPS, StartTLS, LDAP en clair refusé) et **contrôleur de domaine Active Directory** (Samba AD DC) : groupes imbriqués, administrateurs du domaine, comptes désactivés, mauvais mot de passe, injection de filtre ; hôte rattaché par SSSD, changement fait par un compte de l'annuaire via `sudo` attribué à la personne réelle et enrichi par l'annuaire | ✅ |
| `e2e-windows` | Windows Server 2022, 2025 | Édition osquery sous Windows : MSI officiel, installation sous Windows PowerShell 5.1, service stable, détection NTFS, désinstallation | ✅ |

Également vérifié pendant le développement :
- référence de 6 646 fichiers signée, puis vérifiée avec OpenSSL ;
- SSO OIDC face à 9 attaques (`alg: none`, nonce rejoué, audience, émetteur…), toutes refusées ;
- QR code MFA lu par deux décodeurs indépendants ;
- exfiltration d'une carte de test encodée en Base64 détectée par le client synthétique ;
- mise à jour à distance d'un agent réel, empreinte vérifiée.

---

## Architecture

<p align="center"><img src="docs/images/architecture.svg" alt="Architecture : agents, serveur SENTINEL, LLM interne, ITSM, SIEM, collecteur DMZ" width="100%"></p>

## Documentation

| Document | Pour qui | Contenu |
|---|---|---|
| [Architecture](docs/ARCHITECTURE.md) | architecte, RSSI | composants, flux, modèle de sécurité |
| [Déploiement](docs/DEPLOIEMENT.md) | exploitation | paquet tout-en-un, Ansible, Docker, sauvegardes, mises à jour |
| [Appliance tout-en-un](docs/APPLIANCE.md) | exploitation | jointure des agents, démarrage automatique, habillage du système |
| [Agents](docs/AGENTS.md) | exploitation, SOC | paquets, installation, attribution, gestion centrale, sécurité |
| [Annuaires et identités](docs/ANNUAIRE-IDENTITES.md) | IAM, SOC | AD, LDAP, LDAPS, identification des auteurs |
| [Contrôles avancés et protection](docs/INTEGRITE-AVANCEE.md) | SOC, RSSI | droits, attributs, origine, rançongiciel, leurres, verrous |
| [Kubernetes](docs/KUBERNETES.md) | plateformes, SOC | DaemonSet, nœuds, pod auteur des modifications |
| [Équipements réseau](docs/RESEAU.md) | réseau, SOC | Cisco, Arista, Juniper, Fortinet par SSH ; clé d'hôte épinglée |
| [Bases de données](docs/BASES-DE-DONNEES.md) | DBA, SOC, RSSI | catalogues PostgreSQL, MySQL, SQL Server, Oracle ; différences du code |
| [Durcissement (CIS)](docs/DURCISSEMENT.md) | RSSI, auditeurs | 133 contrôles Linux et Windows, score, dérive, exceptions, rapport |
| [Preuve à long terme](docs/PREUVE-LONG-TERME.md) | RSSI, auditeurs | sceaux post-quantiques, horodatage RFC 3161, vérification hors plateforme |
| [Dérive Git](docs/DERIVE-GIT.md) · [Provenance](docs/PROVENANCE.md) | DevOps, SOC | dépôt de référence ; SBOM et Sigstore |
| [Campagnes](docs/CAMPAGNES.md) · [Bruit](docs/BRUIT.md) · [Retour arrière](docs/RETOUR-ARRIERE.md) | SOC | corrélation multi-hôtes, habitudes apprises, restauration |
| [Attestation TPM](docs/ATTESTATION.md) | RSSI, systèmes | TPM 2.0, IMA, chaîne de démarrage |
| [Serveur MCP](docs/MCP.md) | SOC, IA | outils, jetons, pont stdio |
| [Mandants](docs/MANDANTS.md) · [Performance](docs/PERFORMANCE.md) | MSSP, architectes | cloisonnement ; 10 000 agents |
| [Signature des livraisons](docs/SIGNATURE-LIVRAISONS.md) · [Dossier CSPN](docs/cspn/CIBLE-DE-SECURITE.md) | RSSI, achats | Sigstore, SLSA, Authenticode ; cible de sécurité |
| [Cyber Resilience Act](docs/CRA.md) · [Mise hors service](docs/MISE-HORS-SERVICE.md) | RSSI, juridique, achats | classe II, analyse d'écart de l'annexe I, art. 14 ; effacement des données |
| [IA on-premise](docs/IA.md) | RSSI, SOC | modèles, garde-fous, pseudonymisation, dimensionnement |
| [Conformité](docs/CONFORMITE.md) | conformité, audit | PCI DSS, DORA, ISO 27001, SWIFT ; comparatif du marché |
| [Marque blanche](docs/MARQUE-BLANCHE.md) | revendeur, banque | profils, packs signés, système, obligations de licence |
| [**Mise en production**](docs/MISE-EN-PRODUCTION.md) · [Livraison 1.9.0](docs/LIVRAISON-1.9.0.md) | chef de projet, exploitation | critères et étapes avant la production ; liste de contrôle de la mise à jour, critères de retour arrière |
| [Versions](CHANGELOG.md) · [Sécurité](SECURITY.md) | tous | journal des versions, signalement des vulnérabilités |

---

## Démarrage rapide

### En production : tout-en-un, une seule commande

```bash
curl -fsSL https://raw.githubusercontent.com/optimiumnexusllc/sentinel-agentic-fim/main/deploy.sh \
  | sudo bash -s -- --public-host fim.banque.local --open-firewall -y
```

Ou depuis un clone :

```bash
git clone https://github.com/optimiumnexusllc/sentinel-agentic-fim.git && cd sentinel-agentic-fim
sudo ./deploy.sh --public-host fim.banque.local --open-firewall -y
```

**Ce que fait `deploy.sh`** :
- il récupère la plateforme : **git clone**, publication GitHub vérifiée, ou paquet hors ligne (`--bundle`) ;
- il installe Go à part si nécessaire (empreinte vérifiée) et **construit le paquet** ;
- il installe le serveur, la console, la sauvegarde, **l'agent de la machine** et l'habillage du système ;
- en option, il importe votre marque (`--brand-pack`) et **déploie les agents par SSH** (`--deploy-hosts`).

Relancée, la même commande **met à jour** : sauvegarde préalable, retour arrière automatique. Dépôt privé : `GITHUB_TOKEN`. Toutes les options : [docs/DEPLOIEMENT.md](docs/DEPLOIEMENT.md#tout-en-un-depuis-github--une-seule-commande-deploysh).

```bash
# tout en une fois : marque de la banque, agents de production, environnement affiché
sudo ./deploy.sh --public-host fim.banque.local --env-label PRODUCTION \
  --brand-pack marque-banque.json --brand-activate --deploy-hosts serveurs.txt --ssh-key /root/.ssh/deploy -y
```

**Réseau isolé** : un seul paquet contient le serveur, la console et **tous les agents** (Linux deb, rpm, tar.gz ; Windows zip, MSI). Il fonctionne hors ligne.

```bash
tar -xzf sentinel-agentic-fim-server-1.9.0-linux-amd64.tar.gz
cd sentinel-agentic-fim-server-1.9.0-linux-amd64
sudo ./install.sh --public-host fim.banque.local --open-firewall     # ou : sudo ./deploy.sh --bundle <paquet>
```

L'installeur fait tout le reste :
- il vérifie l'intégrité du paquet et lance les pré-contrôles ;
- il crée le compte de service et installe le **service systemd durci** ;
- il programme une **sauvegarde quotidienne** ;
- il démarre le serveur, vérifie qu'il répond, puis affiche l'URL de la console, l'empreinte de l'autorité et un **mot de passe initial à usage unique**.

Les agents s'installent ensuite depuis **Console → Déploiement**, avec une commande Linux ou PowerShell par groupe.

**Aide-mémoire de l'exploitation** (`sentinel-fim-server-setup`, raccourci `sfim` dans le shell de l'appliance) :

| Besoin | Commande |
|---|---|
| État, URL, empreinte de l'autorité | `sudo sentinel-fim-server-setup status` |
| Sauvegarder, restaurer, revenir en arrière | `… backup`, `… restore FICHIER`, `… rollback` |
| Mettre à jour | `sudo ./install.sh` avec le nouveau paquet (sauvegarde préalable, retour arrière automatique) |
| Agents joints, commande de jointure | `… agents`, `… join-command --group production --os windows` |
| Déployer des agents par SSH | `… deploy --group production admin@srv1 admin@srv2` ou `--hosts liste.txt` |
| Habillage du système | `… branding status`, `… branding apply --env-label PRODUCTION`, `… branding revert` |
| Marque blanche | `… brand`, `… brand export ID FICHIER`, `… brand import FICHIER --activate`, `… brand activate ID` |
| Désinstaller | `… uninstall [--purge]` |

**À grande échelle** : le rôle Ansible [`deploy/ansible`](deploy/ansible) est idempotent. **En conteneur** : `make agents && docker compose --profile allinone up -d --build`. Détails : [docs/DEPLOIEMENT.md](docs/DEPLOIEMENT.md).

### En démonstration

```bash
make build
./bin/sentinel-fim-server -data ./data -listen :8443 -public-host localhost -admin-password 'Choisir-Un-Mot-De-Passe!'
./bin/sentinel-fim-sim -server https://localhost:8443 -secret <secret> -itsm-token <jeton> -hosts 16
# secret : Console → Paramètres → Secrets d'enrôlement
```

Pour l'IA, il suffit d'indiquer dans **Paramètres → IA** l'adresse du serveur d'inférence interne, par exemple un serveur Ollama avec le modèle `qwen2.5:7b`. Le bouton « Tester » vérifie la connexion et la prise en charge des outils.

---

## Contenu du dépôt

```
server/                 serveur, console, agent natif, relais, collecteur DMZ, simulateur, générateur de charge,
                        vérificateur d'archive, pont MCP (Go, bibliothèque standard)
packaging/server/       serveur tout-en-un : paquet, installeur, service systemd durci, sauvegardes
packaging/native/       agents natifs : tar.gz, deb, rpm (amd64, arm64), zip et MSI
deploy/ansible/         rôle Ansible du serveur (idempotent)
packaging/              édition osquery + Tetragon
upstream/               sources osquery et Tetragon (sous-modules épinglés)
brand/                  exemple de charte de marque blanche
docs/                   architecture, agents, IA, déploiement, conformité, mise en production
tools/                  contrôles hors ligne ; tools/e2e : client de recette, pilotage de VM, contrôle visuel du démarrage
.github/workflows/      CI et recettes de bout en bout (un push sur la branche « recette » les lance), publication
CHANGELOG.md            journal des versions          SECURITY.md   signalement des vulnérabilités
```

---

## Statut

**Version 1.9.0 publiée. Prête pour un pilote bancaire.** Avant la production, il reste à faire :
- fournir les moyens de signature de l'éditeur (Azure Artifact Signing, clé GPG, Developer ID Apple) : la signature est intégrée à la publication, la chaîne Sigstore et SLSA est en place ;
- la recette sur les images de référence de la banque ;
- le choix et la validation du modèle IA sur son matériel ;
- un test d'intrusion indépendant, puis l'évaluation CSPN par un CESTI agréé (dossier préparé).

Le détail et les critères sont dans [docs/MISE-EN-PRODUCTION.md](docs/MISE-EN-PRODUCTION.md). Pour signaler une vulnérabilité : [SECURITY.md](SECURITY.md).

## Licence

Logiciel propriétaire — © 2026 Optimium Nexus LLC. Voir [LICENSE](LICENSE) et [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
