# SENTINEL-AGENTIC-FIM

**Surveillance de l'intégrité des fichiers (FIM) pour les environnements bancaires : détection temps réel au niveau du noyau, triage par agent d'analyse, preuves signées pour les auditeurs.**

Produit d'Optimium Nexus LLC, conçu pour être revendu en **marque blanche**.

---

## Ce que fait la plateforme

| Domaine | Fonctions |
|---|---|
| **Agents** | **Agent natif SENTINEL** (Linux amd64/arm64, Windows x64 ; 100 % Optimium Nexus, sans composant tiers) : temps réel inotify / ReadDirectoryChangesW, **attribution du programme auteur** sous Linux (fanotify : écritures, créations, suppressions, droits ; empreinte du programme, compte humain derrière sudo, conteneur) et sous Windows (audit NTFS 4663, SACL fusionnée réversible), registre Windows, état d'intégrité persistant et scellé, **détection des changements faits agent arrêté**, **politique centrale signée, commandes à distance signées (dont mise à jour), télémétrie, protection contre l'arrêt**, secrets chiffrés DPAPI ; paquets tar.gz, deb, rpm, zip et **MSI**. Édition alternative osquery + capteur **eBPF** Tetragon avec **blocage** des écritures. |
| **Attribution « qui-quoi-quand »** | Processus, PID, ligne de commande, compte, conteneur ; fusion automatique des signaux de plusieurs capteurs en un seul événement. |
| **Score de risque explicable** | Criticité du chemin et de l'actif, hors heures ouvrées, processus interpréteur/réseau, absence de changement approuvé, règles MITRE ATT&CK — chaque point est justifié dans la console. |
| **Agent d'analyse (« agentic »)** | Système expert embarqué hors ligne pour chaque alerte, et **IA on-premise** (Ollama, vLLM, llama.cpp, Azure privé) qui **mène l'enquête avec des outils en lecture seule** — preuves, références, changements, réputation, vérifications exécutées sur l'hôte — puis rend un verdict sourcé ; questions libres de l'analyste ; chaque étape tracée ; plancher de sécurité, pseudonymisation, aucune action sur le parc. |
| **Gestion des changements** | Fenêtres de changement (hôtes + chemins + période) ; synchronisation **ServiceNow** et **Jira** par webhook ; régularisation a posteriori qui ferme automatiquement les alertes couvertes. |
| **Références signées** | Manifestes des empreintes SHA-256 signés **Ed25519**, vérifiables hors ligne avec OpenSSL (dossier auditeur .zip) ; contrôle de dérive quotidien (y compris pour les changements faits pendant qu'un agent était hors ligne) ; **référence automatique à l'enrôlement** ; **référence dorée** par profil et groupe avec score de conformité de la flotte et écarts par hôte. |
| **Investigation** | Requêtes SQL en direct sur le parc, collecte de fichiers (carving), chronologie, notes, assignation, actions groupées. |
| **Conformité** | Rapports imprimables **PCI DSS v4.0.1** (11.5.2, 10.x), **DORA** (art. 9-10), **ISO/IEC 27001:2022** (A.8.9, 8.15, 8.16, 8.32), **SWIFT CSCF** (6.2, 6.4). |
| **Intégrité de l'outil** | Journal d'audit **chaîné SHA-256** et tête signée ; vérification en un clic ; export JSONL. |
| **Contenu & différences** | Capture des fichiers texte modifiés, historique des versions, visualiseur de différences ; secrets jamais capturés (`nodiff`) et valeurs secrètes masquées avant stockage ; l'agent inspecte les lignes ajoutées (charge distante, shell inversé, sudo, PAM, SSH, web shell…). |
| **Références vivantes** | Promotion d'un changement accepté dans une nouvelle version signée chaînée à la précédente ; intégration automatique des changements approuvés. |
| **Réputation** | Catalogue d'empreintes malveillantes (IOC) et de confiance, recherche rétroactive dans l'historique et les références, apprentissage depuis une référence dorée. |
| **Pages de paiement (PCI 6.4.3 / 11.6.1)** | Trois angles : le HTML servi (inventaire justifié, SHA-256, SRI, en-têtes) ; un **client synthétique** — navigateur réel piloté par le serveur qui saisit une carte de test et observe les scripts injectés à l'exécution, les destinations réseau et l'**exfiltration** du numéro (même encodé) ; les **navigateurs des clients** (CSP + sentinelle en page) relayés par un **collecteur DMZ** : le serveur FIM n'est jamais exposé à Internet. |
| **Contrôles d'accès PCI 8** | **SSO OpenID Connect** (Entra ID, ADFS, Okta, Ping, Keycloak : PKCE, signature vérifiée, rôles par groupes, MFA attesté par le fournisseur, comptes de secours) ; MFA TOTP avec **QR code** ; inactivité 15 min, verrouillage 30 min, historique de 4 mots de passe, comptes inactifs désactivés à 90 j. |
| **Gouvernance** | Principe des quatre yeux sur toute opération qui réduit la surveillance ; fenêtres de maintenance récurrentes (Patch Tuesday) ; qualification d'incident majeur DORA avec échéances. |
| **Défaillances & journaux** | Alerte automatique si un agent ou un capteur se tait (PCI 10.7.2) ; **pré-contrôle du capteur eBPF** sur chaque hôte (noyau, BTF, kprobes, lockdown, capacité de blocage) remonté à la console ; détection de troncature des journaux d'audit et sceaux quotidiens signés (PCI 10.3.4) ; syslog TLS. |
| **Intégrations** | SIEM (syslog **CEF** UDP/TCP/**TLS**), webhooks Teams / Slack / SOAR, export CSV. |
| **Console** | Interface sombre « centre de commande », flux temps réel (SSE), palette de commandes `Ctrl K`, sans aucune ressource externe (compatible réseau isolé). RBAC : administrateur, analyste SOC, auditeur. |

## Architecture

```
 Postes & serveurs                                   Serveur SENTINEL (Go, zéro dépendance)
┌──────────────────────────────┐   TLS 1.2+ (CA      ┌───────────────────────────────────────┐
│ sentinel-fim-agentd (osquery)│── épinglée) ──────▶ │ API agents osquery (enroll/config/log │
│  inotify / NTFS / audit      │                     │   /distributed/carve)                 │
│ sentinel-fim-sensor (eBPF)   │                     │ API relais temps réel                 │
│ sentinel-fim-relay ──────────│───────────────────▶ │ Moteur : fusion, score, règles, MITRE │
└──────────────────────────────┘                     │ Agent d'analyse + LLM interne option. │
         ServiceNow / Jira ── webhooks ────────────▶ │ Changements, références signées       │
                                                     │ Rapports, audit chaîné, RBAC          │
         SIEM / Teams / SOAR ◀── CEF / webhooks ──── │ Console web (SPA embarquée)           │
                                                     └───────────────────────────────────────┘
```

Détails : [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Agents : [docs/AGENTS.md](docs/AGENTS.md). IA : [docs/IA.md](docs/IA.md). **Préparation au déploiement : [docs/MISE-EN-PRODUCTION.md](docs/MISE-EN-PRODUCTION.md).** Comparatif avec Tripwire, Qualys, CrowdStrike, Netwrix, Wazuh et matrice de conformité : [docs/CONFORMITE.md](docs/CONFORMITE.md).

## Démarrage rapide

```bash
# Serveur (Go 1.24+)
make build
./bin/sentinel-fim-server -data ./data -listen :8443 -public-host fim.banque.local -admin-password 'Choisir-Un-Mot-De-Passe!'
# Console : https://fim.banque.local:8443

# Collecteur DMZ (rapports des navigateurs clients), optionnel
./bin/sentinel-fim-collector -listen :8445 -tls-cert dmz.pem -tls-key dmz.key -pull-token-file collector.token -pull-from 10.20.0.0/16

# Agents natifs (Linux deb/rpm/tar.gz, Windows zip/MSI) servis par la console
packaging/native/build-native-agent.sh ./data/dist

# Démonstration avec un parc simulé (le secret se trouve dans Paramètres → Secrets d'enrôlement)
./bin/sentinel-fim-sim -server https://localhost:8443 -secret <secret> -itsm-token <jeton> -hosts 16
```

Ou avec Docker : `SAF_PUBLIC_HOST=fim.banque.local SAF_ADMIN_PASSWORD='…' docker compose up -d`.

Déploiement des agents, paquets et intégrations : [docs/DEPLOIEMENT.md](docs/DEPLOIEMENT.md).

## Marque blanche

Toute la marque (nom, couleurs, logo, nom de service de l'agent, éditeur) est centralisée dans un fichier JSON chargé au démarrage (`--brand`). Voir [docs/MARQUE-BLANCHE.md](docs/MARQUE-BLANCHE.md) pour la procédure complète et les obligations de licence.

## Contenu du dépôt

```
server/                 serveur, console web, agent natif, relais, collecteur DMZ, simulateur (Go)
  internal/saf/web/     console (HTML/CSS/JS sans dépendance) et scripts d'installation
packaging/native/       agents natifs : tar.gz, deb, rpm (amd64, arm64), zip et MSI Windows
packaging/              édition osquery + Tetragon (Linux .tar.gz/.deb, Windows .zip)
upstream/               sources amont osquery et Tetragon (sous-modules épinglés)
brand/                  exemple de charte de marque blanche
docs/                   architecture, déploiement, marque blanche, sécurité, recette
tools/                  contrôles hors ligne (options osquery, schéma TracingPolicy) et client de recette
.github/workflows/      CI + recettes de bout en bout Linux (eBPF réel) et Windows (PowerShell 5.1)
THIRD_PARTY_NOTICES.md  composants tiers et licences
```

## État de validation

Validé dans l'environnement de développement :
- serveur, moteur, console, agents, IA, rapports, audit chaîné : 32 suites de tests automatisés exécutés sans erreur avec le détecteur de concurrence de Go, et parc simulé (16 hôtes) ;
- **agent osquery officiel 5.25.0** réel : enrôlement, détections, référence de 6 646 fichiers signée puis **vérifiée avec OpenSSL**, dérive, capture de contenu et différences, troncature de journal d'audit ;
- principe des quatre yeux de bout en bout ; pages de paiement : script modifié, script injecté signalé par CSP ;
- **QR code MFA** : encodeur interne (ISO/IEC 18004, versions 1 à 40) vérifié par deux décodeurs indépendants (OpenCV et ZXing), y compris sur la capture de la console ;
- **SSO OIDC** : parcours complet contre un fournisseur d'identité de test (RS256, PS256, ES256, PKCE), et refus vérifiés pour MFA absent, groupe non autorisé, audience, émetteur, expiration, nonce rejoué, `alg: none`, charge utile falsifiée, état CSRF, connexion par mot de passe quand le SSO est obligatoire ;
- **client synthétique** : Chromium réel ; script injecté après chargement par un bundle compromis, nouvelle destination et numéro de carte de test **exfiltré encodé en Base64** ⇒ alerte critique 100/100 ;
- **collecteur DMZ et sentinelle en page** : trois sessions Chromium réelles → collecteur → relève par le serveur (autorité épinglée, accusé de réception) ; détection d'un script en ligne injecté après chargement, d'une destination contactée tardivement et d'un formulaire détourné ; empreintes des scripts en ligne identiques entre la sentinelle (navigateur) et le serveur ; une extension vue chez un seul client n'alerte pas ;
- **pré-contrôle eBPF** : exécuté sur la machine de développement, il diagnostique correctement l'absence de kprobes (`CONFIG_KPROBES` non compilé) qui y empêche Tetragon ;
- **politiques Tetragon** générées : conformes au schéma CRD `cilium.io/v1alpha1` de la version épinglée (et rejet vérifié d'une politique altérée) ;
- **agent natif Linux** exécuté réellement : installation par la commande de la console (TLS épinglé, contrôle de recette), référence signée automatique de 1 400 fichiers, écriture attribuée au processus (y compris un processus déjà terminé, via son parent), modification faite pendant l'arrêt détectée au redémarrage, capture de contenu, investigations et vérifications IA exécutées par l'agent, création et suppression attribuées (FID), politique signée, commandes signées dont une mise à jour à distance, alertes d'arrêt et d'altération ; paquets deb, rpm (amd64, arm64) et MSI inspectés, disposition des archives contrôlée ;
- **agent natif Windows** : compilé et vérifié statiquement, décodage des notifications NTFS testé ; son exécution réelle est confiée au workflow `e2e-native` sur Windows Server 2022 et 2025 (pas de Windows ici) ;
- **IA on-premise** : enquête complète par outils (dont vérifications sur un hôte réel), repli sans outils, plancher de sécurité, pseudonymisation, contre un serveur d'inférence simulé ; le test contre un vrai modèle ouvert est le workflow `e2e-llm` ;
- **options osqueryd** des installeurs Linux et Windows : toutes présentes dans les sources osquery 5.25.0. Ce contrôle a révélé un défaut corrigé (`--service`, option inexistante qui empêchait le service Windows de démarrer).

Recette automatisée fournie, à exécuter sur GitHub Actions une fois le dépôt poussé (impossible dans l'environnement de développement : noyau sans kprobes, pas de Windows) :
- `e2e-linux-ebpf` : Ubuntu 22.04 et 24.04, paquet agent officiel (osquery + Tetragon), installation par la commande de la console, pré-contrôle, détection temps réel attribuée au processus ;
- `e2e-native` : agents natifs sur Ubuntu 22.04, 24.04 (x64 et arm64) et Windows Server 2022, 2025 : installation console, temps réel, attribution, registre, changement hors ligne, paquets ;
- `e2e-llm` : enquête IA avec un vrai modèle ouvert (Ollama) ;
- `e2e-windows` : Windows Server 2022 et 2025, édition osquery, MSI osquery officiel, installation par la commande de la console sous **Windows PowerShell 5.1**, service, détection NTFS, désinstallation ;
- `ci` : tests, analyse syntaxique PowerShell 5.1/7 et PSScriptAnalyzer, contrôles hors ligne.

Statut : **prêt pour le pilote et la recette, pas encore pour la production bancaire** — signature de code, exécution des recettes automatisées, recette sur les images de la banque et test d'intrusion indépendant restent à faire. Détail et critères : [docs/MISE-EN-PRODUCTION.md](docs/MISE-EN-PRODUCTION.md).

## Licence

Logiciel propriétaire — © 2026 Optimium Nexus LLC. Voir [LICENSE](LICENSE) et [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
