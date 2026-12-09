# SENTINEL-AGENTIC-FIM

**Surveillance de l'intégrité des fichiers (FIM) pour les environnements bancaires : détection temps réel au niveau du noyau, triage par agent d'analyse, preuves signées pour les auditeurs.**

Produit d'Optimium Nexus LLC, conçu pour être revendu en **marque blanche**.

---

## Ce que fait la plateforme

| Domaine | Fonctions |
|---|---|
| **Détection** | Agent multiplateforme (Linux, Windows, macOS) basé sur osquery ; capteur noyau **eBPF** temps réel (Tetragon) sur Linux ; journal NTFS et registre sous Windows ; lecture des fichiers sensibles (`/etc/shadow`, clés privées) ; **blocage optionnel** des écritures par des binaires non autorisés. |
| **Attribution « qui-quoi-quand »** | Processus, PID, ligne de commande, compte, conteneur ; fusion automatique des signaux de plusieurs capteurs en un seul événement. |
| **Score de risque explicable** | Criticité du chemin et de l'actif, hors heures ouvrées, processus interpréteur/réseau, absence de changement approuvé, règles MITRE ATT&CK — chaque point est justifié dans la console. |
| **Agent d'analyse (« agentic »)** | Pour chaque alerte : synthèse en français, verdict, hypothèses, actions recommandées, et **collecte autonome de contexte** sur l'hôte (état du fichier, sessions, processus, ports, connexions). Système expert embarqué, utilisable hors ligne ; LLM interne optionnel (API compatible OpenAI). |
| **Gestion des changements** | Fenêtres de changement (hôtes + chemins + période) ; synchronisation **ServiceNow** et **Jira** par webhook ; régularisation a posteriori qui ferme automatiquement les alertes couvertes. |
| **Références signées** | Manifestes des empreintes SHA-256 signés **Ed25519**, vérifiables hors ligne avec OpenSSL (dossier auditeur .zip) ; contrôle de dérive quotidien (y compris pour les changements faits pendant qu'un agent était hors ligne). |
| **Investigation** | Requêtes SQL en direct sur le parc, collecte de fichiers (carving), chronologie, notes, assignation, actions groupées. |
| **Conformité** | Rapports imprimables **PCI DSS v4.0.1** (11.5.2, 10.x), **DORA** (art. 9-10), **ISO/IEC 27001:2022** (A.8.9, 8.15, 8.16, 8.32), **SWIFT CSCF** (6.2, 6.4). |
| **Intégrité de l'outil** | Journal d'audit **chaîné SHA-256** et tête signée ; vérification en un clic ; export JSONL. |
| **Contenu & différences** | Capture des fichiers texte modifiés, historique des versions, visualiseur de différences ; secrets jamais capturés (`nodiff`) et valeurs secrètes masquées avant stockage ; l'agent inspecte les lignes ajoutées (charge distante, shell inversé, sudo, PAM, SSH, web shell…). |
| **Références vivantes** | Promotion d'un changement accepté dans une nouvelle version signée chaînée à la précédente ; intégration automatique des changements approuvés. |
| **Réputation** | Catalogue d'empreintes malveillantes (IOC) et de confiance, recherche rétroactive dans l'historique et les références, apprentissage depuis une référence dorée. |
| **Pages de paiement (PCI 6.4.3 / 11.6.1)** | Inventaire des scripts avec justification, intégrité SHA-256 et SRI, détection des changements de scripts et d'en-têtes, rapports CSP des navigateurs clients. |
| **Contrôles d'accès PCI 8** | MFA TOTP obligatoire, inactivité 15 min, verrouillage 30 min, historique de 4 mots de passe, rotation 90 j sans MFA, comptes inactifs désactivés à 90 j. |
| **Gouvernance** | Principe des quatre yeux sur toute opération qui réduit la surveillance ; fenêtres de maintenance récurrentes (Patch Tuesday) ; qualification d'incident majeur DORA avec échéances. |
| **Défaillances & journaux** | Alerte automatique si un agent ou un capteur se tait (PCI 10.7.2) ; détection de troncature des journaux d'audit et sceaux quotidiens signés (PCI 10.3.4) ; syslog TLS. |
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

Détails : [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Comparatif avec Tripwire, Qualys, CrowdStrike, Netwrix, Wazuh et matrice de conformité : [docs/CONFORMITE.md](docs/CONFORMITE.md).

## Démarrage rapide

```bash
# Serveur (Go 1.24+)
make build
./bin/sentinel-fim-server -data ./data -listen :8443 -public-host fim.banque.local -admin-password 'Choisir-Un-Mot-De-Passe!'
# Console : https://fim.banque.local:8443

# Démonstration avec un parc simulé (le secret se trouve dans Paramètres → Secrets d'enrôlement)
./bin/sentinel-fim-sim -server https://localhost:8443 -secret <secret> -itsm-token <jeton> -hosts 16
```

Ou avec Docker : `SAF_PUBLIC_HOST=fim.banque.local SAF_ADMIN_PASSWORD='…' docker compose up -d`.

Déploiement des agents, paquets et intégrations : [docs/DEPLOIEMENT.md](docs/DEPLOIEMENT.md).

## Marque blanche

Toute la marque (nom, couleurs, logo, nom de service de l'agent, éditeur) est centralisée dans un fichier JSON chargé au démarrage (`--brand`). Voir [docs/MARQUE-BLANCHE.md](docs/MARQUE-BLANCHE.md) pour la procédure complète et les obligations de licence.

## Contenu du dépôt

```
server/                 serveur, console web, relais, simulateur (Go)
  internal/saf/web/     console (HTML/CSS/JS sans dépendance) et scripts d'installation
packaging/              construction des paquets agents Linux (.tar.gz, .deb) et Windows (.zip)
upstream/               sources amont osquery et Tetragon (sous-modules épinglés)
brand/                  exemple de charte de marque blanche
docs/                   architecture, déploiement, marque blanche, sécurité
THIRD_PARTY_NOTICES.md  composants tiers et licences
```

## État de validation

Validé dans l'environnement de développement :
- serveur, moteur, console, rapports, audit chaîné : tests unitaires et parc simulé (16 hôtes) ;
- **agent osquery officiel 5.25.0** réel : enrôlement, détection de modifications réelles (`/etc/hosts`, `/etc/cron.d`), hachage SHA-256, investigation automatique, référence de 6 646 fichiers signée puis **vérifiée avec OpenSSL**, détection de dérive sur `/etc/sudoers` ;
- construction des paquets `.tar.gz` et `.deb` ;
- avec l'agent réel : capture de contenu et différence de `/etc/hosts`, masquage d'un mot de passe et détection d'une tâche cron malveillante, détection de la troncature de `/var/log/audit/audit.log` ;
- principe des quatre yeux de bout en bout (demande, refus d'auto-validation, approbation par un second administrateur avec MFA, version de référence v2 signée) ;
- page de paiement : script modifié et script injecté signalé par CSP ⇒ alertes critiques ;
- 20 tests automatisés (dont vecteur RFC 6238, Patch Tuesday, échéances DORA), exécutés sans erreur avec le détecteur de concurrence de Go.

À valider en recette chez le client avant production (non testable dans l'environnement de développement) :
- capteur eBPF Tetragon sur un noyau réel (BTF requis) et le mode blocage ;
- installation Windows (service, journal NTFS, registre) ;
- paquet RPM natif (l'archive universelle `.tar.gz` couvre déjà RHEL) ;
- tenue en charge au-delà de quelques milliers d'agents (stockage embarqué ; un connecteur PostgreSQL est prévu pour la haute disponibilité) ;
- SSO (OIDC/SAML) — non implémenté à ce stade (MFA TOTP natif disponible) ;
- l'enrôlement MFA se fait par saisie de la clé (pas encore de QR code affiché) ;
- surveillance des pages de paiement : l'analyse serveur ne voit pas les scripts injectés à l'exécution dans le navigateur — les rapports CSP couvrent ce cas si l'en-tête est déployé ;
- audit de sécurité indépendant (test d'intrusion) avant mise en production bancaire.

## Licence

Logiciel propriétaire — © 2026 Optimium Nexus LLC. Voir [LICENSE](LICENSE) et [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
