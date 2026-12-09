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
| **Intégrations** | SIEM (syslog **CEF** UDP/TCP), webhooks Teams / Slack / SOAR, export CSV. |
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

Détails : [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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
- construction des paquets `.tar.gz` et `.deb`.

À valider en recette chez le client avant production (non testable dans l'environnement de développement) :
- capteur eBPF Tetragon sur un noyau réel (BTF requis) et le mode blocage ;
- installation Windows (service, journal NTFS, registre) ;
- paquet RPM natif (l'archive universelle `.tar.gz` couvre déjà RHEL) ;
- tenue en charge au-delà de quelques milliers d'agents (stockage embarqué ; un connecteur PostgreSQL est prévu pour la haute disponibilité) ;
- SSO (OIDC/SAML) — non implémenté à ce stade ;
- audit de sécurité indépendant (test d'intrusion) avant mise en production bancaire.

## Licence

Logiciel propriétaire — © 2026 Optimium Nexus LLC. Voir [LICENSE](LICENSE) et [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
