# Évaluation de la configuration (durcissement CIS)

L'agent natif évalue la configuration de chaque serveur selon un référentiel de durcissement, sans rien modifier. La console calcule un score par hôte, suit les dérives, gère les exceptions et produit les rapports d'audit.

Exigences couvertes :
- PCI DSS 4.0.1 §2.2 : normes de configuration, services inutiles désactivés ;
- ISO/IEC 27001:2022 A.8.9 : gestion de la configuration ;
- DORA art. 9 : protection et prévention.

## Référentiels intégrés

| Référentiel | Plateforme | Contrôles | Contenu |
|---|---|---|---|
| `cis-linux` | Ubuntu, Debian, RHEL et dérivés | 78 | modules du noyau, partitions et options de montage, paramètres du noyau et du réseau, fichiers sensibles, serveur SSH, comptes et mots de passe, services et paquets, audit, journalisation, heure, pare-feu |
| `cis-windows` | Windows Server 2016 à 2025, Windows 10/11 | 55 | stratégie de mots de passe et de verrouillage, droits utilisateur, options de sécurité, LSA, UAC, SMB, LLMNR, RDP, pare-feu, journal Sécurité, stratégie d'audit avancée |

**Correspondance CIS.**
- Les contrôles suivent la structure des CIS Benchmarks (niveau 1, serveur), et chaque contrôle indique la section CIS correspondante.
- Les intitulés, justifications et remédiations sont propres au produit.
- SENTINEL-AGENTIC-FIM n'est pas un produit certifié par le CIS.

## Fonctionnement

**Ce que reçoit l'agent.**
- Les contrôles arrivent dans la politique signée (Ed25519) sous forme de tests déclaratifs : fichier et droits, valeur de configuration, ligne attendue ou interdite, paramètre du noyau, montage, module, service, paquet, registre, stratégie de sécurité, stratégie d'audit.
- L'agent n'exécute jamais une commande envoyée par le serveur.

**Ce que lit l'agent.**
- Linux : fichiers, `/proc`, unités systemd et base de paquets.
- Windows : registre, export de la stratégie de sécurité locale (`secedit /export`, lecture seule) et API de la stratégie d'audit, indépendante de la langue du système.
- Le serveur SSH est lu selon ses propres règles : première occurrence retenue, directives `Include` suivies, valeurs par défaut d'OpenSSH.

**Quand l'agent évalue.**
- Toutes les 12 h (de 1 à 168 h, réglable par groupe dans la politique d'agent).
- À chaque nouvelle version du référentiel.
- Sur demande (« Évaluer maintenant » ou commande signée `assess`).

**Dérive.** Un contrôle conforme qui ne l'est plus crée une alerte « Dérive de configuration », avec le constat, la justification et la remédiation, transmise au SIEM et aux canaux habituels. La première évaluation d'un hôte sert de point de départ et ne crée pas d'alerte.

**Exceptions.** Une exception est une acceptation de risque :
- elle porte sur un contrôle, pour un hôte (motif), un groupe ou tout le parc ;
- elle exige une justification et une date de fin dans les 12 mois ;
- elle est soumise au principe des quatre yeux lorsqu'il est actif, et tracée dans le journal d'audit ;
- elle sort le constat du score sans le masquer : le statut affiché est « exception ».

**Désactivation.** Par groupe, dans la politique d'agent. C'est un affaiblissement : il est soumis aux quatre yeux.

## Console et rapports

La page **Gouvernance → Durcissement (CIS)** présente :
- le score moyen, les non-conformités (dont celles de sévérité haute) et les exceptions ;
- par hôte : score, tendance, constats et remédiations, historique des dérives ;
- par contrôle : les hôtes non conformes et leur constat ;
- le rapport HTML imprimable pour l'auditeur, et l'export CSV (une ligne par hôte et par contrôle).

API :

| Route | Rôle | Contenu |
|---|---|---|
| `GET /api/scm` | auditeur | vue du parc (scores, contrôles, exceptions) |
| `GET /api/scm/hosts/{id}` | auditeur | détail d'un hôte |
| `GET /api/scm/checks/{id}` | auditeur | détail d'un contrôle |
| `GET /api/scm/report[?format=csv]` | auditeur | rapport |
| `POST /api/scm/exceptions`, `DELETE /api/scm/exceptions/{id}` | administrateur | exceptions |

## Recette

`e2e-native` vérifie sur de vrais systèmes Ubuntu 22.04 et 24.04 (amd64, arm64), Windows Server 2022 et 2025 :
- évaluation complète, sans aucun contrôle en erreur ;
- puis une régression provoquée, détectée comme dérive avec son alerte :
  - Linux : second compte d'UID 0 ;
  - Windows : WDigest réactivé.
