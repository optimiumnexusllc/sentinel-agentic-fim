# Cyber Resilience Act (règlement (UE) 2024/2847)

Ce document présente la position de SENTINEL-AGENTIC-FIM au regard du règlement européen sur la cyberrésilience (CRA). On y trouve :
- la classification du produit ;
- l'analyse d'écart menée contrôle par contrôle sur l'annexe I ;
- les mesures mises en œuvre dans le produit ;
- les actions qui restent à la charge du fabricant.

> L'analyse a été menée le 13 décembre 2026 avec le service Ansvar (flux `gap_analysis_cra`). Chaque contrôle y est rattaché au texte officiel du règlement publié par l'Office des publications de l'Union européenne (EUR-Lex, édition `sha256:c1ca6d2d`). Ce document n'est pas un avis juridique. L'évaluation de la conformité reste du ressort du fabricant et, pour la classe II, d'un organisme notifié.

## 1. Calendrier

| Date | Obligation |
|---|---|
| 11 juin 2026 | Dispositions sur les organismes notifiés |
| **11 septembre 2026** | **Signalement (art. 14)** : vulnérabilités activement exploitées et incidents graves. S'applique aussi aux produits déjà sur le marché. |
| **11 décembre 2027** | **Toutes les autres obligations** : exigences essentielles de l'annexe I, documentation, évaluation de la conformité, marquage CE |

## 2. Classification

| Question | Réponse |
|---|---|
| Produit comportant des éléments numériques (art. 2) | Oui : logiciel commercial vendu dans l'Union |
| Exclusion sectorielle | Aucune. Les règles bancaires (DORA, NIS2) s'imposent aux clients, pas au produit. |
| Catégorie | **Produit important de classe II**, annexe III, point 2 : système de détection et de prévention d'intrusion, sur l'hôte (HIDS/HIPS). La console relève aussi de la classe I (SIEM). |
| Produit critique (annexe IV) | Non |
| Évaluation de la conformité (art. 32(3)) | **Module B + C**, **module H** ou certification **EUCC niveau « substantiel »**. L'autoévaluation (module A) est exclue. |
| Fabricant | Optimium Nexus LLC, établi hors de l'Union. Un revendeur qui commercialise le produit sous sa propre marque en devient le fabricant (art. 21) : voir [MARQUE-BLANCHE.md](MARQUE-BLANCHE.md). |

## 3. Analyse d'écart (annexe I)

Niveaux : **conforme**, **largement conforme**, **partiel**. La colonne « Écart restant » indique ce qui manque après les mesures ajoutées dans la version 1.9.0 (section 4).

### Partie I : exigences de cybersécurité du produit

| Contrôle | Niveau | Écart restant |
|---|---|---|
| I.1 Niveau de cybersécurité adapté aux risques | partiel → **largement** | Évaluation des risques CRA à formaliser dans la documentation technique (section 5) |
| I.2(a) Aucune vulnérabilité exploitable connue | largement | govulncheck : 0 vulnérabilité (chaîne Go 1.26.12). Test d'intrusion indépendant à mener. |
| I.2(b) Configuration sûre par défaut, réinitialisation | largement | — |
| I.2(c) Mises à jour de sécurité | largement | — |
| I.2(d) Contrôle d'accès | largement | — |
| I.2(e) Confidentialité | conforme | — |
| I.2(f) Intégrité | partiel | Signature à la construction : Authenticode (Azure Artifact Signing), GPG (rpm, deb, SHA256SUMS), Developer ID + notarisation Apple ; activée dès que les moyens de l'éditeur sont fournis ([SIGNATURE-LIVRAISONS.md](SIGNATURE-LIVRAISONS.md)) |
| I.2(g)–(j) Minimisation, disponibilité, surface d'attaque | largement | — |
| I.2(k) Atténuation de l'impact d'un incident | largement | Vérification en CI du durcissement des binaires ; profil seccomp du serveur |
| I.2(l) Journalisation et surveillance | largement | Le journal d'audit reste non désactivable, par choix motivé (PCI DSS 10, DORA) : à justifier dans l'évaluation des risques |
| I.2(m) Effacement sécurisé des données | partiel → **largement** | **Fait en 1.9.0** : `-decommission`, `uninstall -purge`. Reste à documenter l'effacement des sauvegardes chez le client (procédure fournie). |

### Partie II : gestion des vulnérabilités

| Contrôle | Niveau | Mesure en 1.9.0 |
|---|---|---|
| II.1 Identifier et documenter, SBOM | partiel → **conforme** | SBOM CycloneDX 1.5 de tous les binaires livrés, publiée avec chaque version, hachée, signée Sigstore et attestée SLSA. Celle du serveur en marche est servie aux utilisateurs authentifiés sous `/api/product/sbom`. |
| II.2 Corriger sans délai, mises à jour de sécurité séparées | partiel → **largement** | Versions x.y.Z réservées aux correctifs. Mise à jour d'agents « sécurité uniquement » : refusée hors de la ligne x.y. |
| II.3 Tests de sécurité réguliers | largement | Restent : test d'intrusion indépendant et campagne de fuzzing |
| II.4 Divulgation publique des vulnérabilités corrigées | partiel → **conforme** | Avis CSAF 2.0 (`/security/advisories/`), métadonnées de fournisseur CSAF. Premier avis : SAF-2026-001. |
| II.5 Politique de divulgation coordonnée | partiel → **conforme** | Politique servie par chaque console (`/security/policy`), engagements de délais, sphère de sécurité, coordination CSIRT |
| II.6 Adresse de signalement | **conforme** | `/.well-known/security.txt` (RFC 9116) |
| II.7 Distribution sécurisée des mises à jour | conforme | Paquets signés Sigstore, provenance SLSA, commandes d'agent signées Ed25519 avec empreinte |
| II.8 Mises à jour gratuites, avec avis | conforme | Correctifs gratuits pendant la période de support, chacun accompagné de son avis |

### Rapport Ansvar (13/12/2026)

Le rapport a été validé par l'éditeur puis généré par le moteur Ansvar (flux `gap_analysis_cra`, règles `ansvar-workflows` 1.59.2). Il porte sur l'état **avant** les correctifs de la version 1.9.0 :

| Conforme | Largement conforme | Partiel | Non mis en œuvre | Écarts critiques |
|---|---|---|---|---|
| 2 | 10 | 6 | 0 | 0 |

Les 18 citations du texte du règlement ont toutes été vérifiées mot pour mot contre le texte servi.

La revue contradictoire signale trois limites :
- **Preuves déclaratives.** Les preuves sont des documents entiers (dépôt GitHub), pas des paragraphes. L'évaluation reste donc « auto-déclarée » tant que la documentation technique (annexe VII) n'est pas constituée.
- **SBOM (II.1).** Le niveau « conforme » ne vaut qu'à partir des publications construites depuis le commit 0740c89. Le binaire AIX n'est pas couvert, faute d'informations de construction lisibles.
- **Journalisation (I.2(l)).** Le journal d'audit n'est pas désactivable, alors que la clause prévoit une option de désactivation pour l'utilisateur. Ce choix est à justifier dans l'évaluation des risques.

## 4. Ce que le produit fournit (version 1.9.0)

| Obligation | Où |
|---|---|
| Période de support d'au moins 5 ans ; fin affichée en mois et année (art. 13(8), (19)) | **Décembre 2031**. Affichée dans le pied de la console et dans `/api/product/lifecycle`. Un revendeur peut la prolonger (`support_end`), jamais la raccourcir. |
| Mises à jour disponibles 10 ans (art. 13(9)) | Publications GitHub conservées ; engagement écrit dans la politique |
| Point de contact unique (art. 13(17)) | `security_contact` de la charte, repris par security.txt, la politique CVD et les avis |
| Informations destinées à l'utilisateur (annexe II) | `GET /api/product/lifecycle` : fabricant, contact, usage prévu, risques prévisibles, support, mises à jour, SBOM, mise en service et mise hors service sûres, déclaration UE de conformité (`doc_url`) |
| SBOM (annexe I, II.1) | Release : `sentinel-agentic-fim-<version>.cdx.json`. Serveur : `GET /api/product/sbom` (utilisateurs authentifiés). |
| Avis de sécurité (annexe I, II.4) | `GET /security/advisories/`, `/.well-known/csaf/provider-metadata.json` |
| Politique CVD (annexe I, II.5) | `GET /security/policy`, [SECURITY.md](../SECURITY.md) |
| Mises à jour de sécurité séparées (annexe I, II.2) | Bouton « Correctifs de sécurité uniquement » (Paramètres → Agents) ; API `security_only` |
| Effacement des données (annexe I, I.2(m)) | [MISE-HORS-SERVICE.md](MISE-HORS-SERVICE.md) |

Tous les points d'accès ci-dessus sont publics : ils ne révèlent ni donnée ni configuration du client. Ils sont couverts par des tests (`cra_test.go`, `wipe_test.go`, `sbom_test.go`).

## 5. Actions du fabricant, hors produit

| Action | Échéance |
|---|---|
| Procédure de signalement de l'art. 14 : compte sur la plateforme unique de signalement de l'ENISA, astreinte capable de tenir 24 h, 72 h et 14 jours, modèle de rapport | **Déjà applicable (11/09/2026)** |
| Établissement hors Union : désigner un mandataire (art. 18) ou s'appuyer sur l'importateur. Renseigner `eu_contact`. | Avant le 11/12/2027 |
| Évaluation des risques de cybersécurité (art. 13(2)–(3)), versée à la documentation technique (annexe VII) et conservée 10 ans | Avant le 11/12/2027 |
| Organisme notifié : module B + C ou H, ou EUCC « substantiel ». La [cible de sécurité CSPN](cspn/CIBLE-DE-SECURITE.md) sert de base. | Engager en 2027 |
| Déclaration UE de conformité (annexe V), marquage CE, URL dans `doc_url` | 11/12/2027 |
| Test d'intrusion indépendant ; certificat Authenticode | Avant la première livraison en production |
| Publication des tags de version, pour que chaque avis CSAF passe du statut « interim » à « final » | À chaque version |

## 6. Signaler une vulnérabilité activement exploitée (art. 14)

1. **Sous 24 heures**, alerte précoce au CSIRT coordinateur et à l'ENISA, par la plateforme unique de signalement : produit, versions, États membres concernés s'ils sont connus.
2. **Sous 72 heures**, notification : nature de la vulnérabilité ou de l'incident, mesures correctrices ou d'atténuation, sensibilité de l'information.
3. **Au plus tard 14 jours** après la mise à disposition d'un correctif (vulnérabilité), ou **1 mois** après la notification (incident grave), rapport final.
4. Informer les utilisateurs concernés, et les mesures qu'ils peuvent prendre : avis CSAF, courriel aux contacts des clients.

Pour un incident chez une banque cliente, les régimes DORA, NIS2 et RGPD s'appliquent au client. Le produit fournit les éléments de preuve : journal d'audit chaîné, archive scellée, chronologie des événements.
