# Conformité et état de l'art

## 1. Comparatif fonctionnel avec les solutions FIM de référence

| Capacité | Tripwire Enterprise | Qualys FIM | CrowdStrike FileVantage | Netwrix Change Tracker | Wazuh | **SENTINEL-AGENTIC-FIM** |
|---|---|---|---|---|---|---|
| Détection temps réel + attribution « qui/quoi/comment » | ✓ | ✓ | ✓ | ✓ | ✓ (whodata) | ✓ eBPF + audit + osquery, fusion des capteurs |
| Visualiseur de différences de contenu | ✓ Difference Viewer | — | ✓ capture de contenu | ✓ historique | ✓ report_changes | ✓ versions masquées, diff unifié, historique |
| Exclusion des secrets de la capture | — | — | — | — | ✓ nodiff | ✓ nodiff + masquage automatique des valeurs secrètes |
| Analyse du contenu ajouté | — | — | — | — | — | ✓ agent : charges distantes, shells inversés, sudo, PAM, SSH, web shells… |
| Rapprochement avec les changements ITSM | ✓ | ✓ approval ID | — | ✓ boucle fermée | — | ✓ ServiceNow, Jira, régularisation a posteriori |
| Exclusions / fenêtres planifiées récurrentes | ✓ | — | ✓ scheduled exclusions | ✓ | — | ✓ quotidienne, hebdomadaire, Nᵉ jour du mois (Patch Tuesday) |
| Promotion des changements dans la référence | ✓ promote-by-CR / match | — | — | ✓ | — | ✓ manuelle (4 yeux) et automatique par changement approuvé |
| Références signées et versionnées | référence | — | — | ✓ | — | ✓ Ed25519, chaîne de versions, vérifiable OpenSSL |
| Réputation des empreintes | DSR | ✓ MALICIOUS | ✓ threat intel | ✓ 10 Md+ empreintes | — | ✓ catalogue IOC / confiance, recherche rétroactive, apprentissage référence dorée |
| Pages de paiement (PCI 6.4.3 / 11.6.1) | — | — | — | — | — | ✓ inventaire, SRI, en-têtes ; client synthétique (navigateur réel, carte de test, exfiltration) ; CSP + sentinelle en page via collecteur DMZ |
| Références automatiques et dorées (conformité de flotte) | ✓ | — | — | ✓ | — | ✓ référence signée à l'enrôlement ; référence dorée par profil et groupe, score et écarts par hôte |
| SSO entreprise | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ OIDC (Entra ID, ADFS, Okta, Ping, Keycloak), rôles par groupes, MFA attesté |
| Détection des défaillances du contrôle (PCI 10.7.2) | ✓ | ✓ | ✓ | ✓ | partiel | ✓ alerte et clôture automatiques |
| Blocage des écritures | — | — | — | — | — | ✓ mode blocage eBPF (Linux) |
| Rapports réglementaires | ✓ | ✓ | ✓ | ✓ CIS | ✓ | ✓ PCI DSS, DORA, ISO 27001, SWIFT CSCF |
| Qualification d'incident DORA | — | — | — | — | — | ✓ critères 2024/1772, échéances 4 h / 24 h / 72 h / 1 mois |

## 2. Couverture PCI DSS v4.0.1

| Exigence | Mise en œuvre |
|---|---|
| **11.5.2** Mécanisme de détection des modifications, comparaison au moins hebdomadaire | Détection temps réel ; références signées ; contrôle de dérive quotidien ; indicateur « comparé < 7 jours » dans le rapport |
| **10.3.4** FIM sur les journaux d'audit | Détection de troncature et de changement de droits des journaux protégés (sans bruit sur les ajouts) ; sceaux quotidiens signés des segments d'événements de la plateforme |
| **10.3.3 / 10.5.1** Sauvegarde et conservation | Syslog CEF chiffré TLS (RFC 5425) vers le SIEM ; rétention 400 jours par défaut |
| **10.7.2 / 10.7.3** Défaillance des contrôles critiques | Alerte « capteur muet » (seuil configurable), suspendue pendant les fenêtres de maintenance, clôture et traçabilité automatiques au rétablissement |
| **6.4.3** Scripts des pages de paiement | Inventaire, justification écrite obligatoire, autorisation, intégrité SHA-256 et SRI |
| **11.6.1** Détection d'altération des pages de paiement | Analyse périodique (≥ hebdomadaire, défaut 60 min) des scripts et en-têtes « tels que reçus par le navigateur » : HTML servi **et** exécution réelle (client synthétique) ; navigateurs des clients (CSP + sentinelle) via collecteur DMZ, sans exposer le serveur |
| **6.5.1 / 6.5.2** Gestion des changements | Rapprochement ITSM, fenêtres récurrentes, promotion signée |
| **8.2.6** Comptes inactifs | Désactivation automatique après 90 jours (jamais le dernier administrateur) |
| **8.2.8** Inactivité de session | Ré-authentification après 15 minutes |
| **8.3.4** Tentatives invalides | Verrouillage après 6 échecs pendant 30 minutes |
| **8.3.6** Complexité | 12 caractères, 3 classes |
| **8.3.7** Réutilisation | Refus des 4 derniers mots de passe |
| **8.3.9** Rotation | 90 jours si le mot de passe est le seul facteur |
| **8.4.2 / 8.5** MFA | TOTP (RFC 6238) avec QR code, secret chiffré AES-256-GCM, anti-rejeu, activation imposée ; en SSO, second facteur exigé dans le jeton (`amr`/`acr`) |
| **8.2.1 / 8.2.4 / 8.6** Identifiants et cycle de vie | SSO : identité unique du fournisseur, rôles recalculés à chaque connexion, comptes de secours explicites et tracés |
| **10.2.1** Journalisation des actions | Journal d'audit chaîné SHA-256, tête signée |

## 3. Exigences bancaires européennes

| Texte | Mise en œuvre |
|---|---|
| **DORA art. 9** (protection, prévention, séparation des tâches) | Principe des quatre yeux : toute opération qui réduit la surveillance est validée par un second administrateur puis rejouée à l'identique et tracée |
| **DORA art. 10** (détection) | Détection, défaillances de capteurs, sceaux d'intégrité |
| **DORA art. 17-19** + règlement délégué 2024/1772 + RTS JC 2024/33 | Aide à la qualification d'incident majeur et compte à rebours : notification initiale 4 h après qualification (≤ 24 h après détection), rapport intermédiaire 72 h, rapport final 1 mois |
| **Orientations EBA sur les risques TIC** | Séparation des tâches, traçabilité, gestion des changements |
| **ISO/IEC 27001:2022** A.8.9, A.8.15, A.8.16, A.8.32, A.5.15 | Rapport dédié |
| **SWIFT CSCF** 6.2 / 6.4 | Profil SWIFT, rapport dédié |

> Les correspondances et rapports sont des éléments de preuve. La qualification d'un incident DORA et l'attestation de conformité restent de la responsabilité de l'entité et de son évaluateur.
