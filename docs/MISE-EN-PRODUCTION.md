# Préparation au déploiement

**Statut au 23/12/2026, version 1.9.0 : prêt pour un pilote et la recette chez le client. Pas encore pour une mise en production bancaire.**

Le produit est complet et ses 16 recettes de bout en bout passent sur des machines réelles : Linux, Windows, macOS, Kubernetes, haute disponibilité, 10 000 agents. Il reste huit étapes bloquantes, listées en section 2. Elles relèvent de la sécurité, de la recette chez le client et de l'industrialisation, pas du développement.

## 1. Ce qui est démontré

| Domaine | Preuve |
|---|---|
| Serveur, console, moteur, agents, IA, conformité | 32 suites de tests automatisés (détecteur de concurrence actif), parc simulé de 16 hôtes |
| Agent natif Linux | exécuté réellement contre le serveur : enrôlement, détection temps réel attribuée au processus (écritures, **créations et suppressions** avec empreinte du programme), changement fait agent arrêté, référence signée automatique de 1 400 fichiers, capture de contenu, investigations ; installation par la commande de la console avec TLS épinglé |
| Gestion des agents | exécutée réellement sur l'agent Linux : politique signée appliquée, commandes signées (diagnostic, analyse, **mise à jour à distance 1.2.0 → 1.2.1** avec vérification d'empreinte), télémétrie, alerte d'arrêt du service, alerte d'altération de l'état scellé, effacement du secret d'enrôlement |
| Agent natif Windows | **exécuté réellement** sur Windows Server 2022 et 2025 (recette `e2e-native`, GitHub Actions, 10/12/2026) : installation par la commande de la console sous PowerShell 5.1, détection NTFS temps réel, **écriture attribuée au programme** (`powershell.exe`, compte `runneradmin`, audit 4663), registre, commande signée de diagnostic, **protection contre l'arrêt vérifiée** (un administrateur local ne peut pas arrêter le service), levée par commande signée, changement fait agent arrêté, désinstallation avec retrait des entrées d'audit |
| Serveur tout-en-un | recette `e2e-server` réussie sur Ubuntu 22.04, 24.04 et 24.04 arm64 (machines systemd réelles) : installation en une commande, réinstallation idempotente, compte initial à usage unique, agent déployé par la console sur le serveur lui-même et détection attribuée, sauvegarde, mise à jour avec sauvegarde préalable, retour arrière, restauration, désinstallation ; durcissement systemd « 3.8 OK » ; rôle Ansible exécuté (idempotent) |
| Recettes GitHub Actions (10/12/2026) | `ci`, `e2e-server`, `e2e-native` (Ubuntu 22.04, 24.04, 24.04 arm64, Windows Server 2022, 2025), `e2e-linux-ebpf` (Ubuntu 22.04, 24.04), `e2e-llm`, `e2e-windows` (édition osquery sous Windows Server 2022 et 2025, osquery 5.24.1 officiel) : **toutes réussies** |
| Édition osquery sous Windows | corrigée le 10/12/2026. Le binaire renommé (marque blanche) démarrait en mode shell interactif, car osquery choisit son mode selon le nom du fichier, et plantait en service (0xc0000374). Cause isolée en recette par comparaison avec le binaire nommé `osqueryd.exe`. Correction : lancement explicite en démon (`-D`), comme sous Linux, désormais contrôlé en CI |
| Agent osquery réel | enrôlement, détection, référence de 6 646 fichiers vérifiée avec OpenSSL, dérive |
| SSO OIDC, MFA QR code | parcours complet et 9 attaques refusées ; QR code décodé par deux lecteurs indépendants |
| Pages de paiement | client synthétique Chromium réel, sentinelle dans trois navigateurs réels via le collecteur DMZ |
| IA on-premise | boucle d'outils complète sur un agent réel ; **validée avec un vrai modèle ouvert** (Qwen 2.5 3B via Ollama, recette `e2e-llm`, 10/12/2026) : 7 outils appelés par le modèle, verdict « malveillant » à 96 % sur un binaire système modifié hors fenêtre, en 170 s sur un processeur sans GPU |
| Conformité des politiques | options osqueryd et TracingPolicy Tetragon validées contre les sources épinglées |

## 2. Bloquant avant production

| # | Action | Responsable | État au 23/12/2026 |
|---|---|---|---|
| 1 | Rendre le dépôt **privé** | Optimium Nexus | ❌ le dépôt GitHub est **public** : code propriétaire et documentation interne exposés. GitHub → Settings → Danger Zone. |
| 2 | **Publier la version** : étiquette `v1.9.0` | Optimium Nexus | ✅ publiée le 23/12/2026 ([v1.9.0](https://github.com/optimiumnexusllc/sentinel-agentic-fim/releases/tag/v1.9.0)) : paquets, SHA256SUMS signé Sigstore, provenance SLSA, SBOM ; **non signée** (Authenticode, GPG, Apple : étape 3) |
| 3 | **Signature de code** : Authenticode pour Windows, GPG pour rpm et deb, notarisation Apple | Optimium Nexus | ⚠️ **intégrée** au workflow `release` (Azure Artifact Signing, GPG, Developer ID + notarisation) ; reste à fournir les moyens de l'éditeur, puis `SAF_SIGN_REQUIRED=1` : [SIGNATURE-LIVRAISONS.md](SIGNATURE-LIVRAISONS.md) |
| 4 | **Test d'intrusion indépendant** : serveur, console, API agents, collecteur DMZ, agents, MCP | prestataire qualifié (PASSI en France) | ❌ non réalisé. Revues internes faites : govulncheck à 0, staticcheck, OWASP ZAP, fuzzing, revue de sécurité. Elles ne le remplacent pas (PCI DSS 11.4, CRA classe II). |
| 5 | Recette sur les **images de référence de la banque** (RHEL et Windows durcis, EDR, proxy, PKI) | banque + intégrateur | ❌ à planifier : `sudo ./install.sh`, puis `sentinel-fim-server-setup check` |
| 6 | **Exclusions croisées avec l'EDR** et l'antivirus de la banque | banque | ❌ à faire pendant la recette |
| 7 | Certificat TLS du serveur émis par la **PKI de la banque** | banque | ❌ `SAF_TLS_CERT` / `SAF_TLS_KEY` |
| 8 | **Signalement CRA (art. 14)** : compte sur la plateforme de l'ENISA, astreinte 24 h | Optimium Nexus | ❌ **obligation déjà en vigueur** depuis le 11/09/2026 ([CRA.md](CRA.md), section 6) |

Si l'IA on-premise est activée : validation du modèle sur le matériel de la banque (recette `e2e-llm` avec le modèle retenu, revue des réponses par le SOC).

## 3. Recommandé avant généralisation

- **Tenue en charge** : 10 000 agents par serveur mesurés ([PERFORMANCE.md](PERFORMANCE.md)). Le cluster à bascule automatique (actif / actif ou actif / passif, [HAUTE-DISPONIBILITE.md](HAUTE-DISPONIBILITE.md)) et le secours répliqué actif / passif sont livrés ; ce dernier passe sa recette ([DEPLOIEMENT.md](DEPLOIEMENT.md), section 7). Au-delà, plusieurs serveurs par mandant.
- **Sauvegarde et PRA** du répertoire de données, avec un test de restauration. Protection de `data/keys` (HSM à terme) et chiffrement du disque, qui sert aussi à la [mise hors service](MISE-HORS-SERVICE.md).
- **Supervision** : `/healthz` et les alertes de santé dans l'outil de supervision de la banque ; syslog TLS vers le SIEM.
- **Procédures** :
  - comptes de secours, SSO obligatoire, quatre yeux ;
  - secrets d'enrôlement par groupe ;
  - réponse à incident (PCI DSS 12.10, DORA).
- **Déploiement progressif** : un groupe pilote de 10 à 50 hôtes pendant deux semaines, puis le réglage du bruit, puis des vagues ([LIVRAISON-1.9.0.md](LIVRAISON-1.9.0.md)).
- **Documentation contractuelle** :
  - SLA de support ;
  - politique de correctifs ([SECURITY.md](../SECURITY.md) : support jusqu'en décembre 2031) ;
  - plan de réversibilité ;
  - clauses DORA art. 30.
- **CRA, avant le 11/12/2027** :
  - mandataire dans l'Union ;
  - évaluation des risques ;
  - organisme notifié (classe II) ;
  - déclaration UE de conformité et marquage CE.

## 4. Critères de passage en production

1. Tous les workflows de recette verts, rapports archivés.
2. Pilote sans incident d'exploitation (CPU, mémoire, disque des hôtes) et taux de faux positifs accepté par le SOC.
3. Rapport de test d'intrusion sans vulnérabilité critique ou haute ouverte.
4. Binaires et paquets signés ; empreintes publiées.
5. PV de recette signé par la banque (RSSI, production, conformité PCI).
