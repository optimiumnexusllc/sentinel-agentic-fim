# Préparation au déploiement

**Statut : prêt pour un pilote et la recette chez le client ; pas encore pour une mise en production bancaire.**
Le produit est complet fonctionnellement et testé dans l'environnement de développement. Les étapes ci-dessous restent à franchir ; elles relèvent de la recette, de la sécurité et de l'industrialisation, pas du développement de fonctions.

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

| # | Action | Responsable | Comment |
|---|---|---|---|
| 1 | Rendre le dépôt **privé**, archiver les rapports des recettes (faites : toutes réussies) | Optimium Nexus | GitHub → Settings → Danger Zone ; publication par étiquette `v1.4.0` (workflow `release`) |
| 2 | Recette sur les **images de référence de la banque** (RHEL/Windows durcis, EDR, proxy, PKI), serveur compris | banque + intégrateur | `sudo ./install.sh` puis `sentinel-fim-server-setup check` et `status`, `sentinel-fim-agent selftest`, `SAF_DRY_RUN=1`, `sentinel-fim-relay -preflight`, `tools/e2e/safctl.py` |
| 3 | **Signature de code** des agents Windows (Authenticode) et des paquets rpm/deb (GPG) | Optimium Nexus | certificat de signature de l'éditeur, variables `SAF_SIGN_*` |
| 4 | **Test d'intrusion indépendant** (serveur, console, API agents, collecteur DMZ, agents) | prestataire qualifié (PASSI en France) | périmètre et rapport conservés pour PCI DSS 11.4 |
| 5 | Exclusions croisées avec l'**EDR/antivirus** de la banque | banque | exclure les binaires SENTINEL de l'analyse comportementale, et réciproquement |
| 6 | Choix et validation du **modèle IA** sur le matériel de la banque | banque | workflow `e2e-llm` avec le modèle retenu, mesure de latence, revue des réponses par le SOC |
| 7 | Certificat TLS du serveur émis par la **PKI de la banque** | banque | `SAF_TLS_CERT` / `SAF_TLS_KEY` |

## 3. Recommandé avant généralisation

- **Tenue en charge** : le stockage embarqué est dimensionné pour quelques milliers d'agents ; au-delà, prévoir le connecteur PostgreSQL et la haute disponibilité (non livrés).
- **Sauvegarde et PRA** du répertoire de données, test de restauration ; protection de `data/keys` (HSM à terme).
- **Supervision** : `/healthz` et les alertes de santé intégrées dans l'outil de supervision de la banque ; envoi syslog TLS vers le SIEM.
- **Procédures** : rôles et comptes de secours (SSO obligatoire), quatre yeux, gestion des secrets d'enrôlement par groupe, réponse à incident (PCI DSS 12.10, DORA).
- **Déploiement progressif** : un groupe pilote (10 à 50 hôtes) pendant deux semaines, réglage du bruit (profils, exclusions, fenêtres de maintenance), puis vagues.
- **Documentation contractuelle** : SLA de support, politique de correctifs, plan de réversibilité.

## 4. Critères de passage en production

1. Tous les workflows de recette verts, rapports archivés.
2. Pilote sans incident d'exploitation (CPU, mémoire, disque des hôtes) et taux de faux positifs accepté par le SOC.
3. Rapport de test d'intrusion sans vulnérabilité critique ou haute ouverte.
4. Binaires et paquets signés ; empreintes publiées.
5. PV de recette signé par la banque (RSSI, production, conformité PCI).
