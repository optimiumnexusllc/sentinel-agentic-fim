# Cible de sécurité — préparation à la CSPN

*Version de travail, préparée pour l'évaluation de Certification de Sécurité de Premier Niveau (ANSSI). L'évaluation elle-même est conduite par un CESTI agréé, choisi par l'éditeur, et ne peut pas être réalisée par l'équipe de développement.*

## 1. Identification

| Élément | Valeur |
|---|---|
| Produit | SENTINEL-AGENTIC-FIM (marque blanche) |
| Version évaluée | La version étiquetée remise au CESTI (`vX.Y.Z`), avec ses empreintes `SHA256SUMS` signées (voir [Signature des livraisons](../SIGNATURE-LIVRAISONS.md)) |
| Éditeur | Optimium Nexus LLC |
| Catégorie CSPN | Détection d'intrusion — contrôle d'intégrité des fichiers et des configurations |

## 2. Description du produit

Plateforme de contrôle d'intégrité (FIM) composée de trois éléments :

- un **serveur** : console web, API, moteur de corrélation, archive scellée ;
- des **agents natifs** sous Linux, Windows et macOS, et des agents osquery ;
- des **connecteurs sans agent** : équipements réseau par SSH, bases de données.

Le produit détecte les modifications des fichiers, du registre, des objets de base de données et des configurations. Il les attribue (programme, compte, session), les évalue (risque, règles, changements approuvés, référentiel Git, provenance logicielle) et lève des alertes. Il conserve enfin une preuve infalsifiable de l'historique.

## 3. Périmètre de l'évaluation

**Inclus** :

- le serveur `sentinel-fim-server` et sa console ;
- l'agent natif Linux `sentinel-fim-agent` ;
- le protocole agent ↔ serveur ;
- l'archive scellée et l'outil `sentinel-fim-sealverify`.

**Exclus**, car environnement ou fonctions optionnelles :

- le système d'exploitation hôte ;
- l'IA locale, l'annuaire et le SSO, le SIEM ;
- l'agent Windows et l'agent macOS : évaluation séparée possible ;
- l'édition osquery/Tetragon ;
- la haute disponibilité.

## 4. Hypothèses sur l'environnement

| Hypothèse | Énoncé |
|---|---|
| H1 — Administrateurs | Les administrateurs de la plateforme sont formés et de confiance. Le principe des quatre yeux est activé. |
| H2 — Serveur | Le serveur est installé sur un système durci (unité systemd fournie), à jour, dans une zone d'administration. |
| H3 — Horloge | Les horloges sont synchronisées (NTP). Une autorité d'horodatage RFC 3161 est configurée pour la preuve à long terme. |
| H4 — Installation de l'agent | L'agent est installé par la commande de la console, qui vérifie l'empreinte de l'autorité, ou par les paquets signés. |
| H5 — Hôte surveillé | Le noyau de l'hôte n'est pas compromis au moment de l'installation de l'agent. L'attestation TPM détecte une compromission ultérieure de la chaîne de démarrage. |

## 5. Biens sensibles

| Bien | Propriétés |
|---|---|
| B1 — Événements et archive | Intégrité, authenticité, disponibilité |
| B2 — Politiques et commandes signées envoyées aux agents | Intégrité, authenticité |
| B3 — Clés : signature du serveur (Ed25519, SLH-DSA), autorité des agents, clés d'agent | Confidentialité, intégrité |
| B4 — Secrets : mots de passe, jetons, clés d'API | Confidentialité |
| B5 — Copies de contenus capturées pour le retour arrière | Confidentialité, intégrité |
| B6 — Configuration de la plateforme (règles, profils, paramètres) | Intégrité |

## 6. Menaces

| Menace | Description |
|---|---|
| M1 — Effacement de traces | Un attaquant ayant compromis un hôte surveillé modifie, supprime ou rejoue des événements pour masquer son action. |
| M2 — Désactivation de l'agent | Un attaquant arrête, désinstalle ou aveugle l'agent. |
| M3 — Usurpation | Un attaquant se fait passer pour le serveur auprès des agents (fausse politique, fausse commande), ou pour un agent auprès du serveur. |
| M4 — Réécriture de l'archive | Un administrateur malveillant réécrit l'historique, puis le signe à nouveau. |
| M5 — Accès illégitime à la console | Vol de session, CSRF, force brute, élévation de privilèges, accès d'un mandant aux données d'un autre. |
| M6 — Commande malveillante | Une commande à distance (retour arrière, mise à jour) est détournée pour écrire hors du périmètre ou écraser un changement légitime. |
| M7 — Divulgation | Fuite de secrets ou de contenus de fichiers sensibles par la console, l'API, l'IA ou le serveur MCP. |

## 7. Fonctions de sécurité

| Fonction | Contre | Mise en œuvre | Preuves |
|---|---|---|---|
| F1 — Canal agent ↔ serveur authentifié | M3 | TLS avec autorité épinglée ; clé de nœud ; politique et commandes signées Ed25519 et vérifiées par l'agent avec la clé épinglée à l'enrôlement ; expiration des commandes | `TestPolicySignature`, e2e-native |
| F2 — Détection de l'arrêt et de l'aveuglement | M2 | Arrêt signalé ; capteur muet → alerte (PCI 10.7.2) ; protection contre l'arrêt sous Windows ; intégrité du binaire de l'agent ; attestation TPM/IMA | e2e-native, `TestAttestationFlow` |
| F3 — Archive scellée | M1, M4 | Segments quotidiens chaînés SHA-256, signés Ed25519 et SLH-DSA (FIPS 205), horodatés RFC 3161 ; vérification hors plateforme | `TestSealsPostQuantumAndTimestamp`, `tools/e2e/seals-tsa.sh`, vecteurs NIST ACVP |
| F4 — Journal d'audit chaîné | M4, M5 | Chaque action d'administration ou d'analyse est chaînée et signée | tests du journal d'audit |
| F5 — Authentification et sessions | M5 | Politique de mot de passe (PCI 8.3), PBKDF2, TOTP obligatoire, verrouillage, inactivité 15 min, anti-CSRF, cookies sécurisés, SSO OIDC, LDAPS | tests d'authentification, ZAP |
| F6 — Contrôle d'accès | M5 | Rôles auditeur, analyste, administrateur ; principe des quatre yeux pour les opérations sensibles ; mandants avec refus par défaut, vérifié sur chaque route | `TestTenantIsolation` |
| F7 — Retour arrière contraint | M6 | Contenu et empreinte dans la politique signée ; chemins limités aux profils ; jamais d'écrasement d'un changement plus récent ; quarantaine réversible | `TestRollback`, e2e-native |
| F8 — Protection des secrets | M7 | Secrets scellés AES-256-GCM ; contenus expurgés à l'affichage ; copie exacte scellée et jamais exposée ; jetons MCP stockés en empreinte | `TestRollbackPlanAndPolicy`, `TestMCPServer` |

## 8. Dossier remis au CESTI

- Code source de la version évaluée et procédure de construction reproductible (`make bundle`).
- Paquets signés : Sigstore, provenance SLSA ([détails](../SIGNATURE-LIVRAISONS.md)).
- Guides : [installation](../DEPLOIEMENT.md), [agents](../AGENTS.md), [preuve à long terme](../PREUVE-LONG-TERME.md), [retour arrière](../RETOUR-ARRIERE.md), [mandants](../MANDANTS.md), [attestation](../ATTESTATION.md).
- Résultats de la dernière intégration continue :
  - tests unitaires et de concurrence ;
  - recettes de bout en bout sur 5 systèmes ;
  - govulncheck, staticcheck, OWASP ZAP ;
  - tenue en charge.
- Matrice de couverture ci-dessus (fonctions → tests).

## 9. Points à traiter avant le dépôt

- Choisir le CESTI et dimensionner la charge : 25 à 35 jours-homme pour une CSPN ; volume à confirmer avec le CESTI.
- Geler la version et l'étiqueter.
- Obtenir le certificat de signature de code Windows.
- Faire réaliser un **test d'intrusion indépendant** préalable, recommandé, puis corriger ses constats.
- Faire relire la présente cible par le CESTI et adapter le périmètre.
