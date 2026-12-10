# Architecture

## Composants

| Composant | Binaire | Rôle | Licence |
|---|---|---|---|
| Serveur de gestion | `sentinel-fim-server` | API agents, moteur, console, rapports | Propriétaire |
| Relais temps réel | `sentinel-fim-relay` | Synchronise la politique eBPF, transmet les événements noyau | Propriétaire |
| Collecteur DMZ | `sentinel-fim-collector` | Reçoit sur Internet les rapports CSP et de la sentinelle en page ; relevé par le serveur (connexion sortante) | Propriétaire |
| Client synthétique | intégré au serveur (Chromium piloté par DevTools) | Charge les pages de paiement, saisit une carte de test, observe scripts et destinations | Propriétaire (Chromium : BSD, installé par le système) |
| Simulateur | `sentinel-fim-sim` | Parc de démonstration, tests de charge | Propriétaire |
| Agent d'intégrité | `sentinel-fim-agentd` | osquery 5.25.0 non modifié, renommé | Apache-2.0 |
| Capteur noyau | `sentinel-fim-sensor`, `-sensorctl` | Tetragon 1.8.0 non modifié, renommé | Apache-2.0 / GPL-2.0 (BPF) |

Le serveur n'utilise que la bibliothèque standard de Go : aucune dépendance tierce à auditer ou à mettre à jour.

## Flux de données

1. **Enrôlement** — l'agent présente le secret de son groupe (production, recette, SWIFT…) et reçoit une clé de nœud ; seule son empreinte est stockée côté serveur.
2. **Configuration** — le serveur compile les profils FIM applicables (plateforme + groupe) en configuration osquery (`file_paths`, `exclude_paths`, requêtes planifiées) avec ETag ; et en `TracingPolicy` eBPF pour le relais.
3. **Événements** — `file_events` (inotify/FSEvents), `ntfs_journal_events`, `process_file_events` (audit), registre Windows, événements eBPF (`security_file_permission`, `security_mmap_file`, `security_path_truncate`).
4. **Moteur** —
   - déduplication (plusieurs notifications d'une même écriture) ;
   - **fusion multi-capteurs** : l'empreinte vient d'osquery, l'attribution du processus de l'eBPF ou de l'audit ;
   - classification par profil (catégorie, criticité 1-4), exclusions ;
   - rapprochement avec les changements approuvés ;
   - score de risque explicable, règles (ajuster / escalader / supprimer), MITRE ATT&CK ;
   - **décision d'alerte différée de 15 s** quand l'attribution est attendue, pour décider sur l'information complète ;
   - regroupement des alertes par hôte + chemin (fenêtre configurable).
5. **Agent d'analyse** — synthèse, verdict, hypothèses et actions issus d'une base de connaissances par technique ; pour les alertes élevées et critiques, requêtes distribuées autonomes (état du fichier, sessions, processus, ports, connexions) dont les résultats sont résumés dans l'alerte. Enrichissement optionnel par un LLM hébergé dans le périmètre de la banque.
6. **Notifications** — SSE vers la console, webhooks, syslog CEF.

## Fonctions de conformité (v2)

- **Capture de contenu** : sur modification d'un fichier texte d'un profil « contenu », le serveur demande à l'agent la collecte du seul fichier concerné (requête `carves` à égalité stricte, jamais de motif). Les valeurs secrètes sont masquées avant écriture, l'archive brute est détruite, la version est comparée à la précédente (algorithme de Myers) et les lignes ajoutées sont inspectées. À la signature d'une référence, le contenu initial des fichiers texte éligibles (≤ 300 fichiers, ≤ 20 Mo) est capturé.
- **Versions de référence** : chaque promotion crée une version signée dont le manifeste contient l'empreinte du manifeste parent et la liste des changements acceptés (justification, ticket, auteur).
- **Quatre yeux** : la requête d'origine est conservée telle quelle puis rejouée par le routeur interne avec l'identité du demandeur après validation d'un autre administrateur. Actif dès qu'il existe deux administrateurs.
- **Santé (10.7.2)** : contrôle chaque minute ; délai de grâce après redémarrage du serveur ; fenêtre de maintenance respectée.
- **Journaux (10.3.4)** : instantané toutes les 2 minutes (taille, inode, droits) des journaux protégés ; même inode et taille en baisse ⇒ troncature.
- **Sceaux** : à chaque changement de jour (UTC), le segment d'événements de la veille est haché, chaîné et signé (`data/seals.jsonl`).
- **Pages de paiement** : récupération de la page et des scripts externes (≤ 3 Mo), normalisation des jetons dynamiques des scripts en ligne, comparaison au dernier état observé, alertes via les règles `rul_pay_*` ; point de réception CSP public `/csp/{jeton}` limité à 120 rapports/min.
- **Instance unique** : verrou exclusif sur le répertoire de données.

## Barème de risque (0-100)

| Facteur | Points |
|---|---|
| Criticité du chemin (1 à 4) | × 12 (× 6 pour une lecture) |
| Actif métier critique (≥ 3) | + 5 |
| Aucun changement approuvé | + 20 |
| Hors heures ouvrées | + 10 |
| Processus interpréteur ou réseau (bash, python, curl, powershell, certutil…) | + 10 |
| Suppression d'un fichier critique | + 10 |
| Règles | − 100 à + 100 |
| Empreinte de confiance | − 30 |
| Empreinte malveillante connue | risque 100, critique, même pendant un changement |
| Contenu suspect dans les lignes ajoutées | + 15 par constat, sévérité au moins élevée |

Sévérité : ≥ 80 critique, ≥ 60 élevée, ≥ 40 moyenne. Une modification couverte par un changement est plafonnée à 15. Le seuil d'alerte par défaut est 40.

## Stockage

- Objets de configuration et alertes : en mémoire, persistés par un **journal en ajout seul** compacté en instantané à chaque démarrage (`data/db/`).
- Événements : segments JSONL quotidiens immuables (`data/db/events/`), anneau mémoire des 250 000 plus récents, purge selon la rétention (400 jours par défaut, au-delà des 12 mois exigés par PCI DSS 10.5.1).
- Journal d'audit chaîné : `data/audit.jsonl`.
- Clés : `data/keys/signing-ed25519.pem` (signature), `data/tls/` (PKI interne des agents).

**Sauvegarde** : `sentinel-fim-server-setup backup` (quotidienne par défaut : arrêt de quelques secondes, archive des données, des clés et de la configuration), ou instantané du volume. Protéger `data/keys` comme un secret de production (HSM recommandé à terme).

## Sécurité

- TLS 1.2+ uniquement, suites ECDHE-AES-GCM/ChaCha20 ; PKI interne générée ou certificat de la banque.
- Installation des agents avec **épinglage** : clé publique du serveur pour le script Linux (`curl --pinnedpubkey`), autorité vérifiée dans la chaîne pour Windows (vérificateur compilé), empreinte de la CA avant tout envoi de secret. Le serveur présente la chaîne complète.
- **SSO OpenID Connect** : flux Authorization Code + PKCE S256, état lié au navigateur par cookie, nonce, signature du jeton vérifiée sur le JWKS (RS256/384/512, PS256, ES256/384 ; `none` et HMAC refusés), émetteur, audience, `azp`, expiration ; points d'accès HTTPS uniquement ; secret client scellé AES-GCM.
- Mots de passe PBKDF2-SHA256 (600 000 itérations) ; politique de complexité ; verrouillage après 5 échecs ; changement obligatoire au premier accès.
- MFA TOTP (secret chiffré AES-256-GCM, clé dérivée HKDF), anti-rejeu, enrôlement par QR code généré par le serveur (aucune bibliothèque ni service tiers) ; historique de 4 mots de passe ; verrouillage 30 min après 6 échecs.
- Client synthétique : un navigateur par analyse, profil jetable, extensions et synchronisation désactivées, DevTools en boucle locale uniquement, services d'arrière-plan du navigateur désactivés (à compléter par un filtrage au proxy sortant) ; exécuter le serveur sous un compte non root pour conserver le bac à sable Chromium.
- Collecteur DMZ : aucune donnée de la banque, aucune connexion vers l'interne ; relève par jeton (comparaison en temps constant) et liste de réseaux autorisés ; limites de débit par IP et par jeton, tampon disque borné.
- Sessions HttpOnly, Secure, SameSite=Strict, expiration à 15 min d'inactivité / 8 h ; en-tête anti-CSRF obligatoire sur les écritures.
- CSP stricte (aucun script en ligne dans la console), HSTS, X-Frame-Options DENY.
- RBAC à trois rôles ; toutes les actions sensibles sont tracées dans le journal d'audit chaîné.
- Requêtes en direct limitées aux `SELECT`, réservées aux administrateurs, désactivables.
- Export CSV protégé contre l'injection de formules.
