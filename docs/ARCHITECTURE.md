# Architecture

## Composants

| Composant | Binaire | Rôle | Licence |
|---|---|---|---|
| Serveur de gestion | `sentinel-fim-server` | API agents, moteur, console, rapports | Propriétaire |
| Relais temps réel | `sentinel-fim-relay` | Synchronise la politique eBPF, transmet les événements noyau | Propriétaire |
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

Sévérité : ≥ 80 critique, ≥ 60 élevée, ≥ 40 moyenne. Une modification couverte par un changement est plafonnée à 15. Le seuil d'alerte par défaut est 40.

## Stockage

- Objets de configuration et alertes : en mémoire, persistés par un **journal en ajout seul** compacté en instantané à chaque démarrage (`data/db/`).
- Événements : segments JSONL quotidiens immuables (`data/db/events/`), anneau mémoire des 250 000 plus récents, purge selon la rétention (400 jours par défaut, au-delà des 12 mois exigés par PCI DSS 10.5.1).
- Journal d'audit chaîné : `data/audit.jsonl`.
- Clés : `data/keys/signing-ed25519.pem` (signature), `data/tls/` (PKI interne des agents).

**Sauvegarde** : copier le répertoire de données serveur arrêté, ou faire un instantané du volume. Protéger `data/keys` comme un secret de production (HSM recommandé à terme).

## Sécurité

- TLS 1.2+ uniquement, suites ECDHE-AES-GCM/ChaCha20 ; PKI interne générée ou certificat de la banque.
- Installation des agents avec **épinglage de l'empreinte de la CA** avant tout envoi de secret.
- Mots de passe PBKDF2-SHA256 (600 000 itérations) ; politique de complexité ; verrouillage après 5 échecs ; changement obligatoire au premier accès.
- Sessions HttpOnly, Secure, SameSite=Strict, expiration à 30 min d'inactivité / 8 h ; en-tête anti-CSRF obligatoire sur les écritures.
- CSP stricte (aucun script en ligne dans la console), HSTS, X-Frame-Options DENY.
- RBAC à trois rôles ; toutes les actions sensibles sont tracées dans le journal d'audit chaîné.
- Requêtes en direct limitées aux `SELECT`, réservées aux administrateurs, désactivables.
- Export CSV protégé contre l'injection de formules.
