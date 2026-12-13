# Tenue en charge

## Mesure

`sentinel-fim-load` simule un parc d'agents avec le protocole osquery TLS, celui que parlent tous les agents. Il procède en deux temps :

1. **enrôlement** du parc ;
2. **cycle de chaque agent** à son propre rythme : configuration, requêtes à distance, puis envoi d'événements d'intégrité.

```bash
sentinel-fim-load -server https://fim.banque.local:8443 -ca ca.pem -secret <secret d'enrôlement> \
  -agents 10000 -duration 5m -interval 60s -events 2 -report rapport.json
```

L'outil renvoie un code d'erreur si les seuils sont dépassés : 0,1 % d'erreurs et p99 des envois d'événements à 2 s. La recette `perf` (GitHub Actions) l'exécute chaque semaine et à chaque version sur un serveur à 4 cœurs : 10 000 agents pendant 5 minutes.

## Résultat de référence

Mesure de référence : machine de 2 cœurs partagés entre le serveur et le générateur, 10 000 agents, une période de 60 s, 2 événements par période, 2 min 30 de régime établi.

| Opération | Requêtes | Erreurs | p95 | p99 |
|---|---|---|---|---|
| Enrôlement | 10 000 | 0 | 115 ms | 145 ms |
| Configuration, requêtes à distance | 30 732 chacune | 0 | — | — |
| Envoi d'événements | 30 732 | 0 | 168 ms | 1,09 s |

Débit d'événements : 341/s. Mémoire résidente du serveur : 1,1 Go.

Seconde mesure, le 13/12/2026, avec le script exact de la recette `perf` : même machine de 2 cœurs, 10 000 agents, **5 minutes complètes** de régime établi.

| Opération | Requêtes | Erreurs | p95 | p99 |
|---|---|---|---|---|
| Enrôlement (10 000 agents en 3,7 s) | 10 000 | 0 | 125 ms | 175 ms |
| Configuration | 52 561 | 0 | 1 ms | 83 ms |
| Requêtes à distance | 52 561 | 0 | 1 ms | 44 ms |
| Envoi d'événements | 52 561 | 0 | 1 ms | 26 ms |

Débit : 105 122 événements, soit 350/s. Taux d'erreur : 0. Pic de mémoire du serveur : 824 Mo. Base après 5 minutes : 727 Mo.

Recette `perf` sur GitHub Actions (13/12/2026, commit `848069c`, Ubuntu 24.04) : enrôlement des 10 000 agents en 7,5 s, 52 564 requêtes de chaque type, **0 erreur**, p99 de 32 ms (configuration), 10 ms (requêtes à distance) et **8 ms (envoi d'événements)**. Débit de 350 événements/s. Pic de mémoire du serveur : 857 Mo.

## Optimisations apportées pour cette échelle

| Optimisation | Effet |
|---|---|
| Index des événements par identifiant et fenêtre récente par hôte | Dédoublonnage et fusion à coût constant, au lieu d'un parcours de l'anneau de 250 000 événements |
| Index de l'alerte ouverte par hôte et chemin ; index des captures de contenu par hôte | Plus de parcours de toutes les alertes ni de toutes les captures |
| Index des requêtes à distance en attente par hôte | La relève des agents, toutes les quelques secondes, ne parcourt plus toutes les requêtes |
| Fiche de l'hôte persistée au plus toutes les 10 minutes lors de la relève de configuration | Journal allégé |
| Références à l'enrôlement collectées en requêtes groupées (20 chemins par requête) | 3 requêtes au lieu de 53 par hôte |
| Collecte automatique du contexte d'alerte suspendue au-delà de 30 requêtes en attente sur un hôte | Pas d'engorgement lors d'une tempête d'alertes |
| Requêtes techniques purgées après 7 jours | Mémoire stable |

Ensemble, ces optimisations rendent le moteur **7 fois plus rapide** : de 969 µs à 137 µs par événement sur un parc de 2 000 hôtes (`go test -bench BenchmarkIngest ./internal/saf`).

## Profilage

`SAF_PPROF=127.0.0.1:6060` expose le profileur Go. Seule une adresse de bouclage est acceptée, et l'option est réservée à la mesure des performances.
