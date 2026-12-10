# IA on-premise

SENTINEL-AGENTIC-FIM qualifie chaque alerte de deux façons complémentaires :

1. **Système expert embarqué** : toujours actif, hors ligne, déterministe (règles, base MITRE ATT&CK, analyse du contenu ajouté). Il ne dépend d'aucun modèle.
2. **Agent d'investigation IA**, optionnel : un modèle de langage hébergé **dans le périmètre de la banque** mène l'enquête en appelant des outils de la plateforme, puis rend un verdict argumenté et sourcé.

Aucune donnée ne quitte la plateforme tant que l'URL du serveur d'inférence est vide.

## Ce que fait l'agent IA

Pour une alerte (automatiquement à partir d'une sévérité choisie, ou à la demande d'un analyste), le modèle dispose de ces outils, **tous en lecture seule** :

| Outil | Rôle |
|---|---|
| `alert_details` | événements, processus, compte, ligne de commande, empreintes, raisons du score, avis du système expert |
| `host_profile` | système, groupe, criticité, propriétaire, capteurs, état du capteur noyau, alertes ouvertes |
| `recent_host_events` | chronologie de l'hôte (jusqu'à 7 jours) |
| `file_history` | versions capturées et différence (secrets masqués, contenu signalé comme non fiable) |
| `hash_reputation` | catalogue IOC / confiance de la banque et prévalence de l'empreinte dans le parc |
| `baseline_status` | état attendu dans la référence signée de l'hôte et dans la référence dorée |
| `change_tickets` | tickets ServiceNow / Jira / manuels couvrant l'hôte et le chemin |
| `similar_alerts` | même chemin ailleurs dans le parc et issue des alertes (campagne, faux positif récurrent) |
| `investigate_host` | vérifications **sur l'hôte**, exécutées par l'agent : état du fichier, sessions, processus, ports en écoute, dernières connexions |

Le modèle rend un JSON validé : verdict, confiance, synthèse, hypothèses, actions ordonnées, techniques MITRE et **faits établis avec leur outil source**. L'analyste peut aussi poser des questions libres sur l'alerte (« Interroger l'IA »).

## Garde-fous

- **Lecture seule** : aucun outil ne modifie le parc, une alerte ou un paramètre ; l'IA ne clôt jamais une alerte.
- **Plancher de sécurité** : un verdict « malveillant » du système expert à 85 % ou plus n'est jamais rétrogradé ; un avis « probablement légitime » de l'IA contraire au système expert est affiché comme désaccord à confirmer.
- **Injection de consignes** : contenus de fichiers et lignes de commande sont présentés au modèle comme données non fiables ; le modèle ne peut de toute façon appeler que des outils en lecture.
- **Confidentialité** : secrets masqués avant envoi ; pseudonymisation optionnelle des hôtes, adresses et comptes (réversible côté plateforme uniquement).
- **Traçabilité** : chaque appel d'outil (arguments, durée, taille, extrait du résultat) est conservé dans l'alerte et visible (« Enquête de l'IA ») ; chaque enquête, question et vérification sur hôte est inscrite au journal d'audit chaîné.
- **Maîtrise des ressources** : nombre d'étapes, délai par appel et enquêtes simultanées plafonnés ; file d'attente.
- **Dégradation** : modèle sans appel d'outils → contexte pré-collecté par la plateforme, réponse unique ; serveur indisponible → l'analyse du système expert reste affichée avec la cause.
- **TLS** : autorité interne du serveur d'inférence configurable ; clé d'API scellée (AES-GCM).

## Serveurs et modèles

Tout serveur compatible avec l'API OpenAI `/v1/chat/completions` : **Ollama**, **vLLM**, **llama.cpp server**, LocalAI, Text Generation Inference, LM Studio, et Azure OpenAI sur point d'accès privé (type « Azure »).

Modèles conseillés (poids ouverts, appel d'outils fiable, bon français) :

| Taille | Modèle | Matériel indicatif | Usage |
|---|---|---|---|
| 7-8 B | Qwen 2.5 7B Instruct, Llama 3.1 8B Instruct | 1 GPU 16 Go, ou CPU (lent) | pilote, faible volume |
| 14 B | **Qwen 2.5 14B Instruct** | 1 GPU 24 Go | recommandé en production |
| 22-32 B | Mistral Small 3 (24B), Qwen 2.5 32B | 1 GPU 48 Go ou 2 × 24 Go | grands parcs, meilleure rédaction |

Une enquête typique : 6 à 10 appels d'outils, 20 à 60 secondes sur GPU (le temps de réponse de l'agent pour les vérifications sur l'hôte inclus).

## Mise en route

```bash
docker compose --profile ia up -d
docker compose exec ollama ollama pull qwen2.5:14b-instruct
```
Puis **Paramètres → Agent IA** : URL `http://ollama:11434/v1` (ou `https://ia.interne.banque/v1`), modèle, éventuellement autorité interne → **Tester la connexion** (modèles servis, latence, sortie JSON, appel d'outils).

Réseau isolé : importer les poids (fichier GGUF et Modelfile, ou répertoire Hugging Face pour vLLM) depuis un support validé par la sécurité ; aucun accès Internet n'est nécessaire à l'exécution.

## Validation

- Tests automatisés avec un serveur d'inférence simulé : boucle d'outils complète, vérification réelle sur l'hôte, appel d'outil renvoyé en texte (llama.cpp), JSON dans un bloc de code, repli sans outils, plancher de sécurité, pseudonymisation (aucun nom d'hôte réel ne parvient au modèle), clé d'API, test de connexion.
- Démonstration sur un agent natif réel : 7 outils, dont 2 vérifications exécutées sur l'hôte, verdict sourcé en 18 s.
- Workflow `e2e-llm` : même enquête contre un **vrai modèle ouvert** (Ollama, Qwen 2.5) sur GitHub Actions. Exécuté avec succès le 10/12/2026 (Qwen 2.5 3B, processeur sans GPU) : le modèle a appelé 7 outils (détails de l'alerte, profil de l'hôte, référence, réputation, événements récents, investigation sur l'hôte, alertes similaires) et rendu un verdict « malveillant » à 96 % en 170 s. À refaire avec le modèle retenu par la banque, sur son matériel.
