# Mentions des composants tiers — SENTINEL-AGENTIC-FIM

SENTINEL-AGENTIC-FIM est un produit de **Optimium Nexus LLC**. Le serveur de gestion, la console web, le relais temps réel, le simulateur, les politiques, les règles et la documentation sont des composants propriétaires (voir `LICENSE`).

Les agents installés sur les postes et serveurs redistribuent, **sans modification de leur code source**, les logiciels open source suivants. Ils sont renommés à l'installation pour l'intégration produit ; leurs licences et avis de droit d'auteur sont conservés et livrés dans `/opt/sentinel-fim/LICENSES/` sur chaque poste.

| Composant | Version | Rôle dans le produit | Licence | Source |
|---|---|---|---|---|
| osquery | 5.25.0 | Agent d'intégrité et d'inventaire (`sentinel-fim-agentd`) | Apache-2.0 (choisie ; double licence Apache-2.0 OU GPL-2.0-only) | https://github.com/osquery/osquery |
| Cilium Tetragon | 1.8.0 | Capteur noyau eBPF temps réel (`sentinel-fim-sensor`, `sentinel-fim-sensorctl`) | Apache-2.0 | https://github.com/cilium/tetragon |
| Programmes BPF de Tetragon | 1.8.0 | Chargés dans le noyau par le capteur | GPL-2.0-only OU BSD-2-Clause | https://github.com/cilium/tetragon/tree/main/bpf |
| bpftool (livré avec Tetragon) | — | Outil de chargement BPF | GPL-2.0-only OU BSD-2-Clause | https://github.com/libbpf/bpftool |

Les composants embarqués par ces projets (OpenSSL, Boost, RocksDB, SQLite, Thrift, librairies Go, etc.) restent soumis à leurs propres licences, listées dans les dépôts amont et reproduites dans les fichiers `LICENSES` livrés.

## Obligations respectées

- **Apache-2.0** : copie de la licence et des fichiers NOTICE fournie ; pas d'utilisation des marques « osquery », « Tetragon », « Cilium » ou des logos pour désigner le produit ; mention de l'origine des composants dans ce document.
- **GPL-2.0 (programmes BPF, bpftool)** : redistribués sans modification ; le code source correspondant est publiquement disponible à l'adresse ci-dessus, à la version indiquée (sous-modules `upstream/` de ce dépôt, épinglés au tag de version). Une copie du code source sera fournie sur simple demande pendant trois ans.

Le serveur SENTINEL n'utilise **aucune dépendance tierce** : il est écrit exclusivement avec la bibliothèque standard de Go (licence BSD-3-Clause, The Go Authors).

> Ce document décrit le montage de licences retenu. Il ne constitue pas un avis juridique : faites-le valider par votre conseil en propriété intellectuelle avant la commercialisation.

## Agent natif SENTINEL et IA on-premise

L'agent natif (`sentinel-fim-agent`, Linux et Windows) et le collecteur DMZ sont écrits par Optimium Nexus LLC avec la seule bibliothèque standard de Go (licence BSD-3-Clause de Go, incluse dans tout binaire Go) : ils n'embarquent aucun composant tiers.

Le serveur d'inférence IA (Ollama, vLLM, llama.cpp…) et les poids des modèles ne sont **pas** distribués avec le produit. Le fichier `docker-compose.yml` référence l'image publique `ollama/ollama` (MIT) à titre d'exemple ; la licence de chaque modèle (Apache-2.0 pour Qwen 2.5 et Mistral Small 3, licence communautaire Llama pour Llama 3.1) doit être vérifiée par l'intégrateur.
