# Haute disponibilité : cluster actif / actif ou actif / passif

SENTINEL-AGENTIC-FIM propose deux niveaux de haute disponibilité :

| | **Cluster** (ce document) | **Secours répliqué** ([DEPLOIEMENT.md](DEPLOIEMENT.md), section 7) |
|---|---|---|
| Nœuds | 3 votants ou plus : 2 serveurs + 1 arbitre, ou 3 serveurs et plus | 2 serveurs |
| Bascule | **automatique** en quelques secondes (ou manuelle, au choix) | manuelle (`ha promote`) |
| Modes | **actif / actif** ou **actif / passif** | actif / passif |
| Double meneur | impossible par construction (majorité, bail) | empêché par les époques |
| Bascule planifiée | `cluster stepdown` | arrêt, promotion, rétrogradation |

<p align="center"><img src="images/cluster.svg" width="100%" alt="Cluster SENTINEL : deux serveurs et un arbitre"></p>

<p align="center"><img src="images/console-bascule-automatique.png" width="49%" alt="Console après la panne du meneur"> <img src="images/terminal-bascule-automatique.png" width="49%" alt="Élection automatique en 4,1 s"></p>

## 1. Principe

Un cluster est formé de **votants** :

- des **serveurs** complets, qui détiennent une copie des données ;
- des **arbitres** facultatifs, qui votent sans rien stocker. Un arbitre est un petit service. Il peut tourner sur une VM modeste, de préférence dans une troisième salle.

Parmi les serveurs, un seul est le **meneur** :

- il est le seul à écrire les données : événements, alertes, références, audit, archive scellée ;
- les autres serveurs, les **suiveurs**, copient en continu ses données toutes les 2 s, par fichier. Un fichier qui ne fait que grandir est copié par sa fin ;
- l'écriture unique garantit une **cohérence forte**. Un historique d'intégrité n'est jamais fusionné ni réconcilié : c'est une exigence de preuve pour un auditeur PCI DSS ou une autorité de contrôle.

Le meneur est **élu**, à la manière de Raft :

- **Majorité.** Un candidat doit recueillir la voix de plus de la moitié des votants (2 sur 3, 3 sur 5).
- **Vote durable.** Chaque voix est écrite sur disque avant d'être donnée, et un votant ne vote qu'une fois par mandat.
- **Données récentes exigées.** Un votant refuse sa voix à un candidat dont les données sont moins récentes que les siennes, ou que les données déjà détenues par deux nœuds.
- **Pré-vote.** Un serveur isolé du réseau ne perturbe pas les autres : il ne relance pas d'élection pour rien.
- **Fidélité au meneur.** Un votant qui a entendu le meneur, ou voté, il y a moins du délai minimal d'élection (3 s) refuse toute autre candidature.
- **Bail du meneur.** Le meneur ne sert que s'il a été confirmé par une majorité depuis moins des trois quarts de ce délai. Sans majorité, il cesse de servir puis redémarre en suiveur, sans rien garder en mémoire.

Ces deux dernières règles combinées rendent **impossible que deux meneurs servent en même temps**, y compris lors d'une coupure réseau.

Un serveur qui revient après une panne apprend le meneur en place et devient son suiveur.

## 2. Actif / actif ou actif / passif

| | Actif / actif | Actif / passif |
|---|---|---|
| Agents | servis par **tous** les serveurs | servis par le meneur ; un suiveur répond « secours » (503, `X-SAF-Role: standby`) et l'agent passe au serveur suivant |
| Console | ouverte sur n'importe quel serveur | sur le meneur ; un suiveur affiche son adresse |
| Fonctionnement | le suiveur relaie chaque requête au meneur par TLS épinglé, avec l'adresse du client signée (HMAC) ; il sert lui-même les paquets d'agents depuis sa copie | le suiveur ne fait que copier |
| Lors d'une bascule | les agents restent sur leur serveur : rien ne change pour eux | les agents trouvent seuls le nouveau meneur |
| Répartiteur de charge | possible (VIP, F5, HAProxy) : tous les serveurs répondent | inutile |

Dans les deux modes :

- la liste des serveurs est transmise aux agents dans leur politique signée (Ed25519) ;
- les événements restent dans la file locale de l'agent tant qu'ils ne sont pas acquittés : une bascule ne perd rien côté agent.

## 3. Mise en place

**Prérequis :**

- Trois machines au moins : deux serveurs et un arbitre, dans des salles différentes si possible.
- Ports ouverts entre tous les nœuds : celui de chaque serveur (8443 par défaut) et celui de l'arbitre (par exemple 8445).
- Horloges synchronisées par NTP : écart de 60 s au plus.
- Les noms de tous les serveurs résolus de la même façon depuis chaque nœud.

Installer le paquet sur chaque machine (`install.sh --no-local-agent`), puis :

```bash
# 1. premier serveur : fonde le cluster avec ses données
sudo sentinel-fim-server-setup cluster init --name production --mode active-active \
     --node fim-paris --member fim-paris=fim-paris.banque.local:8443 \
     --member fim-lyon=fim-lyon.banque.local:8443 --witness arbitre=arbitre.banque.local:8445
#    → /etc/sentinel-fim-server/cluster-join.conf     serveurs (SECRET : canal sûr, puis effacé)
#    → /etc/sentinel-fim-server/cluster-witness.conf  arbitres (clé des votes seulement)

# 2. arbitre (installé normalement)
sudo sentinel-fim-server-setup cluster witness --bundle cluster-witness.conf --node arbitre

# 3. second serveur
sudo sentinel-fim-server-setup cluster join --bundle cluster-join.conf --node fim-lyon

# état, sur n'importe quel nœud
sudo sentinel-fim-server-setup cluster status
```

Options de `cluster init` :

- `--mode` : `active-active` ou `active-passive` ;
- `--failover` : `auto` (défaut) ou `manual`. En mode manuel, aucun **changement** de meneur n'a lieu seul : l'exploitation décide avec `cluster promote`, et la majorité reste exigée. Le dernier meneur reprend en revanche sa place seul après une brève perte de majorité ou un arrêt complet ;
- les réglages fins (`heartbeat_ms`, `election_ms`, `sync_ms`, `max_lag_s`) se lisent dans `cluster.json`.

Ce que font les commandes :

- **`cluster init`** ajoute les noms des serveurs au certificat. Tous les serveurs présentent le même certificat, émis par la même autorité, et les agents épinglent cette autorité. Le serveur fondateur est élu meneur dès qu'un deuxième votant a rejoint.
- **`cluster join`** et **`cluster witness`** **mettent de côté** les données d'un serveur installé seul (`/var/lib/sentinel-fim-server.avant-cluster-…`) : rien n'est effacé. Par sécurité, un nœud qui trouve des données locales jamais copiées depuis le cluster refuse de les écraser.

## 4. Exploitation

| Situation | Ce qui se passe | Action |
|---|---|---|
| Panne du meneur | un suiveur à jour est élu en 3 à 10 s | aucune (bascule `auto`) ; `cluster promote` sur le serveur choisi (bascule `manual`) |
| Retour de l'ancien meneur | il devient suiveur et recopie les données du meneur. `cluster-divergence.log` indique combien d'écritures n'étaient pas encore copiées (souvent zéro) | aucune |
| Maintenance du meneur | — | `cluster stepdown` sur le meneur : un autre serveur est élu, puis l'ancien redémarre en suiveur. Mise à jour : `install.sh` nœud par nœud, les suiveurs d'abord |
| Panne d'un suiveur ou de l'arbitre | le meneur garde sa majorité (2 sur 3) | réparer |
| Coupure réseau | seul le côté majoritaire a un meneur ; l'autre côté cesse de servir | aucune |
| Panne de deux votants sur trois | plus de majorité : aucun meneur, les agents gardent leurs événements | rétablir un votant |
| Suiveur en retard de plus de 60 s | le meneur le signale aux votants : ils lui refusent leur voix (sa copie serait trop ancienne) | `cluster promote --force` si c'est le seul recours, en connaissance de cause : la majorité reste exigée et aucun votant ne vote pour des données plus anciennes que les siennes |
| Arrêt complet (coupure électrique) | au redémarrage, le nœud aux données les plus récentes est élu dès qu'une majorité répond ; un ancien meneur l'emporte sur les copies de son propre mandat | aucune |
| Nœud redémarré | il ne donne aucune voix pendant un délai d'élection (il ne sait plus quel meneur il a entendu) | aucune |

Supervision :

- `GET /healthz` sur chaque nœud donne `role` (`primary` pour le seul meneur), `cluster_role`, `epoch` (mandat), `leader` et `mode` ;
- `cluster status` donne l'état des votants, le retard de copie de chaque suiveur, le bail et les derniers événements ;
- console : **Paramètres → Haute disponibilité**.

## 5. Garanties et limites

**Arrêt ordonné : aucune perte.** Lors d'un `systemctl stop`, d'une mise à jour ou d'un `cluster stepdown`, le meneur refuse les nouvelles requêtes (les agents les gardent et passent à un autre serveur), puis attend qu'un suiveur ait copié tout ce qu'il a écrit, 8 s au plus, avant de s'arrêter.

**Enrôlement d'un agent.** Il n'est acquitté qu'une fois copié par un suiveur (6 s au plus d'attente). L'agent efface son secret après l'enrôlement : sa clé doit survivre à une bascule.

**Panne brutale du meneur (RPO).** La perte se limite aux écritures du meneur faites après la dernière copie de son suiveur, soit 2 s au plus par défaut. Elle est compensée en grande partie :

- l'agent garde ses événements jusqu'à leur acquittement ;
- l'état d'intégrité, scellé sur chaque agent, est revérifié par l'analyse de rattrapage.

Le décompte des écritures non copiées est consigné dans `cluster-divergence.log` de l'ancien meneur : exact après un arrêt ordonné, minimal après un arrêt brutal (la position du meneur est enregistrée toutes les 2 s). Avant toute copie par sa fin, un suiveur vérifie que son fichier est bien le début de celui du meneur ; sinon il le recopie en entier, si bien que deux historiques ne sont jamais mêlés.

**Interruption de service (RTO).** Elle va de 3 à 10 s pour l'élection, plus le démarrage du serveur sur les données copiées (rejeu du journal, quelques secondes). En actif / actif, les requêtes reçues pendant l'élection reçoivent 503 et l'agent les renvoie.

**Écriture unique.** Le meneur porte toute l'écriture. Il tient 10 000 agents ([PERFORMANCE.md](PERFORMANCE.md)). Les suiveurs actifs prennent en charge le TLS, la console et les paquets d'agents. Au-delà de cette capacité, utiliser plusieurs clusters, par exemple un par mandant ([MANDANTS.md](MANDANTS.md)).

**Membres fixes.** La composition est déclarée dans `cluster.json`, identique sur tous les nœuds. Les nœuds comparent son empreinte et refusent un pair configuré autrement. Pour ajouter ou retirer un nœud :

1. modifier `cluster.json` sur tous les nœuds ;
2. redémarrer les nœuds un par un.

**Sécurité des échanges entre nœuds :**

- deux clés sont dérivées du secret du cluster : l'une pour les messages entre nœuds, l'autre pour la copie des données. **Un arbitre ne reçoit que la première** : il ne peut pas lire les données ;
- chaque message est authentifié dans les deux sens par HMAC-SHA-256. Il est lié à son expéditeur et à son destinataire, horodaté (60 s) et à usage unique : il ne peut être ni rejoué, ni présenté à un autre nœud ;
- un vote n'est donné qu'une fois écrit sur disque : si le disque refuse, le nœud ne vote pas ;
- les serveurs épinglent l'autorité du cluster ;
- un arbitre a son propre certificat : seul le HMAC l'authentifie ;
- un client ne peut pas usurper l'adresse relayée par un nœud ;
- l'API locale de chaque nœud reste accessible depuis la machine elle-même seulement.

**Deux serveurs sans arbitre.** Il n'y a pas de majorité possible après une panne. Utiliser le secours répliqué à bascule manuelle (`ha`), ou ajouter un arbitre.

## 6. Recettes

- **Tests unitaires** (`cluster_test.go`), sur un vrai cluster de trois nœuds en TLS, dans un seul processus :
  - élection et copie des données ;
  - relais actif / actif et refus d'une adresse relayée forgée ;
  - panne du meneur : élection du suiveur avec ses données ;
  - retour de l'ancien meneur en suiveur, sans double meneur ;
  - perte de majorité : le meneur isolé se retire.

  S'y ajoutent l'authentification (rejeu, horloge, corps modifié, expéditeur usurpé), les règles de vote et la réparation des journaux coupés.
- **Recette `e2e-cluster`**, sur trois machines réelles (la machine de recette et deux VM) avec un agent réel :
  - fondation et jointure ;
  - relais actif / actif ;
  - panne du meneur et élection automatique en moins de 30 s ;
  - l'agent continue sur le nouveau meneur ;
  - retour de l'ancien meneur ;
  - bascule planifiée ;
  - perte puis retour de la majorité.
