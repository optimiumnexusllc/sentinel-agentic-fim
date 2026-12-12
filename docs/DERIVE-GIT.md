# Dérive Git : le dépôt comme état attendu

Les équipes d'exploitation versionnent leurs configurations dans Git : fichiers déployés par Ansible, Puppet, Salt ou Terraform, ou copiés tels quels. Une **source Git** relie un répertoire d'une branche revue au répertoire correspondant d'un ensemble de serveurs. La plateforme compare alors en continu l'état réel à l'état attendu.

| Situation | Ce que fait la plateforme |
|---|---|
| Fichier modifié sur l'hôte, **identique à la branche** | Déploiement reconnu : événement autorisé (`git:<commit>`) avec le commit, son auteur et son message, sans alerte |
| Fichier modifié, **différent de la branche** | Dérive : +25 au risque, « Différent de la version Git attendue », avec le commit de référence |
| Fichier versionné **supprimé** de l'hôte | +15 au risque |
| Fichier **absent du dépôt** dans un répertoire suivi | +10 au risque, « Fichier absent du dépôt Git de référence » |

Ces écarts s'ajoutent aux autres critères (changement approuvé, heures ouvrées, processus, règles) et peuvent lever une alerte.

## Contrôle de dérive

À chaque synchronisation (intervalle de la source, ou bouton **Synchroniser et contrôler**), le serveur demande aux agents les empreintes de tout le répertoire suivi. Il dresse ensuite, hôte par hôte, la liste des fichiers :

- **modifiés** : contenu différent de la branche ;
- **absents de l'hôte** : présents dans Git, pas sur le serveur ;
- **hors Git** : présents sur le serveur, pas dans le dépôt.

Seuls les écarts nouveaux depuis le contrôle précédent produisent des événements. Cette vérification complète couvre aussi les modifications faites pendant que l'agent était arrêté.

## Lecture du dépôt

Le serveur utilise le client `git` du système (paquet `git`, à installer sur le serveur) :

- **clone nu**, sans copie de travail : aucun fichier du dépôt n'est écrit en clair sur le serveur, les liens symboliques ne sont pas suivis ;
- historique limité aux 500 derniers commits, ce qui suffit à retrouver le dernier commit de chaque fichier ;
- configuration de l'utilisateur et du système ignorée, crochets (hooks) désactivés, protocoles limités à `https` et `ssh` ;
- au plus 20 000 fichiers de 32 Mio chacun par source.

| Accès | Configuration |
|---|---|
| HTTPS | Jeton d'accès en lecture seule. Il est stocké chiffré et transmis à git par l'environnement, jamais sur la ligne de commande. Compte : `x-access-token` (GitHub, Gitea) ; un jeton GitLab fonctionne de la même façon. |
| SSH | Clé de la plateforme (la même que pour les équipements réseau), affichée dans la console : à déclarer comme clé de déploiement en lecture seule. La clé d'hôte du serveur Git est épinglée à la première connexion. |

`http://` et `file://` sont refusés. La variable `SAF_TEST_GIT_FILE=1` admet `file://` pour les recettes seulement.

## Correspondance des chemins

| Champ | Exemple |
|---|---|
| Branche de référence | `main`, `production` |
| Répertoire dans le dépôt | `roles/nginx/files` (vide : racine du dépôt) |
| Répertoire sur les hôtes | `/etc/nginx` ou `C:\inetpub\conf` |
| Hôtes concernés | `srv-web-*`, `group:paiement`, `*` |

Le fichier `roles/nginx/files/conf.d/paiement.conf` du dépôt correspond à `/etc/nginx/conf.d/paiement.conf` sur les hôtes. Sous Windows, la comparaison des chemins ignore la casse.

**Prérequis.** Le répertoire des hôtes doit être couvert par un profil FIM pour que les modifications soient vues en temps réel. Le contrôle de dérive, lui, interroge les agents directement.

## Gouvernance

La désactivation et la suppression d'une source passent par le principe des quatre yeux quand il est actif. Chaque création, modification, synchronisation et suppression est inscrite au journal d'audit.
