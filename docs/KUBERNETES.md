# Kubernetes

## Ce qui est surveillé

Sur chaque nœud, profil intégré **« Kubernetes — nœuds »** (groupe `kubernetes`) :

| Chemin | Pourquoi |
|---|---|
| `/etc/kubernetes/manifests/` | pods statiques : lancés par le kubelet sans passer par l'API ni les contrôles d'admission |
| `/etc/kubernetes/*.conf`, `/etc/kubernetes/pki/`, `/var/lib/kubelet/pki/` | accès et PKI du plan de contrôle et du kubelet |
| `/var/lib/kubelet/config.yaml`, `/etc/systemd/system/kubelet.service.d/` | configuration du kubelet |
| `/etc/containerd/`, `/etc/crio/`, `/etc/docker/daemon.json` | runtime de conteneurs |
| `/etc/cni/net.d/`, `/opt/cni/bin/` | réseau des conteneurs |

S'y ajoutent le socle Linux, et tout chemin ajouté au profil, par exemple les volumes `hostPath` de données.

**Règles intégrées.**
- Pod statique déposé : alerte critique (T1610, T1053.007).
- PKI ou kubeconfig du plan de contrôle modifiés : sévérité haute (T1552.004).

## Le pod auteur

Quand le programme qui modifie un fichier tourne dans un conteneur, l'agent lit les métadonnées du runtime sur le nœud, sans appel à l'API Kubernetes :
- containerd : annotations CRI du bundle OCI ;
- CRI-O : annotations du conteneur ;
- Docker : configuration et étiquettes du conteneur.

L'événement porte alors l'espace de noms, le pod, le conteneur et l'image. La recherche des événements accepte `espace/pod`, le nom du conteneur ou l'image. Le même contexte s'applique aux hôtes Docker hors Kubernetes : nom du conteneur et image.

## Déploiement

**Le DaemonSet** (`hostPID`, `hostNetwork`, privilégié, `system-node-critical`, tolère tous les nœuds) :
1. copie l'agent dans `/var/lib/sentinel-fim-k8s` du nœud ;
2. y écrit la configuration à partir du secret Kubernetes ;
3. lance l'agent dans l'espace de montage du nœud.

L'enrôlement et la clé d'agent sont conservés sur le nœud.

**Mise à jour.** Par l'image (`kubectl set image` ou nouveau manifeste). La commande signée de mise à jour ne s'applique pas à un agent déployé en DaemonSet : l'image a priorité au redémarrage du pod.

Construction de l'image et manifeste : [deploy/kubernetes](../deploy/kubernetes/README.md).

## Recette

`e2e-kubernetes` monte un vrai cluster kind de deux nœuds. Les étapes vérifiées :
1. Le manifeste est généré par la console, et un agent est joint sur chaque nœud.
2. Un pod `busybox` monte `/etc/kubernetes/manifests` en `hostPath` et y dépose un pod statique : alerte critique.
3. Le même pod écrit dans un volume de données : l'événement est attribué au pod `default/evil`, conteneur `writer`, image `busybox:1.36`.
