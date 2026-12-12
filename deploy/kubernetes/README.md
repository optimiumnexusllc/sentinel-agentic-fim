# Agent SENTINEL-AGENTIC-FIM pour Kubernetes

Un agent par nœud, en DaemonSet privilégié. Le conteneur copie l'agent sur le nœud (`/var/lib/sentinel-fim-k8s`) et le lance dans l'espace de montage du nœud (`nsenter`). L'agent y voit les fichiers réels du nœud et les processus de tous les pods (`hostPID`).

Construction de l'image (agent statique) :

```bash
(cd server && CGO_ENABLED=0 go build -trimpath -o ../deploy/kubernetes/sentinel-fim-agent ./cmd/sentinel-fim-agent)
docker build -t registry.banque.local/sentinel-fim-agent:1.9.0 deploy/kubernetes
docker push registry.banque.local/sentinel-fim-agent:1.9.0
```

Le manifeste se télécharge dans la console (**Configuration → Déploiement → Kubernetes**). Il contient le secret d'enrôlement du groupe, l'autorité épinglée et les serveurs ; il est réservé aux administrateurs et la génération est tracée. Ensuite :

```bash
kubectl apply -f sentinel-fim-agent-kubernetes.yaml
kubectl -n sentinel-fim rollout status ds/sentinel-fim-agent
```

Voir [docs/KUBERNETES.md](../../docs/KUBERNETES.md).
