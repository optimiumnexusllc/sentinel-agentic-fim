# SENTINEL-AGENTIC-FIM — agent natif pour nœuds Kubernetes (DaemonSet).
# L'image ne contient que l'agent (binaire statique) et nsenter : le conteneur
# copie l'agent sur le nœud puis le lance dans l'espace de montage du nœud, où
# il voit et attribue les modifications des fichiers du nœud.
FROM alpine:3.20
RUN apk add --no-cache util-linux-misc ca-certificates && adduser -D -H -u 65532 nonroot
COPY sentinel-fim-agent /opt/sentinel-fim/sentinel-fim-agent
COPY entrypoint.sh /opt/sentinel-fim/entrypoint.sh
RUN chmod 0755 /opt/sentinel-fim/sentinel-fim-agent /opt/sentinel-fim/entrypoint.sh
LABEL org.opencontainers.image.title="SENTINEL-AGENTIC-FIM agent" org.opencontainers.image.vendor="Optimium Nexus LLC"
ENTRYPOINT ["/opt/sentinel-fim/entrypoint.sh"]
