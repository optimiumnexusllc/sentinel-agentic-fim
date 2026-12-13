# SENTINEL-AGENTIC-FIM — container images.
# © Optimium Nexus LLC.
#   docker build -t saf-server .                      serveur (distroless, sans client synthétique)
#   docker build --target server-browser -t saf-server-browser .   serveur + Chromium (client synthétique)
#   docker build --target collector -t saf-collector .             collecteur DMZ
#   make docker-allinone                                           serveur + Chromium + tous les agents
FROM golang:1.26.12-alpine AS build
WORKDIR /src
COPY server/ ./server/
RUN cd server && for c in sentinel-fim-server sentinel-fim-sim sentinel-fim-collector; do \
      CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/$c ./cmd/$c || exit 1; done \
 && mkdir -p /data-skel /spool-skel

FROM gcr.io/distroless/static-debian12:nonroot AS collector
COPY --from=build /out/sentinel-fim-collector /usr/local/bin/
COPY --from=build --chown=65532:65532 /spool-skel /var/lib/sentinel-fim-collector
VOLUME ["/var/lib/sentinel-fim-collector"]
EXPOSE 8445
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/sentinel-fim-collector"]

FROM debian:12-slim AS server-browser
RUN apt-get update && apt-get install -y --no-install-recommends chromium ca-certificates curl fonts-dejavu-core tzdata \
 && rm -rf /var/lib/apt/lists/* && useradd -r -u 65532 -m saf
COPY --from=build /out/sentinel-fim-server /out/sentinel-fim-sim /usr/local/bin/
COPY --from=build --chown=65532:65532 /data-skel /var/lib/sentinel-fim
ENV SAF_DATA=/var/lib/sentinel-fim SAF_LISTEN=:8443 TZ=Europe/Paris SAF_BROWSER=/usr/bin/chromium
VOLUME ["/var/lib/sentinel-fim"]
EXPOSE 8443
USER saf
ENTRYPOINT ["/usr/local/bin/sentinel-fim-server"]

FROM gcr.io/distroless/static-debian12:nonroot AS server
COPY --from=build /out/sentinel-fim-server /out/sentinel-fim-sim /usr/local/bin/
COPY --from=build --chown=65532:65532 /data-skel /var/lib/sentinel-fim
ENV SAF_DATA=/var/lib/sentinel-fim SAF_LISTEN=:8443 TZ=Europe/Paris
VOLUME ["/var/lib/sentinel-fim"]
EXPOSE 8443
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/sentinel-fim-server"]

# Tout-en-un : serveur, client synthétique (Chromium) et tous les agents natifs
# servis par la console (construits au préalable par « make agents »).
FROM server-browser AS allinone
COPY --chown=root:root build/agents/ /opt/sentinel-fim-server/agents/
ENV SAF_AGENTS_DIR=/opt/sentinel-fim-server/agents
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/usr/bin/curl", "-fsk", "https://127.0.0.1:8443/healthz"]
