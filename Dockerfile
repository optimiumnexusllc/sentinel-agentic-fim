# SENTINEL-AGENTIC-FIM — container images.
# © Optimium Nexus LLC.
#   docker build -t saf-server .                      serveur (distroless, sans client synthétique)
#   docker build --target server-browser -t saf-server-browser .   serveur + Chromium (client synthétique)
#   docker build --target collector -t saf-collector .             collecteur DMZ
FROM golang:1.24-alpine AS build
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
RUN apt-get update && apt-get install -y --no-install-recommends chromium ca-certificates fonts-dejavu-core tzdata \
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
