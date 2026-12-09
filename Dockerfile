# SENTINEL-AGENTIC-FIM — management server image.
# © Optimium Nexus LLC.
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY server/ ./server/
RUN cd server && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/sentinel-fim-server ./cmd/sentinel-fim-server \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/sentinel-fim-sim ./cmd/sentinel-fim-sim \
 && mkdir -p /data-skel

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
COPY --from=build --chown=65532:65532 /data-skel /var/lib/sentinel-fim
ENV SAF_DATA=/var/lib/sentinel-fim SAF_LISTEN=:8443 TZ=Europe/Paris
VOLUME ["/var/lib/sentinel-fim"]
EXPOSE 8443
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/sentinel-fim-server"]
