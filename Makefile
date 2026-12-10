VERSION := $(shell grep -oP 'Version = "\K[^"]+' server/internal/saf/brand.go)
OSQUERY_VERSION  ?= 5.25.0
TETRAGON_VERSION ?= v1.8.0

.PHONY: build test run demo agent-linux docker clean

build:
	cd server && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o ../bin/ ./cmd/...

test:
	cd server && go vet ./... && go test ./...

run: build
	./bin/sentinel-fim-server -data ./data -listen :8443 -public-host localhost

demo: build
	@echo "Console : https://localhost:8443 — secret : Console → Paramètres → Secrets d'enrôlement"
	./bin/sentinel-fim-sim -server https://localhost:8443 -secret "$(SECRET)" -hosts 16

upstream/osquery.tar.gz:
	curl -fL -o $@ https://github.com/osquery/osquery/releases/download/$(OSQUERY_VERSION)/osquery-$(OSQUERY_VERSION)_1.linux_x86_64.tar.gz
upstream/tetragon.tar.gz:
	curl -fL -o $@ https://github.com/cilium/tetragon/releases/download/$(TETRAGON_VERSION)/tetragon-$(TETRAGON_VERSION)-amd64.tar.gz

agent-linux: upstream/osquery.tar.gz upstream/tetragon.tar.gz
	packaging/build-linux-agent.sh upstream/osquery.tar.gz upstream/tetragon.tar.gz dist

docker:
	docker build --target server -t sentinel-agentic-fim:$(VERSION) .
	docker build --target server-browser -t sentinel-agentic-fim-browser:$(VERSION) .
	docker build --target collector -t sentinel-agentic-fim-collector:$(VERSION) .

clean:
	rm -rf bin dist
