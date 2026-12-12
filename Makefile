VERSION := $(shell grep -oP 'Version = "\K[^"]+' server/internal/saf/brand.go)
OSQUERY_VERSION  ?= 5.25.0
TETRAGON_VERSION ?= v1.8.0

.PHONY: build test run demo agents bundle install-server deploy agent-linux docker docker-allinone clean

build:
	cd server && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o ../bin/ ./cmd/...

test:
	cd server && go vet ./... && go test ./...

run: build
	./bin/sentinel-fim-server -data ./data -listen :8443 -public-host localhost

demo: build
	@echo "Console : https://localhost:8443 — secret : Console → Paramètres → Secrets d'enrôlement"
	./bin/sentinel-fim-sim -server https://localhost:8443 -secret "$(SECRET)" -hosts 16

# Agents natifs (Linux deb/rpm/tar.gz amd64+arm64, Windows zip/MSI)
agents:
	packaging/native/build-native-agent.sh build/agents

# Paquet serveur tout-en-un (serveur + console + tous les agents + installeur)
bundle: agents
	SAF_AGENTS_PREBUILT=build/agents packaging/server/build-server-bundle.sh dist $(or $(ARCH),amd64 arm64)

# Installation locale depuis le paquet de l'architecture courante
HOST_ARCH := $(shell uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
install-server:
	$(MAKE) bundle ARCH=$(HOST_ARCH)
	tar -C build -xzf dist/sentinel-agentic-fim-server-$(VERSION)-linux-$(HOST_ARCH).tar.gz
	sudo build/sentinel-agentic-fim-server-$(VERSION)-linux-$(HOST_ARCH)/install.sh $(INSTALL_ARGS)

# Déploiement tout-en-un de ce clone (construction, installation, mise à jour) :
#   make deploy ARGS="--public-host fim.banque.local --env-label PRODUCTION"
deploy:
	sudo ./deploy.sh $(ARGS)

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

# Image tout-en-un : serveur + Chromium (client synthétique) + tous les agents
docker-allinone: agents
	docker build --target allinone -t sentinel-agentic-fim-allinone:$(VERSION) .

clean:
	rm -rf bin dist build
