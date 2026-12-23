.PHONY: build-ui build build-full test up down

VERSION ?= dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS  = -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(DATE)

build-ui:
	cd web && npm ci --no-audit --no-fund && npm run build
	rm -rf internal/webui/dist/*
	cp -R web/dist/* internal/webui/dist/

build: build-ui
	go build -o bin/action-firewall ./cmd/action-firewall
	go build -o bin/demo-backend ./cmd/demo-backend

# Build a standalone static single binary with the real compiled Web Console embedded.
build-full: build-ui
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/action-firewall ./cmd/action-firewall

test:
	go vet ./...
	go test -race -timeout 40m ./...

up:
	docker compose up --build -d

down:
	docker compose down -v
