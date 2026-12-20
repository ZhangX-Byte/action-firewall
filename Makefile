.PHONY: build-ui build test up down

build-ui:
	cd web && npm ci --no-audit --no-fund && npm run build
	rm -rf internal/webui/dist/*
	cp -R web/dist/* internal/webui/dist/

build: build-ui
	go build -o bin/action-firewall ./cmd/action-firewall
	go build -o bin/demo-backend ./cmd/demo-backend

test:
	go vet ./...
	go test -race ./...

up:
	docker compose up --build -d

down:
	docker compose down -v
