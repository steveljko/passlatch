# passlatch server. Requires Go; `image` and `compose-*` use podman by
# default (CONTAINER=docker to switch).

VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
CONTAINER ?= podman
COMPOSE   ?= $(CONTAINER) compose
IMAGE     ?= localhost/passlatch
PLATFORMS ?= linux/amd64,linux/arm64
LDFLAGS   := -s -w -X main.version=$(VERSION)

.PHONY: web run test test-postgres lint vuln build image image-multiarch compose-sqlite compose-postgres compose-down clean

run: ## run the server locally with a ./data directory and text logs
	PASSLATCH_DATA_DIR=./data PASSLATCH_LOG_FORMAT=text PASSLATCH_PUBLIC_URL=http://localhost:8080 \
		go run -ldflags "$(LDFLAGS)" ./cmd/passlatch serve

test: ## unit, integration and end-to-end tests (SQLite; Postgres too if PASSLATCH_TEST_DATABASE_URL is set)
	go test -race ./...

test-postgres: ## start a throwaway Postgres container and run every test against both databases
	$(CONTAINER) rm -f passlatch-test-pg >/dev/null 2>&1 || true
	$(CONTAINER) run -d --rm --name passlatch-test-pg -e POSTGRES_PASSWORD=test -p 55432:5432 docker.io/library/postgres:18-alpine
	until $(CONTAINER) exec passlatch-test-pg pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 1
	PASSLATCH_TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:55432/postgres?sslmode=disable' go test -race -count=1 ./...; \
		status=$$?; $(CONTAINER) rm -f passlatch-test-pg >/dev/null; exit $$status

lint: ## golangci-lint (with gosec) and govulncheck
	golangci-lint run ./...
	govulncheck ./...

vuln:
	govulncheck ./...

web: ## build the front end and copy it in for embedding
	cd web && npm ci --no-audit --no-fund && npm run build
	find internal/web/dist -mindepth 1 ! -name .gitkeep -delete
	cp -R web/dist/. internal/web/dist/

build: web ## static binary in bin/ with the front end embedded
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/passlatch ./cmd/passlatch

image: ## container image for the local architecture
	$(CONTAINER) build --format docker -f deploy/Containerfile --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

image-multiarch: ## multi-arch manifest (podman); with docker use buildx
	$(CONTAINER) build --format docker --platform $(PLATFORMS) --manifest $(IMAGE):$(VERSION) \
		-f deploy/Containerfile --build-arg VERSION=$(VERSION) .

compose-sqlite: image ## passlatch + SQLite volume
	cd deploy && $(COMPOSE) --profile sqlite up -d

compose-postgres: image ## passlatch + Postgres, with generated secrets
	cd deploy && ./gen-secrets.sh && $(COMPOSE) --profile postgres up -d

compose-down:
	cd deploy && $(COMPOSE) --profile sqlite --profile postgres down

clean:
	rm -rf bin
