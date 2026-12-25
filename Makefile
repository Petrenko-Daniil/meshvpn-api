GO ?= go
GOWORK ?= off
GOFLAGS ?= -mod=readonly
export GOWORK GOFLAGS

PG_TEST_DATABASE_URL ?= postgres://postgres:devonly@127.0.0.1:55433/meshvpn_test?sslmode=disable
PG_TEST_REDIS_URL ?= redis://127.0.0.1:56380
PG_TEST_CACHE_STORE ?= redis

.PHONY: check check-pg build vet test

check: build vet test

check-pg: build vet
	DATABASE_URL="$(PG_TEST_DATABASE_URL)" CACHE_STORE="$(PG_TEST_CACHE_STORE)" REDIS_URL="$(PG_TEST_REDIS_URL)" $(GO) test ./...

build:
	$(GO) build ./...

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...
