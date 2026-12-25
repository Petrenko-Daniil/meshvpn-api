GO ?= go
GOWORK ?= off
GOFLAGS ?= -mod=readonly
export GOWORK GOFLAGS

.PHONY: check build vet test

check: build vet test

build:
	$(GO) build ./...

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...
