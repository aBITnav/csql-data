BINARY := bin/csql-data
VERSION ?= 0.1.0
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X github.com/aBITnav/csql-data/internal/version.Version=$(VERSION) -X github.com/aBITnav/csql-data/internal/version.Commit=$(COMMIT) -X github.com/aBITnav/csql-data/internal/version.Date=$(DATE)

.PHONY: build vet test test-race cover clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/csql-data

vet:
	go vet ./...

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 -cover ./...

cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

clean:
	rm -rf bin dist coverage.out coverage.html
