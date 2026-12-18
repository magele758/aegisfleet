.PHONY: build build-linux-amd64 test vet docs-check check

build:
	mkdir -p bin
	go build -trimpath -ldflags="-s -w" -o bin/aegisfleet ./cmd/aegisfleet

build-linux-amd64:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/aegisfleet-linux-amd64 ./cmd/aegisfleet

test:
	go test -race ./...

vet:
	go vet ./...

docs-check:
	python3 scripts/validate_docs.py --all

check: vet docs-check test
