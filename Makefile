.PHONY: verify lint test build tidy test-docker vectors
verify: lint test build
lint:
	golangci-lint run ./...
test:
	go test ./...
build:
	go build ./...
tidy:
	go mod tidy
test-docker:
	docker build -f Dockerfile.test -t burnside/license-go-test .
# Regenerate testdata/vectors/vectors.json with fresh ephemeral keys (re-keys; no private key is written).
vectors:
	go run ./internal/vectorgen
