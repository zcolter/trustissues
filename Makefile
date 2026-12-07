.PHONY: build test lint vuln scan ci

build:
	go build -trimpath -o trustissues ./cmd/trustissues

test:
	go test -race -coverpkg=./internal/... -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

lint:
	golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

scan: build
	./trustissues workflows . --fail-on low
	./trustissues aws --file testdata/aws --fail-on none
	./trustissues workflows testdata/workflows --fail-on none

ci: lint test vuln scan
