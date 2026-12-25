export PATH := .bin:${PATH}

help:
	@cat Makefile | grep '^[^ ]*:' | grep -v '^\.bin/' | grep -v '.SILENT:' | grep -v help | sed 's/:.*#/#/' | column -s "#" -t

test:  # runs all tests
	go test ./...

lint:  # runs golangci-lint
	golangci-lint run ./...

vulncheck:  # scans for known vulnerabilities
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

gen: .bin/goimports .bin/mockgen  # generates mocks
	./generate-mocks.sh

.bin/goimports: Makefile
	GOBIN=$(shell pwd)/.bin go install golang.org/x/tools/cmd/goimports@latest

.bin/mockgen:
	go build -o .bin/mockgen go.uber.org/mock/mockgen

.DEFAULT_GOAL := help
