GO ?= go
STATICCHECK ?= staticcheck
FUZZTIME ?= 2s
FUZZWORKERS ?= 2

.PHONY: build gnome-extension check test test-debug test-race lint fuzz-short integration check-docs bench verify

test: check
	$(GO) test ./...

build:
	mkdir -p bin
	GOOS=linux CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o bin/tam .

gnome-extension:
	mkdir -p bin
	cd desktop/tam-vpn@tam.local && zip -FS ../../bin/tam-vpn.shell-extension.zip metadata.json extension.js

test-debug: check
	$(GO) test -tags tamdebug ./...

test-race: check
	$(GO) test -race ./...
	$(GO) test -race -tags tamdebug ./...

# Format all Go sources, including tagged files, and validate repository changes.
check:
	$(GO) run ./tools/check

lint: check
	$(GO) vet ./...
	$(GO) vet -tags tamdebug ./...
	$(STATICCHECK) ./...
	$(STATICCHECK) -tags tamdebug ./...

fuzz-short: check
	GO='$(GO)' FUZZTIME='$(FUZZTIME)' FUZZWORKERS='$(FUZZWORKERS)' sh scripts/fuzz-short.sh

integration: check
	@command -v iperf3 >/dev/null || printf '%s\n' 'Skipping the iperf3 integration test because iperf3 is not in PATH.'
	$(GO) test -race -tags integration ./tests/integration/... ./internal/daemon
	$(GO) test -race -tags integration,tamdebug ./tests/integration/... ./internal/daemon

check-docs:
	$(GO) run ./tools/check -docs-only

bench: check
	$(GO) test -run '^$$' -bench 'Benchmark(DataCodec|Transport)$$' -benchmem ./internal/wire ./internal/session/...
	$(GO) test -run '^$$' -bench '^BenchmarkDataBothDirections$$' -benchmem ./internal/sim

verify: lint test-race check-docs
