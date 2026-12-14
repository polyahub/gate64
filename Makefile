# Copyright 2026 polyahub
# SPDX-License-Identifier: Apache-2.0

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/polyahub/gate64/internal/version.Version=$(VERSION)
PREFIX ?= /usr/local
DESTDIR ?=
# gofmt of the toolchain that go.mod selects, not whatever is on PATH;
# evaluated only by check, so that install works where Go is missing
GOFMT = $(shell go env GOROOT)/bin/gofmt

.PHONY: all build test check e2e install clean

all: build

## build: static binary ./gate64
build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o gate64 ./cmd/gate64

## test: unit tests
test:
	go test ./...

## check: formatting, vet, unit tests and copyright notices
check:
	@test -z "$$($(GOFMT) -l .)" || { $(GOFMT) -l .; echo "gofmt needed"; exit 1; }
	go vet ./...
	go test ./...
	scripts/copyright.sh check

## e2e: end-to-end test in network namespaces (root, IPv6-capable kernel)
e2e: build
	sudo test/e2e.sh ./gate64

## install: binary, systemd unit and (if missing) the configuration file.
## Build first as a normal user: make build && sudo make install
install:
	@test -x gate64 || { echo "gate64 is not built: run 'make build' first"; exit 1; }
	install -D -m 0755 gate64 $(DESTDIR)$(PREFIX)/bin/gate64
	install -d $(DESTDIR)/etc/systemd/system
	sed 's|/usr/local/bin/gate64|$(PREFIX)/bin/gate64|' deploy/systemd/gate64.service >$(DESTDIR)/etc/systemd/system/gate64.service
	@if [ ! -e $(DESTDIR)/etc/gate64/gate64.conf ]; then \
		install -D -m 0640 deploy/gate64.conf.example $(DESTDIR)/etc/gate64/gate64.conf; \
		echo "installed $(DESTDIR)/etc/gate64/gate64.conf"; \
	fi
	@echo "next: systemctl daemon-reload && systemctl enable --now gate64"

clean:
	rm -f gate64
