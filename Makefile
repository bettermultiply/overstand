BINARY_DIR := bin
INSTALL_DIR ?= /usr/local/bin
GO ?= go
GOOS_LINUX := linux
GOARCH ?= $(shell $(GO) env GOARCH)

.PHONY: all build build-host build-guest test vet fmt install uninstall clean rootfs deps

all: vet test build

build: build-host build-guest

build-host:
	@mkdir -p $(BINARY_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BINARY_DIR)/overstand ./cmd/overstand

build-guest:
	@mkdir -p $(BINARY_DIR)
	CGO_ENABLED=0 GOOS=$(GOOS_LINUX) GOARCH=$(GOARCH) $(GO) build -trimpath -ldflags="-s -w" -o $(BINARY_DIR)/standd ./cmd/standd

test:
	$(GO) test -v -race ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

install:
	@test -x $(BINARY_DIR)/overstand || { echo "error: $(BINARY_DIR)/overstand not built; run 'make build' first" >&2; exit 1; }
	@mkdir -p $(INSTALL_DIR)
	install -m 0755 $(BINARY_DIR)/overstand $(INSTALL_DIR)/overstand

uninstall:
	INSTALL_DIR=$(INSTALL_DIR) ./scripts/uninstall.sh

deps:
	INSTALL_DIR=$(INSTALL_DIR) ./scripts/install-deps.sh

rootfs: build-guest
	./scripts/build-guest-image.sh

clean:
	rm -rf $(BINARY_DIR)
