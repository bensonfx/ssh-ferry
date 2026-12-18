GO ?= go
BINDIR ?= $(HOME)/.local/bin
VERSION ?= dev
BUILD = $(GO) build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$(VERSION)"
PLATFORMS = darwin-arm64 darwin-amd64 linux-arm64 linux-amd64
BINARIES = $(addprefix dist/ssh-ferry-,$(PLATFORMS))

ASSETS = $(BINARIES) $(addsuffix .tar.gz,$(BINARIES)) dist/README.md dist/config.example.json

.PHONY: all install test race bench release clean
all:
	CGO_ENABLED=0 $(BUILD) -o ssh-ferry .
	ln -sf ssh-ferry ssh-proxy-wrapper

install: all
	@set -eu; \
	mkdir -p "$(BINDIR)"; \
	tmp=$$(mktemp "$(BINDIR)/.ssh-ferry.XXXXXX"); \
	trap 'rm -f "$$tmp"' EXIT; \
	install -m 700 ./ssh-ferry "$$tmp"; \
	cmp ./ssh-ferry "$$tmp"; \
	"$$tmp" --version; \
	test ! -d "$(BINDIR)/ssh-ferry"; \
	mv -f "$$tmp" "$(BINDIR)/ssh-ferry"

test:
	$(GO) vet ./...
	CGO_ENABLED=0 $(GO) test -timeout 60s ./...

race:
	$(GO) test -race -timeout 90s ./...

bench:
	$(GO) test -run '^$$' -bench . -benchmem ./...

release: $(BINARIES)
	$(GO) run ./internal/bundle $(BINARIES)
	cp README.md config.example.json dist/
	cd dist && shasum -a 256 $(notdir $(ASSETS)) > SHA256SUMS

.PHONY: FORCE
FORCE:

dist/ssh-ferry-%: FORCE
	mkdir -p dist
	GOOS=$(word 1,$(subst -, ,$*)) GOARCH=$(word 2,$(subst -, ,$*)) CGO_ENABLED=0 $(BUILD) -o $@ .

clean:
	rm -f ssh-ferry ssh-proxy-wrapper $(ASSETS) dist/SHA256SUMS

.PHONY: openssh-test
openssh-test: all
	SSH_FERRY_OPENSSH_TEST=1 $(GO) test -run '^TestOpenSSH$$' -v -count=1 .
