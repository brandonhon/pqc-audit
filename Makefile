BINARY  := pqc-audit
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
DIST    := dist
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
# Writes rsrc_windows_*.syso, which go build links into Windows binaries.
WINRES := go run github.com/tc-hib/go-winres@v0.3.3 simply --arch amd64,arm64 --manifest none --icon assets/icons/app.ico

.DEFAULT_GOAL := help
.PHONY: help build run run-headless test smoke cover lint fmt cross icons winres-release site site-serve clean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "; printf "Usage: make <target>\n\nTargets:\n"} /^[a-zA-Z_-]+:.*## / {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build for this machine into dist/
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o $(DIST)/$(BINARY)$(shell go env GOEXE) .

run: build ## Build and start, opening the browser
	./$(DIST)/$(BINARY)

run-headless: build ## Build and start without a browser (prints the private link)
	./$(DIST)/$(BINARY) -no-browser

test: ## Run the tests with the race detector
	go test -race -count=1 ./...

smoke: ## Run the real local audit on this machine as a test (fails if a check crashes)
	PQC_SMOKE=1 go test -count=1 -run TestLocalAuditSmoke -v ./internal/audit

cover: ## Run the tests and print coverage per package
	go test -count=1 -cover ./...

lint: ## gofmt check, go vet, and golangci-lint if installed
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed on:"; gofmt -l .; exit 1; }
	go vet ./...
	@if command -v golangci-lint >/dev/null; then golangci-lint run ./...; else echo "golangci-lint not installed; skipped"; fi

fmt: ## Format the code
	gofmt -w .

cross: ## Build for Linux, macOS and Windows (amd64 + arm64) into dist/
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "  $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags '$(LDFLAGS)' \
			-o $(DIST)/$(BINARY)-$$os-$$arch$$ext . || exit 1; \
	done

icons: ## Regenerate the icons in assets/icons and the Windows .exe icon (needs python3, fontTools, Pillow)
	python3 tools/make_icons.py
	python3 tools/make_png_icons.py
	cp -f assets/icons/favicon.svg web/static/favicon.svg
	$(WINRES)

winres-release: ## Add VERSION and the product name to the .exe resources (release builds; don't commit the result)
	$(WINRES) --file-version $(VERSION:v%=%) --product-version $(VERSION:v%=%) --product-name "PQC Audit" \
		--file-description "PQC Audit" --copyright "Apache License 2.0" --original-filename pqc-audit.exe

site: ## Assemble the website (site/ plus the icons) into dist/site
	rm -rf $(DIST)/site
	mkdir -p $(DIST)/site/icons
	cp -R site/. $(DIST)/site/
	cp assets/icons/*.svg assets/icons/png/app-icon-180.png $(DIST)/site/icons/

site-serve: site ## Preview the website at http://localhost:8000
	python3 -m http.server 8000 --bind 127.0.0.1 -d $(DIST)/site

clean: ## Remove build output
	rm -rf $(DIST)
