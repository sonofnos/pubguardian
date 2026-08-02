DART ?= dart
IMAGE ?= pubguardian

.PHONY: help install scan scan-json scan-sarif sbom build docker

help: ## Show available targets
	@echo "Targets:"
	@echo "  install     Activate pubguardian from this repo"
	@echo "  scan        Run a text scan"
	@echo "  scan-json   Write results.json"
	@echo "  scan-sarif  Write results.sarif"
	@echo "  sbom        Write sbom.cdx.json"
	@echo "  build       Compile a native binary to build/pubguardian"
	@echo "  docker      Build the pubguardian docker image"

install: ## Activate pubguardian globally from this repo
	$(DART) pub global activate --source path .

scan: ## Run a text scan
	pubguardian scan

scan-json: ## Write results.json
	pubguardian scan --format json --output results.json

scan-sarif: ## Write results.sarif
	pubguardian scan --format sarif --output results.sarif

sbom: ## Write sbom.cdx.json
	pubguardian scan --format cyclonedx --output sbom.cdx.json

build: ## Compile a native binary
	mkdir -p build
	$(DART) compile exe bin/pubguardian.dart -o build/pubguardian

docker: ## Build the docker image
	docker build -t $(IMAGE):latest .
