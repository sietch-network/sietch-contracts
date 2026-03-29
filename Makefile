SIETCH_CORE := ../sietch-core
BINDINGS_ABI := $(SIETCH_CORE)/bindings/abi
K8S_DEVNET := $(SIETCH_CORE)/deploy/k8s/devnet

.PHONY: build test fmt check abi signatures gas sync-abi sync-k8s rust-check clean help

help:
	@echo "Usage: make <target>"
	@echo ""
	@echo "Primary targets:"
	@echo "  build       fmt + compile + abi + signatures + gas + sync-abi + sync-k8s + rust-check"
	@echo "  check       Same as build but with --force compile, tests included (use before PR)"
	@echo ""
	@echo "Individual steps:"
	@echo "  fmt         forge fmt"
	@echo "  test        forge test -vvv"
	@echo "  abi         Export abi/*.abi.json from Foundry artifacts"
	@echo "  signatures  Generate signatures/<selector> files for Otterscan"
	@echo "  gas         forge snapshot (.gas-snapshot)"
	@echo "  sync-abi    Copy abi/*.abi.json to sietch-core/bindings/abi/"
	@echo "  sync-k8s    Regenerate sietch-core/deploy/k8s/devnet/04a-otterscan-signatures.yaml"
	@echo "  rust-check  cargo check -p sietch-bindings + workspace check in sietch-core"
	@echo ""
	@echo "Maintenance:"
	@echo "  clean       forge clean + remove abi/*.abi.json and signatures/"
	@echo "              WARNING: run 'make build' afterwards to regenerate committed files"

build: fmt
	forge build
	@$(MAKE) --no-print-directory abi
	@$(MAKE) --no-print-directory signatures
	@$(MAKE) --no-print-directory gas
	@$(MAKE) --no-print-directory sync-abi
	@$(MAKE) --no-print-directory sync-k8s
	@$(MAKE) --no-print-directory rust-check
	@echo ""
	@echo "build complete: artifacts + ABIs + signatures + gas + K8s + Rust bindings"

test:
	forge test -vvv

fmt:
	forge fmt

check: fmt
	forge build --force
	@$(MAKE) --no-print-directory abi
	@$(MAKE) --no-print-directory signatures
	@$(MAKE) --no-print-directory gas
	forge test -vvv
	@$(MAKE) --no-print-directory sync-abi
	@$(MAKE) --no-print-directory sync-k8s
	@$(MAKE) --no-print-directory rust-check
	@echo ""
	@echo "check complete: build + ABIs + signatures + gas + tests + K8s + Rust bindings"

abi:
	@bash scripts/export-abi.sh

signatures:
	@bash scripts/export-signatures.sh

gas:
	@forge snapshot

sync-abi:
	@mkdir -p $(BINDINGS_ABI)
	@cp abi/*.abi.json $(BINDINGS_ABI)/
	@echo "synced ABIs to $(BINDINGS_ABI)/"

sync-k8s:
	@echo "regenerating Otterscan signatures ConfigMap..."
	@bash scripts/gen-otterscan-configmap.sh > $(K8S_DEVNET)/04a-otterscan-signatures.yaml
	@echo "wrote $(K8S_DEVNET)/04a-otterscan-signatures.yaml"

rust-check:
	@echo ""
	@echo "verifying Rust bindings against exported ABIs..."
	@cd $(SIETCH_CORE) && cargo check -p sietch-bindings --quiet
	@cd $(SIETCH_CORE) && cargo check --quiet
	@echo "Rust bindings OK"

clean:
	forge clean
	rm -rf abi/*.abi.json signatures/
