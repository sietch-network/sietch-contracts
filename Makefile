SIETCH_CORE := ../sietch-core
BINDINGS_ABI := $(SIETCH_CORE)/bindings/abi
K8S_BASE := $(SIETCH_CORE)/deploy/k8s/base

.PHONY: build test fmt check abi signatures gas sync-abi sync-k8s rust-check tools-build clean help

help:
	@echo "Usage: make <target>"
	@echo ""
	@echo "Primary targets:"
	@echo "  build         fmt + compile + abi + signatures + gas + sync-abi + sync-k8s + rust-check"
	@echo "  check         Same as build but with --force compile, tests included (use before PR)"
	@echo ""
	@echo "Individual steps:"
	@echo "  fmt           forge fmt"
	@echo "  test          forge test -vvv"
	@echo "  abi           Export abi/*.abi.json from Foundry artifacts"
	@echo "  signatures    Generate signatures/<selector> files for Otterscan"
	@echo "  gas           forge snapshot (.gas-snapshot)"
	@echo "  sync-abi      Copy abi/*.abi.json to sietch-core/bindings/abi/"
	@echo "  sync-k8s      Regenerate sietch-core/deploy/k8s/base/core/04a-otterscan-signatures.yaml"
	@echo "  rust-check    cargo check -p sietch-bindings + workspace check in sietch-core"
	@echo "  tools-build   Build release binaries (tools/sietch-abi, tools/sietch-verify)"
	@echo "                Run after changing source under tools/. Requires Rust toolchain."
	@echo ""
	@echo "Maintenance:"
	@echo "  clean         forge clean + remove abi/*.abi.json and signatures/"
	@echo "                WARNING: run 'make build' afterwards to regenerate committed files"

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
	@tools/sietch-abi export-abi

signatures:
	@tools/sietch-abi export-signatures

gas:
	@forge snapshot

sync-abi:
	@mkdir -p $(BINDINGS_ABI)
	@cp abi/*.abi.json $(BINDINGS_ABI)/
	@echo "synced ABIs to $(BINDINGS_ABI)/"

sync-k8s:
	@echo "regenerating Otterscan signatures ConfigMap..."
	@tools/sietch-abi gen-configmap > $(K8S_BASE)/core/04a-otterscan-signatures.yaml
	@echo "wrote $(K8S_BASE)/core/04a-otterscan-signatures.yaml"

rust-check:
	@echo ""
	@echo "verifying Rust bindings against exported ABIs..."
	@cd $(SIETCH_CORE) && cargo check -p sietch-bindings --quiet
	@cd $(SIETCH_CORE) && cargo check --quiet
	@echo "Rust bindings OK"

tools-build:
	@echo "building tools/sietch-abi..."
	@cargo build --release --manifest-path tools/sietch-abi-cli/Cargo.toml --quiet
	@cp tools/sietch-abi-cli/target/release/sietch-abi tools/sietch-abi
	@echo "building tools/sietch-verify..."
	@cargo build --release --manifest-path tools/sietch-verify-cli/Cargo.toml --quiet
	@cp tools/sietch-verify-cli/target/release/sietch-verify tools/sietch-verify
	@echo "tools/sietch-abi and tools/sietch-verify updated"

clean:
	forge clean
	rm -rf abi/*.abi.json signatures/
