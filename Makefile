SIETCH_CORE := ../sietch-core
BINDINGS_ABI := $(SIETCH_CORE)/bindings/abi
K8S_BASE := $(SIETCH_CORE)/deploy/k8s/base

.PHONY: build test fmt check forbid-direct-withdraw abi signatures gas sync-abi sync-k8s sync-pin rust-check tools-build clean help slither aderyn security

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
	@echo "  forbid-direct-withdraw"
	@echo "                Fail unmarked raw bridge.withdraw calls outside the harness"
	@echo "  abi           Export abi/*.abi.json from Foundry artifacts"
	@echo "  signatures    Generate signatures/<selector> files for Otterscan"
	@echo "  gas           tools/gas-snapshot.py (.gas-snapshot)"
	@echo "  sync-abi      Copy abi/*.abi.json to sietch-core/bindings/abi/"
	@echo "  sync-k8s      Regenerate sietch-core/deploy/k8s/base/core/04a-otterscan-signatures.yaml"
	@echo "  sync-pin      Move CONTRACTS_REV in sietch-core to the pushed HEAD"
	@echo "  rust-check    cargo check -p sietch-bindings + workspace check in sietch-core"
	@echo "  tools-build   Build release binaries (tools/sietch-abi, tools/sietch-verify)"
	@echo "                Run after changing source under tools/. Requires Rust toolchain."
	@echo ""
	@echo "Static analysis:"
	@echo "  slither       Run Slither (--fail-high). Requires 'slither' on PATH."
	@echo "  aderyn        Run Aderyn if installed; otherwise print install hint and exit 0."
	@echo "  security      slither + aderyn."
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
	@$(MAKE) --no-print-directory sync-pin
	@$(MAKE) --no-print-directory rust-check
	@echo ""
	@echo "build complete: artifacts + ABIs + signatures + gas + K8s + Rust bindings"

test:
	forge test -vvv

fmt:
	forge fmt

forbid-direct-withdraw:
	@python3 tools/check-direct-withdraws.py

check: fmt forbid-direct-withdraw
	forge build --force
	@$(MAKE) --no-print-directory abi
	@$(MAKE) --no-print-directory signatures
	@$(MAKE) --no-print-directory gas
	forge test -vvv
	@$(MAKE) --no-print-directory sync-abi
	@$(MAKE) --no-print-directory sync-k8s
	@$(MAKE) --no-print-directory sync-pin
	@$(MAKE) --no-print-directory rust-check
	@echo ""
	@echo "check complete: build + ABIs + signatures + gas + tests + K8s + Rust bindings"

abi:
	@cargo run --quiet --release --locked --manifest-path tools/sietch-abi-cli/Cargo.toml -- export-abi

signatures:
	@tools/sietch-abi export-signatures

gas:
	@python3 tools/gas-snapshot.py

sync-abi:
	@mkdir -p $(BINDINGS_ABI)
	@cp abi/*.abi.json $(BINDINGS_ABI)/
	@echo "synced ABIs to $(BINDINGS_ABI)/"

sync-k8s:
	@echo "regenerating Otterscan signatures ConfigMap..."
	@tools/sietch-abi gen-configmap > $(K8S_BASE)/core/04a-otterscan-signatures.yaml
	@echo "wrote $(K8S_BASE)/core/04a-otterscan-signatures.yaml"

sync-pin:
	@tools/sync-pin.sh $(SIETCH_CORE)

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

# Slither: same filter and --fail-high as tools/ci.sh. Only a high finding fails.
slither:
	@command -v slither >/dev/null 2>&1 || { \
		echo "slither not installed. Install via 'pip install slither-analyzer'."; \
		exit 1; \
	}
	slither . --filter-paths "lib/(forge-std|openzeppelin-contracts-upgradeable)" --fail-high

# Aderyn is optional: report clearly when missing rather than fake a pass. The
# install hint keeps reviewers unblocked and matches the contracts README. The
# command runs in a single shell so a missing binary does not also try the
# `aderyn .` line on the next make invocation.
aderyn:
	@if command -v aderyn >/dev/null 2>&1; then \
		aderyn .; \
	else \
		echo "aderyn not installed. Install via 'cargo install aderyn' or see"; \
		echo "https://github.com/Cyfrin/aderyn. Skipping."; \
	fi

security: slither aderyn
