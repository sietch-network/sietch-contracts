#!/usr/bin/env bash
# The check .github/workflows/check.yml runs on every push and pull request.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

step() {
    printf '==> %s\n' "$1"
}

step "Solidity formatting"
forge fmt --check

step "Direct withdraw calls"
python3 tools/check-direct-withdraws.py

step "Contract build"
forge build --force

step "Contract tests"
forge test

step "Gas snapshot"
forge snapshot --check

step "sietch-abi tests"
cargo test --locked --manifest-path tools/sietch-abi-cli/Cargo.toml

step "An ABI file for every contract in src/"
contracts=$(grep -ohE '^contract [A-Za-z0-9_$]+' src/*.sol | cut -d' ' -f2)
for contract in $contracts; do
    if [[ ! -f "abi/$contract.abi.json" ]]; then
        echo "error: contract $contract has no abi/$contract.abi.json" >&2
        exit 1
    fi
done

step "abi/ matches a fresh export"
fresh_abi=$(mktemp -d)
trap 'rm -rf "$fresh_abi"' EXIT
cargo run --quiet --release --locked --manifest-path tools/sietch-abi-cli/Cargo.toml -- \
    export-abi --abi-dir "$fresh_abi"
diff -r "$fresh_abi" abi

step "Slither"
# Slither matches this against each finding's absolute path: a bare `lib` also hides src/lib/.
slither . --filter-paths "lib/(forge-std|openzeppelin-contracts-upgradeable)" --fail-high
