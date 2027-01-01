#!/usr/bin/env bash
# The check .github/workflows/check.yml runs on every push and pull request.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

current_step=
fresh_abi=

step() {
    current_step=$1
    printf '==> %s\n' "$1"
}

# The annotation is readable without signing in, unlike the log. The repository is
# public, so it holds the step name only and never a tool's output.
# One handler for both jobs: a second EXIT trap would replace the first.
on_exit() {
    local status=$?
    if [[ $status -ne 0 && "${GITHUB_ACTIONS:-}" == true ]]; then
        printf '::error title=tools/ci.sh::Failed step: %s\n' "$current_step"
    fi
    if [[ -n "$fresh_abi" ]]; then
        rm -rf "$fresh_abi"
    fi
}
trap on_exit EXIT

step "Solidity formatting"
forge fmt --check

step "Direct withdraw calls"
python3 tools/check-direct-withdraws.py

step "Packages of vector program B"
npm ci --ignore-scripts --prefix tools/vectors/b

step "Test vectors"
python3 -B tools/vectors/check.py
python3 -B tools/vectors/label_tests.py
python3 -B -m unittest discover -s tools/vectors
python3 -B -m unittest discover -s tools/vectors/a
# node runs no test and still exits 0 when the pattern matches no file.
if ! compgen -G 'tools/vectors/b/*.test.ts' >/dev/null; then
    echo "error: vector program B has no test file" >&2
    exit 1
fi
node --test tools/vectors/b/*.test.ts

step "Vector file matches both programs"
python3 -B tools/vectors/compare.py

step "Contract build"
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    # The log is public and the linter's warnings quote our code, so GitHub gets none of
    # the output. set -e still ends the script with forge's status.
    forge build --force >/dev/null 2>&1
else
    forge build --force
fi

step "Contract tests"
forge test

step "Gas snapshot"
python3 tools/test-gas-snapshot.py
python3 tools/gas-snapshot.py --check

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
fresh_abi=$(mktemp -d "${TMPDIR:-/tmp}/ci.XXXXXX")
cargo run --quiet --release --locked --manifest-path tools/sietch-abi-cli/Cargo.toml -- \
    export-abi --abi-dir "$fresh_abi"
diff -r "$fresh_abi" abi

step "vendor/ matches its list of hashes"
python3 tools/test-check-vendor.py
python3 tools/check-vendor.py

# The copied verifier needs another solc than ours, so it is tested as a project of its
# own. Its build output goes under our cache/: the step above refuses any extra file.
step "Tests of the copied leanSPHINCS verifier"
forge test --root vendor/lean-sphincs \
    --out "$PWD/cache/lean-sphincs/out" --cache-path "$PWD/cache/lean-sphincs/cache"

step "Slither"
slither_args=(. --filter-paths "lib/(forge-std|openzeppelin-contracts-upgradeable)" --fail-high)
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    # The log is public, so GitHub gets the exit code and none of the findings.
    status=0
    slither "${slither_args[@]}" >/dev/null 2>&1 || status=$?
    printf 'Slither exit code: %s\n' "$status"
    exit "$status"
fi
slither "${slither_args[@]}"
