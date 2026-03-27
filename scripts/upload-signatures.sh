#!/usr/bin/env bash
# Upload function, event, and error selectors to openchain.xyz (4byte directory).
#
# Any block explorer (Etherscan, Blockscout, etc.) that queries openchain.xyz
# will display human-readable method names for our contracts, even for
# addresses that have not been verified on that specific explorer.
#
# Uses `cast upload-signature` which accepts Foundry artifact JSON directly.
#
# Requires: Foundry (cast) in $PATH, contracts compiled (forge build).
#
# Usage:
#   ./scripts/upload-signatures.sh
#
# This is idempotent -- re-uploading already-known signatures is a no-op on
# the openchain.xyz side.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT="$ROOT/out"

if [[ ! -d "$OUT" ]]; then
    echo "error: out/ not found -- run 'forge build' first" >&2
    exit 1
fi

contracts=(
    "SietchBridge"
    "SietchVerifier"
)

for contract in "${contracts[@]}"; do
    artifact="$OUT/${contract}.sol/${contract}.json"
    if [[ ! -f "$artifact" ]]; then
        echo "warning: artifact not found, skipping: $artifact" >&2
        continue
    fi
    echo "uploading signatures from: $contract"
    cast upload-signature "$artifact"
    echo ""
done

echo "all signatures uploaded to openchain.xyz"
