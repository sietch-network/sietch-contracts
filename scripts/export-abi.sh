#!/usr/bin/env bash
# Export clean ABI JSON files from Foundry artifacts into abi/.
#
# Run after `forge build`. Produces one file per contract:
#   abi/SietchBridge.abi.json
#   abi/SietchVerifier.abi.json
#
# These files are committed to the repository so SDK consumers, frontends,
# and CI verification scripts have a stable ABI reference without needing
# to run a full Foundry build.
#
# Usage:
#   ./scripts/export-abi.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT="$ROOT/out"
ABI_DIR="$ROOT/abi"

if [[ ! -d "$OUT" ]]; then
    echo "error: out/ not found -- run 'forge build' first" >&2
    exit 1
fi

mkdir -p "$ABI_DIR"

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
    dest="$ABI_DIR/${contract}.abi.json"
    python3 -c "
import json, sys
with open('$artifact') as f:
    d = json.load(f)
print(json.dumps(d['abi'], indent=2))
" > "$dest"
    echo "exported: $dest"
done
