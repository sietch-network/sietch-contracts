#!/usr/bin/env bash
# Generate Otterscan-compatible 4byte signature files from contract ABIs.
#
# Otterscan resolves method names by looking up files at /signatures/<selector>
# where <selector> is the 4-byte hex (no 0x prefix) and the content is the
# human-readable signature. This script extracts all function selectors from
# our contract ABIs and writes them to sietch-contracts/signatures/.
#
# When running Otterscan, mount this directory into the container:
#   -v $(pwd)/signatures:/usr/share/nginx/html/signatures
#
# Why: Otterscan does not follow EIP-1967 proxy -> implementation ABI
# resolution when decoding method names in the transaction list. Calls to
# the proxy show raw selectors unless the signatures are in the local DB.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SIG_DIR="$ROOT/signatures"

rm -rf "$SIG_DIR"
mkdir -p "$SIG_DIR"

ABI_DIR="$ROOT/abi"
if [ ! -d "$ABI_DIR" ]; then
    echo "error: abi/ directory not found. Run scripts/export-abi.sh first." >&2
    exit 1
fi

count=0
for abi_file in "$ABI_DIR"/*.abi.json; do
    [ -f "$abi_file" ] || continue
    contract="$(basename "$abi_file" .abi.json)"
    echo "processing: $contract"

    python3 -c "
import json, subprocess, sys

with open('$abi_file') as f:
    abi = json.load(f)

for entry in abi:
    if entry.get('type') != 'function':
        continue
    name = entry['name']
    params = ','.join(inp['type'] for inp in entry.get('inputs', []))
    sig = f'{name}({params})'

    result = subprocess.run(
        ['cast', 'sig', sig],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print(f'  warning: cast sig failed for {sig}', file=sys.stderr)
        continue

    selector = result.stdout.strip().replace('0x', '')
    sig_path = '$SIG_DIR/' + selector
    with open(sig_path, 'w') as out:
        out.write(sig)
    print(f'  {selector} -> {sig}')
" 2>&1

    count=$((count + 1))
done

total=$(ls -1 "$SIG_DIR" | wc -l | tr -d ' ')
echo ""
echo "exported $total signatures from $count contract(s) to signatures/"
