#!/usr/bin/env bash
# Moves CONTRACTS_REV in sietch-core to this checkout's HEAD when what core
# compares has changed. CI checks that commit out, so it must be on origin/main.
set -euo pipefail

core=$(cd "${1:?usage: tools/sync-pin.sh <sietch-core>}" && pwd)
cd "$(dirname "$0")/.."
siblings=$core/scripts/ci/siblings.env
watched=(abi signatures vectors tools/sietch-abi-cli)

skip() {
  echo "pin NOT updated: $*. Then run 'make sync-pin'." >&2
  exit 0
}

[ -z "$(git status --porcelain -- "${watched[@]}")" ] || skip "commit and push the contracts first"
head=$(git rev-parse HEAD)
old=$(sed -n 's/^CONTRACTS_REV=//p' "$siblings")
if git diff --quiet "$old" "$head" -- "${watched[@]}"; then
  echo "pin already matches: ${old:0:8}"
  exit 0
fi
git fetch --quiet origin main
git merge-base --is-ancestor "$head" origin/main || skip "${head:0:8} is not on origin/main, push it first"

sha=$(git show "$head:vectors/sietch-vectors.json" | shasum -a 256 | cut -c1-64)
new=$(sed -e "s/^CONTRACTS_REV=.*/CONTRACTS_REV=$head/" -e "s/^VECTORS_SHA256=.*/VECTORS_SHA256=$sha/" "$siblings")
printf '%s\n' "$new" >"$siblings"
echo "pin moved: ${old:0:8} -> ${head:0:8}. Commit it together with bindings."
