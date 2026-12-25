#!/usr/bin/env bash
# Test of the failure annotation and cleanup of tools/ci.sh. It runs a copy of the
# script against fake tools, so no real tool is started.
# The captured output is never printed: GitHub would read its ::error lines as real.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/test-ci.XXXXXX")
trap 'rm -rf "$work"' EXIT

mkdir "$work/bin"
cat >"$work/bin/fake" <<'FAKE'
#!/usr/bin/env bash
name=$(basename "$0")
if [[ "$name" == "$FAIL_TOOL" ]]; then
    exit "$FAIL_STATUS"
fi
if [[ "$name" == cargo ]]; then
    while [[ $# -gt 0 ]]; do
        if [[ "$1" == --abi-dir ]]; then
            cp abi/* "$2"/
            echo "$2" >"$EXPORT_LOG"
        fi
        shift
    done
fi
FAKE
chmod +x "$work/bin/fake"
for tool in forge python3 cargo slither; do
    cp "$work/bin/fake" "$work/bin/$tool"
done

fail() {
    printf 'FAIL: %s: expected %s\n' "$case_name" "$1" >&2
    exit 1
}

new_case() {
    case_name=$1
    dir=$(mktemp -d "$work/case.XXXXXX")
    mkdir "$dir/tools" "$dir/tmp"
    cp "$repo/tools/ci.sh" "$dir/tools/"
    cp -R "$repo/src" "$repo/abi" "$dir/"
}

# run_ci <GITHUB_ACTIONS value, empty to unset> <failing tool or none> <its exit status>
run_ci() {
    status=0
    (
        if [[ -n "$1" ]]; then
            export GITHUB_ACTIONS="$1"
        else
            unset GITHUB_ACTIONS
        fi
        export FAIL_TOOL="$2" FAIL_STATUS="$3" EXPORT_LOG="$dir/export.log"
        export PATH="$work/bin:$PATH" TMPDIR="$dir/tmp"
        bash "$dir/tools/ci.sh"
    ) >"$dir/stdout" 2>"$dir/stderr" || status=$?
}

expect_status() {
    [[ $status -eq $1 ]] || fail "exit status $1, got $status"
}

expect_annotation() {
    local want="::error title=tools/ci.sh::Failed step: $1"
    [[ "$(grep '^::error' "$dir/stdout" || true)" == "$want" ]] ||
        fail "exactly one annotation on stdout naming '$1'"
    ! grep -q '^::error' "$dir/stderr" || fail "no annotation on stderr"
}

expect_no_annotation() {
    ! grep -q '^::error' "$dir/stdout" "$dir/stderr" || fail "no ::error line"
}

expect_temp_folder_removed() {
    [[ -s "$dir/export.log" ]] || fail "the script to have made its temporary folder"
    [[ ! -e "$(cat "$dir/export.log")" ]] || fail "the temporary folder to be removed"
}

new_case "First step fails"
run_ci true forge 1
expect_status 1
expect_annotation "Solidity formatting"

new_case "A later step fails with another status"
run_ci true python3 3
expect_status 3
expect_annotation "Direct withdraw calls"

new_case "The explicit exit 1"
rm "$dir/abi/SietchVerifier.abi.json"
run_ci true none 0
expect_status 1
expect_annotation "An ABI file for every contract in src/"

new_case "Failure after the temporary folder exists"
run_ci true slither 1
expect_status 1
expect_annotation "Slither"
expect_temp_folder_removed

new_case "Not on GitHub"
run_ci "" forge 1
expect_status 1
expect_no_annotation

new_case "Success"
run_ci true none 0
expect_status 0
expect_no_annotation
expect_temp_folder_removed

echo "tools/test-ci.sh: all cases passed"
