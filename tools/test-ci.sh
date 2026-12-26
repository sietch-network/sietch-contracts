#!/usr/bin/env bash
# Test of the failure annotation, the cleanup, the hiding of the contract build's and
# Slither's output, the build and Slither arguments in tools/ci.sh, and of the Makefile
# passing Slither the same ones. It runs a copy of the script against fake tools, so no
# real tool is started.
# The captured output is never printed: GitHub would read its ::error lines as real.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/test-ci.XXXXXX")
trap 'rm -rf "$work"' EXIT

export SLITHER_STDOUT=slither-marker-on-stdout SLITHER_STDERR=slither-marker-on-stderr
export BUILD_STDOUT=build-marker-on-stdout BUILD_STDERR=build-marker-on-stderr

mkdir "$work/bin"
cat >"$work/bin/fake" <<'FAKE'
#!/usr/bin/env bash
name=$(basename "$0")
if [[ "$name" == slither ]]; then
    printf '%s\n' "$@" >>"$SLITHER_ARGS_LOG"
    echo "$SLITHER_STDOUT"
    echo "$SLITHER_STDERR" >&2
fi
if [[ "$name ${1:-}" == "forge build" ]]; then
    echo "$*" >>"$BUILD_ARGS_LOG"
    echo "$BUILD_STDOUT"
    echo "$BUILD_STDERR" >&2
fi
# FAIL_TOOL is a tool name, a name and its first argument, or a whole command line, to
# fail those calls only.
if [[ "$name" == "$FAIL_TOOL" || "$name ${1:-}" == "$FAIL_TOOL" || "$name $*" == "$FAIL_TOOL" ]]; then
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
for tool in forge python3 cargo slither node npm; do
    cp "$work/bin/fake" "$work/bin/$tool"
done

fail() {
    printf 'FAIL: %s: expected %s\n' "$case_name" "$1" >&2
    exit 1
}

new_case() {
    case_name=$1
    dir=$(mktemp -d "$work/case.XXXXXX")
    mkdir -p "$dir/tools/vectors/b" "$dir/tmp"
    cp "$repo/tools/ci.sh" "$dir/tools/"
    : >"$dir/tools/vectors/b/made-up.test.ts"
    cp -R "$repo/src" "$repo/abi" "$dir/"
}

# run_ci <GITHUB_ACTIONS value, empty to unset> <FAIL_TOOL or none> <its exit status>
run_ci() {
    status=0
    (
        if [[ -n "$1" ]]; then
            export GITHUB_ACTIONS="$1"
        else
            unset GITHUB_ACTIONS
        fi
        export FAIL_TOOL="$2" FAIL_STATUS="$3" EXPORT_LOG="$dir/export.log"
        export PATH="$work/bin:$PATH" TMPDIR="$dir/tmp" SLITHER_ARGS_LOG="$dir/slither.args"
        export GITHUB_STEP_SUMMARY="$dir/step-summary" BUILD_ARGS_LOG="$dir/build.args"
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

# Searches the whole case folder: stdout, stderr and whatever the script left.
expect_slither_output_hidden() {
    ! grep -rqF -e "$SLITHER_STDOUT" -e "$SLITHER_STDERR" "$dir" ||
        fail "no Slither output in stdout, stderr or any file"
}

expect_build_output_hidden() {
    ! grep -rqF -e "$BUILD_STDOUT" -e "$BUILD_STDERR" "$dir" ||
        fail "no build output in stdout, stderr or any file"
}

expect_build_output_shown() {
    grep -qxF "$BUILD_STDOUT" "$dir/stdout" || fail "the build's output on stdout"
    grep -qxF "$BUILD_STDERR" "$dir/stderr" || fail "the build's error output on stderr"
}

# Hidden output alone would also pass a script that skips the build.
expect_build_ran() {
    grep -qxF "==> Contract build" "$dir/stdout" || fail "the line '==> Contract build'"
    [[ "$(cat "$dir/build.args" 2>/dev/null)" == "build --force" ]] ||
        fail "one call of 'forge build --force'"
}

expect_build_not_run() {
    [[ ! -e "$dir/build.args" ]] || fail "no call of 'forge build' after the failed step"
}

expect_slither_output_shown() {
    grep -qxF "$SLITHER_STDOUT" "$dir/stdout" || fail "Slither's output on stdout"
    grep -qxF "$SLITHER_STDERR" "$dir/stderr" || fail "Slither's error output on stderr"
}

expect_slither_exit_line() {
    grep -qxF "Slither exit code: $1" "$dir/stdout" || fail "the line with Slither's exit code $1"
}

# Leaves the filter the script passed to Slither in $slither_filter.
expect_slither_arguments() {
    local arg args=()
    [[ -s "$dir/slither.args" ]] || fail "the script to have started Slither"
    while IFS= read -r arg; do
        args+=("$arg")
    done <"$dir/slither.args"
    [[ ${#args[@]} -eq 4 && ${args[0]} == . && ${args[1]} == --filter-paths && ${args[3]} == --fail-high ]] ||
        fail "Slither called with '. --filter-paths <filter> --fail-high'"
    slither_filter=${args[2]}
}

# Slither searches the filter anywhere in a path, so a bare 'lib' also hid src/lib/.
# Paths are relative to the root: the folder the checkout sits in must not decide.
expect_own_sources_checked() {
    local path sources
    sources=$(cd "$repo" && find src -name '*.sol')
    [[ -n "$sources" ]] || fail "Solidity files under src/"
    while IFS= read -r path; do
        [[ ! "$path" =~ $slither_filter ]] || fail "the filter not to hide $path"
    done <<<"$sources"
}

# The paths come from .gitmodules because a worktree can have the folders empty.
expect_dependencies_hidden() {
    local path submodules
    submodules=$(sed -n 's/^[[:space:]]*path[[:space:]]*=[[:space:]]*//p' "$repo/.gitmodules")
    [[ -n "$submodules" ]] || fail "submodule paths in .gitmodules"
    while IFS= read -r path; do
        [[ "$path/Example.sol" =~ $slither_filter ]] || fail "the filter to hide $path"
    done <<<"$submodules"
}

# Reads the Makefile's text: running make would write into ../sietch-core.
expect_makefile_runs_the_same() {
    local recipe want
    want=$(printf '\tslither . --filter-paths "%s" --fail-high' "$slither_filter")
    recipe=$(awk '/^slither:/ { inside = 1; next } !/^\t/ { inside = 0 } inside' "$repo/Makefile")
    [[ "$(grep -E $'^\t[@+-]*slither ' <<<"$recipe" || true)" == "$want" ]] ||
        fail "the Makefile's slither target to run exactly '${want#?}'"
}

expect_makefile_gas_runs_the_program() {
    local recipe
    recipe=$(awk '/^gas:/ { inside = 1; next } !/^\t/ { inside = 0 } inside' "$repo/Makefile")
    [[ "$recipe" == $'\t@python3 tools/gas-snapshot.py' ]] ||
        fail "the Makefile's gas target to run exactly 'python3 tools/gas-snapshot.py'"
}

expect_slither_call() {
    expect_slither_arguments
    expect_own_sources_checked
    expect_dependencies_hidden
    expect_makefile_runs_the_same
}

new_case "First step fails"
run_ci true forge 1
expect_status 1
expect_annotation "Solidity formatting"

new_case "A later step fails with another status"
run_ci true python3 3
expect_status 3
expect_annotation "Direct withdraw calls"

new_case "The packages of vector program B cannot be installed"
run_ci true "npm ci --ignore-scripts --prefix tools/vectors/b" 1
expect_status 1
expect_annotation "Packages of vector program B"
expect_build_not_run

new_case "A label has neither a contract test nor a place on the list"
run_ci true "python3 -B tools/vectors/label_tests.py" 1
expect_status 1
expect_annotation "Test vectors"
expect_build_not_run

new_case "A test of vector program B fails"
run_ci true "node --test tools/vectors/b/made-up.test.ts" 1
expect_status 1
expect_annotation "Test vectors"
expect_build_not_run

new_case "Vector program B has no test file"
rm "$dir/tools/vectors/b/made-up.test.ts"
run_ci true none 0
expect_status 1
expect_annotation "Test vectors"

new_case "The vector file differs from the programs"
run_ci true "python3 -B tools/vectors/compare.py" 1
expect_status 1
expect_annotation "Vector file matches both programs"
expect_build_not_run

new_case "A test of the gas program fails"
run_ci true "python3 tools/test-gas-snapshot.py" 1
expect_status 1
expect_annotation "Gas snapshot"

new_case "The gas numbers differ"
run_ci true "python3 tools/gas-snapshot.py --check" 3
expect_status 3
expect_annotation "Gas snapshot"

new_case "The Makefile's gas target"
expect_makefile_gas_runs_the_program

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

new_case "Build succeeds on GitHub"
run_ci true none 0
expect_status 0
expect_build_output_hidden
expect_build_ran
expect_no_annotation

new_case "Build fails on GitHub"
run_ci true "forge build" 3
expect_status 3
expect_build_output_hidden
expect_build_ran
expect_annotation "Contract build"

new_case "Build succeeds outside GitHub"
run_ci "" none 0
expect_status 0
expect_build_output_shown
expect_build_ran
expect_no_annotation

new_case "Build fails outside GitHub"
run_ci "" "forge build" 3
expect_status 3
expect_build_output_shown
expect_build_ran
expect_no_annotation

new_case "Slither fails on GitHub"
run_ci true slither 255
expect_status 255
expect_slither_output_hidden
expect_slither_exit_line 255
expect_annotation "Slither"

new_case "Slither fails outside GitHub"
run_ci "" slither 255
expect_status 255
expect_slither_output_shown
expect_no_annotation
expect_slither_call

new_case "Not on GitHub"
run_ci "" forge 1
expect_status 1
expect_no_annotation

new_case "Success"
run_ci true none 0
expect_status 0
expect_slither_output_hidden
expect_slither_exit_line 0
expect_no_annotation
expect_temp_folder_removed
expect_slither_call

echo "tools/test-ci.sh: all cases passed"
