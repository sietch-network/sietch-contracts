#!/usr/bin/env bash
# Test of the failure annotation, the cleanup, the hiding of the contract build's and
# Slither's output, the build and Slither arguments in tools/ci.sh, of the Makefile
# passing Slither the same ones, and of what tools/test-ci-real.sh runs for which names.
# It runs copies of the scripts against fake tools, so no forge, cargo, slither, node or
# npm is started.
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

# tools/test-ci-real.sh runs below in a made-up repository, against tools that fail on
# the deliberate error of each case, so that what it runs for which names shows.
export REAL_PYTHON REAL_TAR
REAL_PYTHON=$(command -v python3)
REAL_TAR=$(command -v tar)

mkdir "$work/selftest-bin"
cat >"$work/selftest-bin/fake" <<'FAKE'
#!/usr/bin/env bash
name=${0##*/}
case $name in
    tar)
        echo copy >>"$CALLS_LOG"
        exec "$REAL_TAR" "$@"
        ;;
    python3)
        # The self-test's own edit of the vector file.
        [[ "$1" != -I ]] || exec "$REAL_PYTHON" "$@"
        ;;
esac
echo "output of $name"
case "$name $*" in
    "forge fmt --check") [[ ! -e src/lib/CiBadFormat.sol ]] ;;
    "forge test") [[ ! -e test/CiFailing.t.sol ]] ;;
    "python3 -B tools/vectors/compare.py") cmp -s vectors/sietch-vectors.json "$ORIGINAL/vectors/sietch-vectors.json" ;;
    "python3 tools/gas-snapshot.py")
        probe=harmless
        [[ -f src/lib/CiProbe.sol ]] || probe=missing
        ! grep -qs selfdestruct src/lib/CiProbe.sol || probe=unsafe
        verifier=unchanged
        ! grep -q ciProbe src/SietchVerifier.sol || verifier=changed
        echo "gas numbers: probe $probe, verifier $verifier" >>"$CALLS_LOG"
        ;;
    "cargo run "*)
        cp abi/* "${!#}"/
        ! grep -q ciProbe src/SietchVerifier.sol || : >"${!#}/changed"
        ;;
    "slither "*) ! grep -qs selfdestruct src/lib/CiProbe.sol || exit 255 ;;
esac
FAKE
chmod +x "$work/selftest-bin/fake"
for tool in forge python3 cargo slither node npm tar; do
    cp "$work/selftest-bin/fake" "$work/selftest-bin/$tool"
done

selftest=$work/selftest
mkdir -p "$selftest"/{abi,lib,script,src/lib,test,tmp,tools/vectors/b,vectors,vendor}
cp "$repo/tools/ci.sh" "$repo/tools/test-ci-real.sh" "$selftest/tools/"
: >"$selftest/tools/vectors/b/made-up.test.ts"
: >"$selftest/foundry.toml"
printf 'contract SietchVerifier {\n}\n' >"$selftest/src/SietchVerifier.sol"
: >"$selftest/abi/SietchVerifier.abi.json"
printf '{"result": "0x00"}\n' >"$selftest/vectors/sietch-vectors.json"

# run_selftest [<argument>...]
run_selftest() {
    : >"$selftest/calls"
    status=0
    PATH="$work/selftest-bin:$PATH" TMPDIR="$selftest/tmp" CALLS_LOG="$selftest/calls" ORIGINAL="$selftest" \
        bash "$selftest/tools/test-ci-real.sh" "$@" >"$selftest/stdout" 2>"$selftest/stderr" || status=$?
}

# expect_cases <the gas numbers written, a line each> <line printed>...
expect_cases() {
    local numbers=$1
    shift
    expect_status 0
    [[ "$(cat "$selftest/stdout")" == "$(printf '%s\n' "$@")" ]] ||
        fail "these lines and no other: $*"
    ! grep -q "output of" "$selftest/stderr" || fail "no captured output on stderr"
    [[ "$(grep '^gas numbers' "$selftest/calls" || true)" == "$numbers" ]] ||
        fail "exactly these gas numbers written: ${numbers:-none}"
}

# expect_refused <name>
expect_refused() {
    [[ $status -ne 0 ]] || fail "a status other than 0"
    [[ "$(cat "$selftest/stderr")" == "error: no case named '$1'" && ! -s "$selftest/stdout" ]] ||
        fail "only the refusal of '$1'"
    [[ ! -s "$selftest/calls" ]] || fail "nothing copied and no case run"
}

ok_control="ok: control: failed step: none"
ok_vector_file="ok: vector-file: failed step: Vector file matches both programs"
ok_formatting="ok: formatting: failed step: Solidity formatting"
ok_failing_test="ok: failing-test: failed step: Contract tests"
ok_slither="ok: slither: failed step: Slither"
ok_abi="ok: abi: failed step: abi/ matches a fresh export"
probe_numbers="gas numbers: probe harmless, verifier unchanged"
abi_numbers="gas numbers: probe harmless, verifier changed"

new_case "The list of the self-test's cases"
run_selftest --list
expect_status 0
[[ "$(cat "$selftest/stdout")" == $'control\nvector-file\nformatting\nfailing-test\nslither\nabi' ]] ||
    fail "the six case names"
[[ ! -s "$selftest/calls" ]] || fail "nothing copied and no case run"

new_case "The self-test without a name runs all cases"
run_selftest
expect_cases "$probe_numbers"$'\n'"$abi_numbers" \
    "$ok_control" "$ok_vector_file" "$ok_formatting" "$ok_failing_test" "$ok_slither" "$ok_abi"

new_case "The self-test runs named cases in its own order"
run_selftest abi failing-test control
expect_cases "$probe_numbers"$'\n'"$abi_numbers" "$ok_control" "$ok_failing_test" "$ok_abi"

new_case "The self-test writes the gas numbers once for control and slither"
run_selftest slither control
expect_cases "$probe_numbers" "$ok_control" "$ok_slither"

new_case "The self-test's control alone"
run_selftest control
expect_cases "$probe_numbers" "$ok_control"

new_case "The self-test's Slither case alone"
run_selftest slither
expect_cases "$probe_numbers" "$ok_slither"

new_case "The self-test's ABI case alone"
run_selftest abi
expect_cases "$abi_numbers" "$ok_abi"

new_case "The self-test's cases that need no gas numbers"
run_selftest vector-file formatting failing-test
expect_cases "" "$ok_vector_file" "$ok_formatting" "$ok_failing_test"

new_case "The self-test refuses an unknown name"
run_selftest nope
expect_refused nope

new_case "The self-test refuses an empty name"
run_selftest ""
expect_refused ""

new_case "The self-test refuses an unknown name after a known one"
run_selftest control nope
expect_refused nope

new_case "The self-test refuses two names in one argument"
run_selftest "control vector-file"
expect_refused "control vector-file"

new_case "The self-test lists only when asked for nothing else"
run_selftest --list control
expect_refused --list

# Prints each way the jobs of a workflow fail to run tools/ci.sh and every case of the
# self-test exactly once, and nothing when they do. It reads the text: GitHub's runner
# has no YAML package.
# workflow_problems <workflow> <case names, a line each>
workflow_problems() {
    local workflow=$1 cases=$2 command name named='' ci=0 count words outside
    [[ -n "$cases" ]] || echo "the self-test lists no case"
    [[ $(grep -cxF '      - run: ${{ matrix.command }}' "$workflow") -eq 1 ]] ||
        echo "no step runs the command of the matrix"
    outside=$(grep -E '^[^#]*tools/(ci|test-ci-real)\.sh' "$workflow" |
        grep -vE '^ *(- )?(part|command): ' || true)
    [[ -z "$outside" ]] || echo "a step outside the matrix runs tools/ci.sh or the self-test"
    while IFS= read -r command; do
        case $command in
            '') ;;
            'bash tools/ci.sh') ci=$((ci + 1)) ;;
            'bash tools/test-ci-real.sh '[a-z]*)
                read -r -a words <<<"${command#bash tools/test-ci-real.sh }"
                named+=$(printf '%s\n' "${words[@]}")$'\n'
                ;;
            *) echo "a job runs '$command'" ;;
        esac
    done <<<"$(sed -n 's/^ *command: //p' "$workflow")"
    [[ $ci -eq 1 ]] || echo "tools/ci.sh is in $ci jobs"
    while IFS= read -r name; do
        count=$(grep -cxF -- "$name" <<<"$named")
        [[ -z "$name" || $count -eq 1 ]] || echo "case $name is in $count jobs"
    done <<<"$cases"
    while IFS= read -r name; do
        [[ -z "$name" ]] || grep -qxF -- "$name" <<<"$cases" ||
            echo "the self-test has no case $name"
    done <<<"$named"
}

workflow=$repo/.github/workflows/check.yml
cases=$(bash "$repo/tools/test-ci-real.sh" --list)

# changed_workflow <sed script>: leaves the path of a changed copy in $changed.
changed_workflow() {
    changed=$work/changed.yml
    sed "$1" "$workflow" >"$changed"
    ! cmp -s "$workflow" "$changed" || fail "the edit '$1' to change the workflow"
}

# expect_problems <workflow> <case names> <problem>...
expect_problems() {
    local found
    found=$(workflow_problems "$1" "$2")
    shift 2
    [[ "$found" == "$(printf '%s\n' "$@")" ]] || fail "'$*', got '$found'"
}

self_test='command: bash tools\/test-ci-real\.sh'

new_case "The workflow runs tools/ci.sh and every case in one job each"
found=$(workflow_problems "$workflow" "$cases")
[[ -z "$found" ]] || fail "no problem, got '$found'"

new_case "A case is in no job"
changed_workflow "/$self_test/s/ failing-test//"
expect_problems "$changed" "$cases" "case failing-test is in 0 jobs"

new_case "A case is in two jobs"
changed_workflow "s/$self_test slither\$/& abi/"
expect_problems "$changed" "$cases" "case abi is in 2 jobs"

new_case "The workflow names a case that the self-test does not have"
changed_workflow "s/$self_test slither\$/& nope/"
expect_problems "$changed" "$cases" "the self-test has no case nope"

new_case "tools/ci.sh is in no job"
changed_workflow '/command: bash tools\/ci\.sh$/d'
expect_problems "$changed" "$cases" "tools/ci.sh is in 0 jobs"

new_case "tools/ci.sh is in two jobs"
changed_workflow '/command: bash tools\/ci\.sh$/p'
expect_problems "$changed" "$cases" "tools/ci.sh is in 2 jobs"

new_case "A job runs the self-test without a name"
changed_workflow "s/$self_test slither\$/&\\
            command: bash tools\\/test-ci-real.sh/"
expect_problems "$changed" "$cases" "a job runs 'bash tools/test-ci-real.sh'"

new_case "A step outside the matrix runs tools/ci.sh"
changed_workflow 's/^      - run: bash tools\/test-ci\.sh$/&\
      - run: bash tools\/ci.sh/'
expect_problems "$changed" "$cases" "a step outside the matrix runs tools/ci.sh or the self-test"

new_case "No step runs the command of the matrix"
changed_workflow '/run: ${{ matrix\.command }}$/d'
expect_problems "$changed" "$cases" "no step runs the command of the matrix"

# The self-test jobs are removed too, so that no other rule can refuse.
new_case "The self-test lists no case"
changed_workflow "/$self_test/d"
expect_problems "$changed" "" "the self-test lists no case"

new_case "The workflow has no command"
changed_workflow '/^ *command: /d'
found=$(workflow_problems "$changed" "$cases")
grep -qxF "tools/ci.sh is in 0 jobs" <<<"$found" || fail "tools/ci.sh reported as in no job"

echo "tools/test-ci.sh: all cases passed"
