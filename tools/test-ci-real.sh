#!/usr/bin/env bash
# Test that tools/ci.sh, run with the real forge, python3, cargo and slither, stops
# each deliberate error at the step meant to catch it. tools/test-ci.sh uses fake
# tools, so it cannot show that. The errors are made in a temporary copy only.
# The captured output is never printed: GitHub would read its ::error lines as real.
#
# Usage: test-ci-real.sh [<case>...] runs the named cases, or all of them without a name.
#        test-ci-real.sh --list prints the names.
set -euo pipefail

# The cases run in this order. "abi" stays last: its gas numbers do not fit the copy
# without the new function.
cases=(control vector-file formatting failing-test slither abi)

if [[ $# -eq 1 && $1 == --list ]]; then
    printf '%s\n' "${cases[@]}"
    exit 0
fi

# one_of <word> <word>...: whether the first is among the others.
one_of() {
    local word=$1 each
    shift
    for each in "$@"; do
        [[ "$each" != "$word" ]] || return 0
    done
    return 1
}

for name in "$@"; do
    if ! one_of "$name" "${cases[@]}"; then
        printf "error: no case named '%s'\n" "$name" >&2
        exit 2
    fi
done

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/test-ci-real.XXXXXX")
trap 'rm -rf "$work"' EXIT

copy=$work/copy
mkdir "$copy"
# lib is copied, not linked: Foundry can resolve a link to a path outside the copy.
tar -C "$repo" --exclude=.git --exclude='.env*' -cf - \
    foundry.toml src test script lib abi tools vendor vectors | tar -C "$copy" -xf -

fail() {
    printf 'FAIL: %s: expected %s\n' "$case_name" "$1" >&2
    exit 1
}

# The copy gets its own gas numbers: another Foundry version, or a new external
# function, would stop tools/ci.sh at "Gas snapshot" before the step under test.
# Forge 1.8.6-dev gave one test 12 gas more or less on a fresh compile than after
# 'forge build --force', so the numbers come from the build tools/ci.sh checks.
write_gas_snapshot() {
    (cd "$copy" && forge build --force && python3 tools/gas-snapshot.py) >"$work/snapshot.log" 2>&1 ||
        fail "'forge build --force' and tools/gas-snapshot.py in the copy to succeed"
}

# The numbers for the copy with the harmless probe, written once however many cases
# need them.
probe_numbers_written=
write_probe_gas_snapshot() {
    [[ -z "$probe_numbers_written" ]] || return 0
    write_gas_snapshot
    probe_numbers_written=yes
}

# expect <exit status, or nonzero> [<failed step, left out when none may fail>]
expect() {
    local want=$1 step=${2:-} status=0 annotation='' annotations found
    GITHUB_ACTIONS=true bash "$copy/tools/ci.sh" >"$work/stdout" 2>"$work/stderr" || status=$?
    if [[ -n "$step" ]]; then
        annotation="::error title=tools/ci.sh::Failed step: $step"
    fi
    annotations=$(grep -h '^::error' "$work/stdout" "$work/stderr" || true)
    found=$(sed -n 's/^::error title=tools\/ci\.sh::Failed step: //p' "$work/stdout" "$work/stderr")
    case $want in
        nonzero) [[ $status -ne 0 ]] ;;
        *) [[ $status -eq $want ]] ;;
    esac && [[ "$annotations" == "$annotation" ]] ||
        fail "exit status $want at step '${step:-none}', got $status at '${found:-none}'"
    printf 'ok: %s: failed step: %s\n' "$case_name" "${step:-none}"
}

probe=$copy/src/lib/CiProbe.sol
cat >"$probe" <<'SOL'
// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

contract CiProbe {
    function one() external pure returns (uint256) {
        return 1;
    }
}
SOL

case_control() {
    write_probe_gas_snapshot
    expect 0
}

# The comparison with the two programs is the first step to see this. A contract test reads
# the same result, so without the comparison tools/ci.sh would still stop, at a later step.
case_vector_file() {
    local vectors=vectors/sietch-vectors.json
    python3 -I - "$copy/$vectors" <<'PY'
import re
import sys

with open(sys.argv[1]) as file:
    text = file.read()
changed = re.sub(
    r'("result": "0x)(.)', lambda m: m[1] + ("1" if m[2] == "0" else "0"), text, count=1
)
with open(sys.argv[1], "w") as file:
    file.write(changed)
PY
    ! cmp -s "$repo/$vectors" "$copy/$vectors" || fail "the edit to change $vectors"
    expect nonzero "Vector file matches both programs"
    cp "$repo/$vectors" "$copy/$vectors"
}

case_formatting() {
    cat >"$copy/src/lib/CiBadFormat.sol" <<'SOL'
// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

contract CiBadFormat {
      uint256   public   value;
}
SOL
    expect nonzero "Solidity formatting"
    rm "$copy/src/lib/CiBadFormat.sol"
}

case_failing_test() {
    cat >"$copy/test/CiFailing.t.sol" <<'SOL'
// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

contract CiFailingTest {
    function test_alwaysFails() public pure {
        assert(false);
    }
}
SOL
    expect nonzero "Contract tests"
    rm "$copy/test/CiFailing.t.sol"
}

# The control case passes with this file, so the added function is the only difference.
# In CI the control is another job of the same run, and the run is green only if both pass.
# The status is checked because Slither also ends with 255 on some errors of its own.
case_slither() {
    local harmless
    write_probe_gas_snapshot
    harmless=$(cat "$probe")
    {
        sed '$d' <<<"$harmless"
        cat <<'SOL'

    function destroy() external {
        selfdestruct(payable(msg.sender));
    }
}
SOL
    } >"$probe"
    expect 255 "Slither"
    printf '%s\n' "$harmless" >"$probe"
}

case_abi() {
    local verifier=src/SietchVerifier.sol
    cat >"$work/function.sol" <<'SOL'
    function ciProbe() external pure returns (uint256) {
        return 1;
    }

SOL
    sed "/^contract SietchVerifier /r $work/function.sol" "$repo/$verifier" >"$copy/$verifier"
    ! cmp -s "$repo/$verifier" "$copy/$verifier" || fail "the edit to change $verifier"
    write_gas_snapshot
    expect nonzero "abi/ matches a fresh export"
}

for case_name in "${cases[@]}"; do
    if [[ $# -eq 0 ]] || one_of "$case_name" "$@"; then
        "case_${case_name//-/_}"
    fi
done
