#!/usr/bin/env python3
"""Require intentional raw SietchBridge.withdraw calls to be marked.

Most tests should reach withdraw through BridgeTestHarness so attestation
signing stays centralized. A few tests intentionally call the bridge directly
to control msg.sender or assert attestation failures; those call sites must be
marked with `direct-withdraw-ok:` near the call.
"""

from pathlib import Path
import sys


MARKER = "direct-withdraw-ok:"
HARNESS_PATH = Path("test/utils/BridgeTestHarness.sol")


def main() -> int:
    failures: list[str] = []

    for path in sorted(Path("test").rglob("*.sol")):
        if path == HARNESS_PATH:
            continue

        lines = path.read_text().splitlines()
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("//"):
                continue
            if "bridge.withdraw(" not in line:
                continue

            window = lines[max(0, idx - 3) : idx + 1]
            if not any(MARKER in candidate for candidate in window):
                failures.append(f"{path}:{idx + 1}: {stripped}")

    if failures:
        print("Unmarked direct bridge.withdraw call sites:", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        print(
            f"Add `{MARKER}` near intentional raw calls, or route through "
            "BridgeTestHarness.",
            file=sys.stderr,
        )
        return 1

    print("direct bridge.withdraw call sites are explicitly allowlisted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
