# Lessons

One line per fact that cost a run.

- `vm.setEnv` is process-wide and Forge runs the tests of one contract in parallel, so tests that set the same variable can read each other's values.
- With Forge 1.8.6-dev, `forge snapshot` on a fresh compile and after `forge build --force` can give one test 12 gas apart, so `forge snapshot --check` fails on unchanged code in some directories.
- The test EVM refuses `vm.etch` of code that starts with `0xef01` unless it is a 23-byte delegation; deploying those bytes after `vm.setEvmVersion("berlin")` works.
- A sandbox that refuses writes under `~/Library` stops forge installing a new solc with only `Operation not permitted`; running forge with `HOME` under `$TMPDIR` installs it there.
- Apple's `/usr/bin/python3` is 3.9 and `tools/ci.sh` stops with it at "Test vectors"; a newer `python3` first on `PATH` passes.
