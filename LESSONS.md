# Lessons

One line per fact that cost a run.

- `vm.setEnv` is process-wide and Forge runs the tests of one contract in parallel, so tests that set the same variable can read each other's values.
- With Forge 1.8.6-dev, `forge snapshot` on a fresh compile and after `forge build --force` can give one test 12 gas apart, so `forge snapshot --check` fails on unchanged code in some directories.
