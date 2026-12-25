# Lessons

One line per fact that cost a run.

- `vm.setEnv` is process-wide and Forge runs the tests of one contract in parallel, so tests that set the same variable can read each other's values.
