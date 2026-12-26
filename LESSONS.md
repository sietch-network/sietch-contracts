# Lessons

One line per fact that cost a run.

- `vm.setEnv` is process-wide and Forge runs the tests of one contract in parallel, so tests that set the same variable can read each other's values.
- With Forge 1.8.6-dev, `forge snapshot` on a fresh compile and after `forge build --force` can give one test 12 gas apart, so `forge snapshot --check` fails on unchanged code in some directories.
- The test EVM refuses `vm.etch` of code that starts with `0xef01` unless it is a 23-byte delegation; deploying those bytes after `vm.setEvmVersion("berlin")` works.
- A sandbox that refuses writes under `~/Library` stops forge installing a new solc with only `Operation not permitted`; running forge with `HOME` under `$TMPDIR` installs it there.
- Apple's `/usr/bin/python3` is 3.9 and `tools/ci.sh` stops with it at "Test vectors"; a newer `python3` first on `PATH` passes.
- `vm.mockCall` and `vm.mockCallRevert` on address 2 intercept the SHA-256 precompile in Forge 1.8.6-dev and 1.10.0, and a mock for empty calldata answers every call to it.
- `vm.parseJsonStringArray` refuses a path with `[*]` ("must return exactly one JSON value"); `vm.keyExistsJson` on `[n]` tells how many entries an array has.
- In Yul, `and(staticcall(...), eq(returndatasize(), 32))` reads the size before the call is made: the arguments are evaluated from the right.
- Without `via_ir`, a check of one SLH-DSA-SHA2-128s signature written as plain Solidity cost about 1,040 gas for each of its 2,100 hashes, of which the precompile takes 208; the same hash in an assembly loop costs about 310.
- `forge test --debug --dump <path>` for a test with one such check wrote 22 GB.
- A sandbox that refuses to create a `.git` stops `git init` and `git clone`, also under `$TMPDIR`; a bare repository with `core.bare=false` and `core.worktree` set to its own folder works there.
- The compiler lists an error of an internal library in the ABI of a contract that can revert with it: the ABI of `SlhDsaVerifier` holds `verify` and `Sha256PrecompileFailed`.
- The `id` in an artifact under `out/` is another number after `forge test --match-contract`, which compiles fewer files, than after `forge build --force`.
- `openssl pkeyutl -sign` with an SLH-DSA key reads the message from a file only; from standard input OpenSSL 4.1.1 stops with "unable to determine size of file".
- With `HOME` under `$TMPDIR`, `tools/ci.sh` stops at "sietch-abi tests" because rustup finds no toolchain; with `RUSTUP_HOME` set to the real `~/.rustup` it passes.
- Forge 1.8.6-dev writes remappings with the absolute path of the checkout into a contract's metadata, so its code hash differs from one folder to the next; v1.10.0 writes relative ones and gives one hash.
- Forge 1.8.6-dev and 1.10.0 run tests in isolation mode where no file sets `isolate`: a `call` that a test makes is a transaction of its own that starts cold, and `vm.lastCallGas` gives its whole gas with the 21,000, the call data and the floor of EIP-7623. A `staticcall` that a test makes starts as cold and gives execution gas alone.
- `/// forge-config: default.isolate = true` above a test contract holds for all its tests, also when `forge test --no-isolate` is run.
- Forge 1.10.0 warns that `vm.lastCallGas` is deprecated and replaced by `lastFrameGas`, which forge-std 1.15.0 does not declare.
- Slither builds with `--skip ./test/** ./script/**`, so a state variable that only a harness in `test/` writes counts as never written: `uninitialized-state` has high impact and stops `tools/ci.sh` at "Slither".
- The sandbox sets its own `CARGO_HOME`; with it replaced by `~/.cargo`, `tools/ci.sh` stops at "sietch-abi tests" because the registry there cannot be written.
- The gas of a test that reads a file under `out/` can change when another source file is added: solc numbers the sources anew, and the file gets longer where a number gains a digit.
- The `test` check of an agent's run hands its path to `forge test`, so a Python folder such as `tools/vectors/a` reads as passed with "No tests found"; `python3 -B -m unittest discover -s <folder>` runs its tests.
- Without `via_ir`, `abi.encodePacked` of the 17 values of the deposit record, and `deposit` with its 8 inputs when it reads one of them after 9 more local values, both stop the compiler with "Stack too deep"; two `encodePacked` parts and a struct in memory compile.
- Once a build has 100 sources, the source that the compiler generates has a 3-digit number in every source map: the artifact of `SlhDsaVerifier` grew by 31 bytes and the two tests that read it with `vm.readFile` used 78 and 60 gas more, with no change to them.
- `.gas-snapshot` at `5775b7e` is a merge of two texts: `forge snapshot --check` of v1.10.0 fails there on 4 lines, the two of `SlhDsaVerifierTest` and the two of `SietchVaultTest` that read an artifact.
- `forge snapshot` of v1.10.0 writes `.gas-snapshot` without a newline at its end, and `forge snapshot --check` passes with one.
