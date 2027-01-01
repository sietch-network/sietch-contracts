# Working in sietch-contracts

The Ethereum side of Sietch: the bridge, validator set and verifier contracts.

## The gate

Run before any change is called done:

```
forge fmt --check && python3 tools/check-direct-withdraws.py && forge build && forge test
```

## Quality

Quality and correctness come first, before speed and before cost. Late is acceptable, wrong is not.

- Build the simplest solution that meets the requirement. Keep it readable, maintainable and secure.
- Comment only what long-term maintenance needs. Delete useless comments you come across.
- Tests first, always: write the test, see it fail for the expected reason, write the minimum code that passes, refactor with tests green. Write no code that tests do not cover.
- Take expected values from the requirement, the spec or a shared test vector, never from your implementation's output.
- Every test must fail when the behavior it covers breaks. Every rule that refuses something needs a test that breaks only that rule.
- To change or delete a test, first write its replacement and confirm it checks the requirement.
- Never weaken, skip or ignore a test or lint to make a run pass. The one exception is a test that its issue orders to be ignored. Its ignore reason names the issue.
- Arithmetic on amounts is checked. It never wraps, and it rounds only where the issue says so.
- Bad input is refused cleanly: a contract reverts, a node returns an error and keeps running. Handle a failed check or missing data the way the issue says, and never guess a default.
- Never print, log or commit a private key, seed, note or other secret. The devnet's keys are the only exception.
- If two rules contradict each other, or a gap could cost users money or privacy, stop and say so on the issue. Do not choose.
- Say what you ran, what you did not run and what you could not check. An estimate is not a measurement.

## Rules

- Code is what runs. Report a disagreement with an ADR; do not change code to match a document unasked.
- Do not change a circuit, hash, curve, commitment, nullifier or verifier without an accepted ADR. They are in `adr/` of `docs-internal`; when one is missing, stop and say which decision is needed.
- Until SIE-713 moves the compiler, contract code avoids five things. `via_ir` stays off, in `foundry.toml` and as a flag: if "stack too deep" seems to need it, stop and report. No `delete` on one byte of a `bytes` in memory: write `b[i] = 0`. No copy of a struct that contains an array of its own type. No `delete` on a transient variable: write the zero of its type. No assembly block that writes to memory or storage and uses no Solidity variable.
- Do not push or deploy: main is pushed once a change has landed on it. Do not broadcast a transaction, or read a key, `.env` or legal file.
- Leave nothing uncommitted for somebody to read. Submit the change, or say what stopped you.
- Work only on issues that carry this lane's label in Linear.
- Read `LESSONS.md` and every file in `lessons/` first. When a fact cost a run, add it as a new file `lessons/<issue>.md`, such as `lessons/SIE-412.md`. Facts only, never a rule. `LESSONS.md` gets no new lines: two branches that add to it conflict.
- A change to this file, or to a critical path, is read by a reviewer before it lands. A test removed or loosened without the issue asking for it is refused.
- An approved change keeps its approval after a rebase if all of these hold: it was approved before the rebase; compared with the approved commit, the change itself differs only in `.gas-snapshot`; and the full check, `tools/ci.sh` with its comparison of `.gas-snapshot`, passes on the rebased commit with the Forge version that `.github/workflows/check.yml` names. Any other difference needs a new review, also one that comes from solving a conflict.
- No commit message or file says which tool or model produced it.
- Say in the change when a storage layout moves.
- Do not run `make`: the Makefile writes into `../sietch-core`.
- Work that needs `sietch-core` is not done here. Say so on its issue and stop.
- Sietch runs only on its own devnet (chain 31337), and no public testnet is planned soon. Nothing on the devnet has to be kept: a change may break its chain, contracts, database and wallets, and needs no migration or backward compatibility for them unless its issue asks. Do not ask the operator about this. It loosens no other rule here, and nothing for testnet or mainnet.
- Before the last full check, commit and rebase onto the newest local `main`, once. If `.gas-snapshot` conflicts, take the one of `main`. If another file conflicts and you can't solve it safely, abort the rebase, leave your commit as it was and say so in your report. Then write `.gas-snapshot` again if gas rows can have changed, with the Forge version that `.github/workflows/check.yml` names, run `tools/ci.sh` and submit. If `main` moves during that check, submit anyway: the landing rebases and checks again.
- A rebase does not move the files of a submodule. If `git submodule status` shows a `+` after it, this worktree has another version than `main` names, and a worker can't update it. Don't submit and never commit that path: say which submodule it is, and the work goes on in a new worktree.
