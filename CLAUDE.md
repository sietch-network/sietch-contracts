# Working in sietch-contracts

The Ethereum side of Sietch: the bridge, validator set and verifier contracts.

## The gate

Run before any change is called done:

```
forge fmt --check && python3 tools/check-direct-withdraws.py && forge build && forge test
```

## Rules

- Write the failing test first and see it fail.
- Never weaken, skip or ignore a test or a lint to pass the gate.
- Code is what runs. Report a disagreement with an ADR; do not change code to match a document unasked.
- Do not change a circuit, hash, curve, commitment, nullifier or verifier without an accepted ADR.
- Do not push, deploy, apply to a cluster, broadcast a transaction, or read a key, `.env` or legal file.
- Work only on issues in this lane's Linear project.
- Read `LESSONS.md` first. Add one line when a fact cost a run. Facts only, never a rule.
- A change to this file waits for the operator.
- No commit message or file says which tool or model produced it.
- Say in the change when a storage layout moves.
- Do not run `make`: the Makefile writes into `../sietch-core`.
- Work that needs `sietch-core` is not done here. Say so on its issue and stop.
