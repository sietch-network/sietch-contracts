# Deploy script (`Deploy.s.sol`)

## Environment

| Variable | Required | Description |
| :--- | :---: | :--- |
| `PRIVATE_KEY` | yes | Deployer key (hex, `0x`-prefixed). |
| `VERIFIER_BYTECODE` | yes | Hex bytecode from `gen_evm_verifier`. No mock fallback. |
| `EXTRA_RELAYERS` | no | Comma-separated relay addresses authorized at deploy time (in addition to the deployer). |
| `RELAY_FUND_AMOUNT` | no | Wei sent from the deployer to each `EXTRA_RELAYERS` address after deploy. Default `0`. |

## Example (broadcast)

From `sietch-contracts/`:

```sh
export EXTRA_RELAYERS="0x..."
export RELAY_FUND_AMOUNT=1000000000000000000
VERIFIER_BYTECODE=$(cat ../sietch-core/verifier/BurnVerifier.bin) \
  forge script script/Deploy.s.sol:DeployScript \
    --rpc-url "$ETH_RPC_URL" --broadcast --skip-simulation
```

Load `ETH_RPC_URL` and keys from your own env or secrets manager. Do not rely on checked-in env files for production.

## Behavior notes

- **Exit reserve**: `initialize` is called with `0.002 ether` per deposit as exit reserve (covers a typical `withdraw()`). Change the constant in `Deploy.s.sol` if your network uses zero gas price or different economics.

- **Relayer funding**: When `RELAY_FUND_AMOUNT` is set, only addresses in `EXTRA_RELAYERS` receive the transfer (not the deployer). Useful on devnets where only default Anvil accounts are pre-funded.

- **Relayer set**: The deployer is always included; `EXTRA_RELAYERS` adds more entries to the initial set so you can skip separate `addRelayer` calls after deploy.
