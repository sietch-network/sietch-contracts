# Deploy script (`Deploy.s.sol`)

## Environment

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `PRIVATE_KEY` | yes | -- | Deployer key (hex, `0x`-prefixed). |
| `VERIFIER_BYTECODE` | yes | -- | Hex bytecode from `gen_evm_verifier`. |
| `OWNER_ADDRESS` | no | deployer | Bridge owner (upgrade authority, pause, relayer management). Set to a multisig for mainnet. |
| `TREASURY_ADDRESS` | no | deployer | Protocol fee recipient. Set to a separate address for mainnet. |
| `EXIT_RESERVE_PER_DEPOSIT` | no | `0.002 ether` | Per-deposit exit reserve in wei. Set to `0` for zero-gas networks. |
| `EXTRA_RELAYERS` | no | -- | Comma-separated relay addresses authorized at deploy time (in addition to the deployer). |
| `RELAY_FUND_AMOUNT` | no | `0` | Wei sent from the deployer to each `EXTRA_RELAYERS` address after deploy. |

## Devnet example

All optional vars default to the deployer address, so a single-key devnet deploy works without extra configuration:

```sh
VERIFIER_BYTECODE=$(cat ../sietch-core/verifier/BurnVerifier.bin) \
  forge script script/Deploy.s.sol:DeployScript \
    --rpc-url "$ETH_RPC_URL" --broadcast --skip-simulation
```

Add relayers and funding for multi-validator devnet:

```sh
export EXTRA_RELAYERS="0x71bE63f3384f5fb98995898A86B02Fb2426c5788"
export RELAY_FUND_AMOUNT=1000000000000000000
VERIFIER_BYTECODE=$(cat ../sietch-core/verifier/BurnVerifier.bin) \
  forge script script/Deploy.s.sol:DeployScript \
    --rpc-url "$ETH_RPC_URL" --broadcast --skip-simulation
```

## Mainnet example

Separate deployer, owner (multisig), and treasury. Simulate first, then broadcast:

```sh
export OWNER_ADDRESS="0x<multisig>"
export TREASURY_ADDRESS="0x<treasury>"
export EXIT_RESERVE_PER_DEPOSIT=2000000000000000
VERIFIER_BYTECODE=$(cat ../sietch-core/verifier/BurnVerifier.bin) \
  forge script script/Deploy.s.sol:DeployScript \
    --rpc-url "$ETH_RPC_URL" --broadcast
```

> [!WARNING]
> `--skip-simulation` bypasses Foundry's dry-run. Use it only on devnet. Always simulate mainnet deploys first.

## Behavior notes

- **Exit reserve**: `initialize` is called with `EXIT_RESERVE_PER_DEPOSIT` (default `0.002 ether`). This covers a typical sponsored `withdraw()` gas cost at ~80 gwei.

- **Relayer funding**: Uses `call{value:}` instead of `transfer`, so contract relayers (multisigs, smart wallets) are supported. The script checks deployer balance before broadcast.

- **Relayer set**: The deployer is always included in the initial relayer set. `EXTRA_RELAYERS` adds more entries.

- **Owner / Treasury**: Both default to the deployer for fast devnet iteration. On mainnet, transfer ownership to a multisig and set treasury to a separate address from day one.

- **Bytecode verification**: The script asserts `innerVerifier.code.length > 0` after `create` to catch malformed `VERIFIER_BYTECODE` before the rest of the deploy proceeds.
