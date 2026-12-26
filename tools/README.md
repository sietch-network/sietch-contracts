# sietch-contracts tools

Pre-built release binaries for the Sietch contract toolchain, committed so they work without a local Rust toolchain.

| Binary              | Source             | Purpose                                             |
| :------------------ | :----------------- | :-------------------------------------------------- |
| `tools/sietch-abi`  | `sietch-abi-cli/`  | ABI export, Otterscan signatures, ConfigMap, upload |
| `tools/sietch-verify` | `sietch-verify-cli/` | Contract verification on Sourcify or Etherscan  |

The Makefile calls these directly, except in `make abi`. Run `make tools-build` to rebuild after changing source under `tools/*/src/`.

`make abi` and CI run `export-abi` from source with `cargo run`. The committed `tools/sietch-abi` has the old `export-abi` behaviour until it is rebuilt: it skips a missing artifact with a warning, and by default exports only `SietchBridge` and `SietchVerifier`.

---

## sietch-abi

Post-build ABI pipeline: extract, index, publish.

All subcommands default to the Makefile paths (`out/`, `abi/`, `signatures/`) and work without arguments from the `sietch-contracts/` root.

```sh
tools/sietch-abi <SUBCOMMAND> [OPTIONS]
```

### export-abi

Extracts ABI JSON arrays from Foundry artifacts in `out/` and writes `<Contract>.abi.json` into `abi/`. Requires `forge build` first. A missing artifact is an error, and no ABI file is written.

| Flag         | Default                                                                                 | Description                    |
| :----------- | :-------------------------------------------------------------------------------------- | :----------------------------- |
| `--out-dir`  | `out`                                                                                   | Foundry output directory       |
| `--abi-dir`  | `abi`                                                                                   | Output directory for ABI files |
| `--contract` | `SietchBridge`, `SietchRoot`, `SietchValidatorSet`, `SietchVault`, `SietchVerifier`, `SlhDsaVerifier` | Contract names; repeatable     |

Output files contain a JSON array (not the full Foundry artifact) and are consumed by the Rust bindings in `sietch-core`.

### export-signatures

Writes one file per function selector into `signatures/`, named by its 4-byte hex selector (no `0x` prefix). Clears `signatures/` before writing.

| Flag        | Default      | Description                             |
| :---------- | :----------- | :-------------------------------------- |
| `--abi-dir` | `abi`        | Directory containing `*.abi.json` files |
| `--sig-dir` | `signatures` | Output directory for selector files     |

Mount the output into Otterscan:

```sh
docker run ... -v $(pwd)/signatures:/usr/share/nginx/html/signatures otterscan/otterscan
```

### gen-configmap

Combines function selectors and event topic0 hashes into a Kubernetes `ConfigMap` YAML on stdout.

| Flag          | Default                | Description                           |
| :------------ | :--------------------- | :------------------------------------ |
| `--abi-dir`   | `abi`                  | Directory containing `*.abi.json`     |
| `--sig-dir`   | `signatures`           | Directory containing selector files   |
| `--name`      | `otterscan-signatures` | ConfigMap `metadata.name`             |
| `--namespace` | `sietch-devnet`        | ConfigMap `metadata.namespace`        |

```sh
tools/sietch-abi gen-configmap > ../sietch-core/deploy/k8s/base/core/04a-otterscan-signatures.yaml
```

### upload-signatures

POSTs function and event signatures from `abi/` to the openchain.xyz database (`api.4byte.sourcify.dev`). Idempotent -- does not require Foundry.

| Flag        | Default | Description                             |
| :---------- | :------ | :-------------------------------------- |
| `--abi-dir` | `abi`   | Directory containing `*.abi.json` files |

---

## sietch-verify

Verifies deployed Sietch contracts against Sourcify or Etherscan. Run after a successful `forge script` broadcast. Requires `forge` and `cast` in `PATH`.

Contracts verified (in order):

1. `SietchBridge` implementation -- no constructor args (UUPS)
2. `ERC1967Proxy` -- constructor args encoded automatically
3. `SietchVerifier` wrapper -- inner verifier address read from chain

The raw inner ZK verifier has no Solidity source and is skipped.

### Required

| Flag                 | Env var            | Description                           |
| :------------------- | :----------------- | :------------------------------------ |
| `--impl-address`     | `IMPL_ADDRESS`     | `SietchBridge` implementation address |
| `--proxy-address`    | `PROXY_ADDRESS`    | `ERC1967Proxy` address                |
| `--verifier-address` | `VERIFIER_ADDRESS` | `SietchVerifier` wrapper address      |
| `--rpc-url`          | `ETH_RPC_URL`      | Ethereum JSON-RPC endpoint            |

### Optional

| Flag                  | Env var              | Default                        | Description                                  |
| :-------------------- | :------------------- | :----------------------------- | :------------------------------------------- |
| `--verifier`          | `VERIFIER`           | `sourcify`                     | Backend: `sourcify` or `etherscan`           |
| `--verifier-url`      | `VERIFIER_URL`       | `https://sourcify.dev/server/` | Override verifier endpoint                   |
| `--etherscan-api-key` | `ETHERSCAN_API_KEY`  | --                             | Required when `--verifier=etherscan`         |
| `--chain-id`          | `CHAIN_ID`           | inferred via `cast chain-id`   | Override chain ID                            |

### Examples

Sourcify (default):

```sh
tools/sietch-verify \
  --impl-address    0xABC... \
  --proxy-address   0xDEF... \
  --verifier-address 0x123... \
  --rpc-url         $SEPOLIA_RPC_URL
```

Etherscan:

```sh
tools/sietch-verify \
  --impl-address    0xABC... \
  --proxy-address   0xDEF... \
  --verifier-address 0x123... \
  --rpc-url         $SEPOLIA_RPC_URL \
  --verifier        etherscan \
  --etherscan-api-key $ETHERSCAN_API_KEY
```

---

## Rebuilding the binaries

Targets macOS arm64. Requires Rust >= 1.85.

```sh
make tools-build
```
