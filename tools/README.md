# sietch-contracts tools

Pre-built release binaries for the Sietch contract toolchain. These are committed to the repository so they can be called directly without a local Rust toolchain.

| Binary           | Source                  | Purpose                                          |
| :--------------- | :---------------------- | :----------------------------------------------- |
| `tools/sietch-abi`    | `sietch-abi-cli/`  | ABI export, Otterscan signatures, ConfigMap, upload |
| `tools/sietch-verify` | `sietch-verify-cli/` | Contract verification on Sourcify or Etherscan  |

The Makefile calls these binaries directly. Run `make tools-build` to rebuild them after changing source under `tools/*/src/`.

## Table of Contents

- [sietch-abi](#sietch-abi)
  - [export-abi](#export-abi)
  - [export-signatures](#export-signatures)
  - [gen-configmap](#gen-configmap)
  - [upload-signatures](#upload-signatures)
- [sietch-verify](#sietch-verify)
- [Rebuilding the binaries](#rebuilding-the-binaries)

---

## sietch-abi

Handles the full post-build ABI pipeline: extract, index, publish.

All subcommands default to the paths used by the Makefile (`out/`, `abi/`, `signatures/`), so they work without arguments when run from the `sietch-contracts/` root.

```
tools/sietch-abi <SUBCOMMAND> [OPTIONS]
tools/sietch-abi --help
tools/sietch-abi <SUBCOMMAND> --help
```

### export-abi

Reads Foundry build artifacts from `out/` and writes a clean ABI JSON array per contract into `abi/`.

Requires `forge build` to have run first.

```
tools/sietch-abi export-abi [OPTIONS]
```

| Flag           | Default            | Description                                          |
| :------------- | :----------------- | :--------------------------------------------------- |
| `--out-dir`    | `out`              | Foundry output directory                             |
| `--abi-dir`    | `abi`              | Directory to write `*.abi.json` files into           |
| `--contract`   | `SietchBridge`, `SietchVerifier` | Contract names to export; may be repeated |

The flag `--contract` is repeatable. To export a single contract or add one not in the default list:

```sh
tools/sietch-abi export-abi --contract SietchBridge
tools/sietch-abi export-abi --contract SietchBridge --contract MyOtherContract
```

Output files are named `<Contract>.abi.json` and contain a JSON array (not the full Foundry artifact). These files are committed and consumed by the Rust bindings package in `sietch-core`.

### export-signatures

Reads all `*.abi.json` files from `abi/` and writes one file per function selector into `signatures/`. Each file is named by its 4-byte hex selector (no `0x` prefix) and contains the human-readable signature string.

The `signatures/` directory is fully cleared before writing, so stale selectors from removed or renamed functions are never left behind.

Selectors are computed via keccak256 natively -- `cast` is not required.

```
tools/sietch-abi export-signatures [OPTIONS]
```

| Flag        | Default      | Description                               |
| :---------- | :----------- | :---------------------------------------- |
| `--abi-dir` | `abi`        | Directory containing `*.abi.json` files   |
| `--sig-dir` | `signatures` | Directory to write selector files into    |

Otterscan resolves method names by reading files at `/signatures/<selector>`. Mount the `signatures/` directory into the Otterscan container:

```sh
docker run ... -v $(pwd)/signatures:/usr/share/nginx/html/signatures otterscan/otterscan
```

### gen-configmap

Combines the `signatures/` selector files and the event topic0 hashes derived from `abi/` into a single Kubernetes `ConfigMap` YAML, written to stdout. Pipe the output to a file or directly to `kubectl apply`.

```
tools/sietch-abi gen-configmap [OPTIONS]
```

| Flag          | Default                  | Description                                     |
| :------------ | :----------------------- | :---------------------------------------------- |
| `--abi-dir`   | `abi`                    | Directory containing `*.abi.json` files         |
| `--sig-dir`   | `signatures`             | Directory containing selector files             |
| `--name`      | `otterscan-signatures`   | `metadata.name` of the ConfigMap                |
| `--namespace` | `sietch-devnet`          | `metadata.namespace` of the ConfigMap           |

The ConfigMap contains two key prefixes:

- `sig-<4-byte-hex>` -- function selector to human-readable signature
- `topic-<32-byte-hex>` -- event topic0 hash to human-readable signature

Standard usage (matches `make sync-k8s`):

```sh
tools/sietch-abi gen-configmap > ../sietch-core/deploy/k8s/base/core/04a-otterscan-signatures.yaml
```

Devnet override example:

```sh
tools/sietch-abi gen-configmap \
  --name otterscan-signatures \
  --namespace my-namespace \
  > path/to/configmap.yaml
```

### upload-signatures

Reads all `*.abi.json` files from `abi/` and POSTs their function and event signatures to the openchain.xyz signature database (hosted at `api.4byte.sourcify.dev`). This makes method names resolvable in any block explorer that queries that database, including Etherscan and Blockscout, even for unverified contracts.

The operation is idempotent. Re-uploading already-known signatures is a no-op on the server side. Does not require Foundry or `cast`.

```
tools/sietch-abi upload-signatures [OPTIONS]
```

| Flag        | Default | Description                             |
| :---------- | :------ | :-------------------------------------- |
| `--abi-dir` | `abi`   | Directory containing `*.abi.json` files |

```sh
tools/sietch-abi upload-signatures
tools/sietch-abi upload-signatures --abi-dir path/to/abi
```

---

## sietch-verify

Verifies the three deployed Sietch contracts against Sourcify or Etherscan in a single command. Run immediately after a successful `forge script` broadcast.

Contracts verified (in order):

1. `SietchBridge` implementation -- no constructor args (UUPS pattern)
2. `ERC1967Proxy` -- constructor args encoded automatically from the implementation address
3. `SietchVerifier` wrapper -- inner verifier address read live from chain via `cast call`

The raw inner ZK verifier has no Solidity source and is intentionally skipped.

Requires `forge` and `cast` in `PATH`.

```
tools/sietch-verify [OPTIONS]
```

### Required arguments

All four of these must be provided, either as flags or environment variables:

| Flag                | Env var            | Description                              |
| :------------------ | :----------------- | :--------------------------------------- |
| `--impl-address`    | `IMPL_ADDRESS`     | `SietchBridge` implementation address   |
| `--proxy-address`   | `PROXY_ADDRESS`    | `ERC1967Proxy` address                  |
| `--verifier-address`| `VERIFIER_ADDRESS` | `SietchVerifier` wrapper address        |
| `--rpc-url`         | `ETH_RPC_URL`      | Ethereum JSON-RPC endpoint               |

### Optional arguments

| Flag                  | Env var              | Default                          | Description                                       |
| :-------------------- | :------------------- | :------------------------------- | :------------------------------------------------ |
| `--verifier`          | `VERIFIER`           | `sourcify`                       | Verification backend: `sourcify` or `etherscan`  |
| `--verifier-url`      | `VERIFIER_URL`       | `https://sourcify.dev/server/`   | Override verifier endpoint URL                    |
| `--etherscan-api-key` | `ETHERSCAN_API_KEY`  | --                               | Required when `--verifier=etherscan`              |
| `--chain-id`          | `CHAIN_ID`           | inferred via `cast chain-id`     | Chain ID; inferred from RPC when omitted          |

### Sourcify (default)

Public Sourcify:

```sh
tools/sietch-verify \
  --impl-address    0xABC... \
  --proxy-address   0xDEF... \
  --verifier-address 0x123... \
  --rpc-url         $SEPOLIA_RPC_URL
```

Local devnet Sourcify instance:

```sh
tools/sietch-verify \
  --impl-address    0xABC... \
  --proxy-address   0xDEF... \
  --verifier-address 0x123... \
  --rpc-url         http://127.0.0.1:8545 \
  --verifier-url    http://localhost:5555
```

### Etherscan

```sh
tools/sietch-verify \
  --impl-address    0xABC... \
  --proxy-address   0xDEF... \
  --verifier-address 0x123... \
  --rpc-url         $SEPOLIA_RPC_URL \
  --verifier        etherscan \
  --etherscan-api-key $ETHERSCAN_API_KEY
```

Or equivalently using environment variables, which is the typical CI pattern:

```sh
export IMPL_ADDRESS=0xABC...
export PROXY_ADDRESS=0xDEF...
export VERIFIER_ADDRESS=0x123...
export ETH_RPC_URL=$SEPOLIA_RPC_URL
export VERIFIER=etherscan
export ETHERSCAN_API_KEY=$ETHERSCAN_API_KEY

tools/sietch-verify
```

---

## Rebuilding the binaries

The binaries target macOS arm64. Rebuild them after any source change under `tools/*/src/`:

```sh
make tools-build
```

This runs `cargo build --release` for each crate and copies the output binary to `tools/sietch-abi` and `tools/sietch-verify`. Requires a Rust toolchain (`rustup` or system Rust >= 1.85).

To rebuild a single tool:

```sh
cargo build --release --manifest-path tools/sietch-abi-cli/Cargo.toml
cp tools/sietch-abi-cli/target/release/sietch-abi tools/sietch-abi

cargo build --release --manifest-path tools/sietch-verify-cli/Cargo.toml
cp tools/sietch-verify-cli/target/release/sietch-verify tools/sietch-verify
```
