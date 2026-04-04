#!/usr/bin/env bash
# Verify deployed SietchBridge contracts on Sourcify or Etherscan.
#
# Run immediately after a successful forge script broadcast. Verifies:
#   1. SietchBridge implementation
#   2. ERC1967Proxy (proxy contract)
#   3. SietchVerifier wrapper
#
# The inner verifier (raw ZK bytecode) is auto-generated and has no
# Solidity source, so it cannot be verified and is intentionally skipped.
#
# Required environment variables:
#   IMPL_ADDRESS      - SietchBridge implementation address (from deploy output)
#   PROXY_ADDRESS     - ERC1967Proxy address (the bridge proxy, from deploy output)
#   VERIFIER_ADDRESS  - SietchVerifier wrapper address (from deploy output)
#   ETH_RPC_URL       - Ethereum JSON-RPC endpoint
#
# Optional environment variables:
#   VERIFIER          - "sourcify" (default) or "etherscan"
#   VERIFIER_URL      - Override verifier endpoint.
#                       Sourcify devnet: http://localhost:5555
#                       Sourcify public: https://sourcify.dev/server (default when VERIFIER=sourcify)
#   ETHERSCAN_API_KEY - Required when VERIFIER=etherscan
#   CHAIN_ID          - Chain ID (default: $ETH_CHAIN_ID, or inferred from ETH_RPC_URL via cast)
#
# Usage (devnet, Sourcify):
#   IMPL_ADDRESS=0x... PROXY_ADDRESS=0x... VERIFIER_ADDRESS=0x... \
#   ETH_RPC_URL=http://127.0.0.1:8545 \
#   VERIFIER_URL=http://localhost:5555 \
#   ./scripts/verify.sh
#
# Usage (Sepolia, Etherscan):
#   IMPL_ADDRESS=0x... PROXY_ADDRESS=0x... VERIFIER_ADDRESS=0x... \
#   ETH_RPC_URL=$SEPOLIA_RPC_URL \
#   VERIFIER=etherscan \
#   ETHERSCAN_API_KEY=$ETHERSCAN_API_KEY \
#   ./scripts/verify.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Required
IMPL_ADDRESS="${IMPL_ADDRESS:?IMPL_ADDRESS must be set (SietchBridge implementation)}"
PROXY_ADDRESS="${PROXY_ADDRESS:?PROXY_ADDRESS must be set (ERC1967Proxy)}"
VERIFIER_ADDRESS="${VERIFIER_ADDRESS:?VERIFIER_ADDRESS must be set (SietchVerifier wrapper)}"
ETH_RPC_URL="${ETH_RPC_URL:?ETH_RPC_URL must be set}"

# Optional
VERIFIER="${VERIFIER:-sourcify}"
CHAIN_ID="${CHAIN_ID:-${ETH_CHAIN_ID:-$(cast chain-id --rpc-url "$ETH_RPC_URL")}}"

echo "Chain ID:        $CHAIN_ID"
echo "Verifier:        $VERIFIER"
echo "Implementation:  $IMPL_ADDRESS"
echo "Proxy:           $PROXY_ADDRESS"
echo "SietchVerifier:  $VERIFIER_ADDRESS"
echo ""

# Build the base verify command arguments.
base_args=(
    --rpc-url "$ETH_RPC_URL"
    --chain "$CHAIN_ID"
    --verifier "$VERIFIER"
)

if [[ "$VERIFIER" == "sourcify" ]]; then
    VERIFIER_URL="${VERIFIER_URL:-https://sourcify.dev/server/}"
    base_args+=(--verifier-url "$VERIFIER_URL")
    echo "Sourcify URL:    $VERIFIER_URL"
elif [[ "$VERIFIER" == "etherscan" ]]; then
    ETHERSCAN_API_KEY="${ETHERSCAN_API_KEY:?ETHERSCAN_API_KEY must be set when VERIFIER=etherscan}"
    base_args+=(--etherscan-api-key "$ETHERSCAN_API_KEY")
fi

echo ""

# 1. Verify the SietchBridge implementation (no constructor args -- UUPS).
echo "[1/3] Verifying SietchBridge implementation..."
forge verify-contract \
    "${base_args[@]}" \
    "$IMPL_ADDRESS" \
    src/SietchBridge.sol:SietchBridge
echo "      done."
echo ""

# 2. Verify the ERC1967Proxy.
#    Constructor args: (address implementation, bytes data)
#    We use the forge artifact directly; the proxy source is from OZ.
echo "[2/3] Verifying ERC1967Proxy..."
forge verify-contract \
    "${base_args[@]}" \
    --constructor-args "$(cast abi-encode 'constructor(address,bytes)' "$IMPL_ADDRESS" "0x")" \
    "$PROXY_ADDRESS" \
    lib/openzeppelin-contracts-upgradeable/lib/openzeppelin-contracts/contracts/proxy/ERC1967/ERC1967Proxy.sol:ERC1967Proxy
echo "      done."
echo ""

# 3. Verify the SietchVerifier wrapper.
#    Constructor arg: address _innerVerifier -- unknown at script time,
#    so we read it from the deployed contract.
echo "[3/3] Verifying SietchVerifier wrapper..."
INNER_VERIFIER="$(cast call "$VERIFIER_ADDRESS" "INNER_VERIFIER()(address)" --rpc-url "$ETH_RPC_URL")"
echo "      Inner verifier (read from chain): $INNER_VERIFIER"
forge verify-contract \
    "${base_args[@]}" \
    --constructor-args "$(cast abi-encode 'constructor(address)' "$INNER_VERIFIER")" \
    "$VERIFIER_ADDRESS" \
    src/SietchVerifier.sol:SietchVerifier
echo "      done."
echo ""

echo "All contracts submitted for verification."
echo "Check status at:"
if [[ "$VERIFIER" == "sourcify" ]]; then
    echo "  ${VERIFIER_URL}v2/contract/${CHAIN_ID}/${IMPL_ADDRESS}"
    echo "  ${VERIFIER_URL}v2/contract/${CHAIN_ID}/${PROXY_ADDRESS}"
    echo "  ${VERIFIER_URL}v2/contract/${CHAIN_ID}/${VERIFIER_ADDRESS}"
else
    echo "  https://sepolia.etherscan.io/address/${PROXY_ADDRESS}#code  (or mainnet equivalent)"
fi

echo ""
echo "Next: upload function/event selectors to openchain.xyz (optional but recommended):"
echo "  ./scripts/upload-signatures.sh"
