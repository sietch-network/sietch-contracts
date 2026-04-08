mod run;

use clap::{Parser, ValueEnum};

/// Verify deployed Sietch contracts on Sourcify or Etherscan.
///
/// Run immediately after a successful `forge script` broadcast. Verifies:
///
///   1. `SietchBridge` implementation (no constructor args -- UUPS)
///   2. `ERC1967Proxy` (constructor args encoded automatically)
///   3. `SietchVerifier` wrapper (inner verifier address read from chain)
///
/// The raw inner verifier (ZK bytecode) is auto-generated and has no Solidity
/// source, so it cannot be verified and is intentionally skipped.
///
/// Requires: `forge` and `cast` in PATH, contracts compiled.
#[derive(Parser)]
#[command(name = "sietch-verify", version, about)]
struct Cli {
    /// `SietchBridge` implementation address (from deploy output)
    #[arg(long, env = "IMPL_ADDRESS")]
    impl_address: String,

    /// `ERC1967Proxy` address (the bridge proxy, from deploy output)
    #[arg(long, env = "PROXY_ADDRESS")]
    proxy_address: String,

    /// `SietchVerifier` wrapper address (from deploy output)
    #[arg(long, env = "VERIFIER_ADDRESS")]
    verifier_address: String,

    /// Ethereum JSON-RPC endpoint
    #[arg(long, env = "ETH_RPC_URL")]
    rpc_url: String,

    /// Verification backend
    #[arg(long, env = "VERIFIER", default_value = "sourcify")]
    verifier: VerifierBackend,

    /// Override the verifier endpoint URL.
    /// Sourcify devnet default: <http://localhost:5555>
    /// Sourcify public default: <https://sourcify.dev/server/>
    #[arg(long, env = "VERIFIER_URL")]
    verifier_url: Option<String>,

    /// Etherscan API key (required when --verifier=etherscan)
    #[arg(long, env = "ETHERSCAN_API_KEY")]
    etherscan_api_key: Option<String>,

    /// Chain ID. Inferred from --rpc-url via `cast chain-id` when omitted.
    #[arg(long, env = "CHAIN_ID")]
    chain_id: Option<String>,
}

#[derive(Clone, Debug, ValueEnum)]
enum VerifierBackend {
    Sourcify,
    Etherscan,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let chain_id = match cli.chain_id {
        Some(id) => id,
        None => run::infer_chain_id(&cli.rpc_url)?,
    };

    let verifier_url = match cli.verifier {
        VerifierBackend::Sourcify => Some(
            cli.verifier_url
                .unwrap_or_else(|| "https://sourcify.dev/server/".to_owned()),
        ),
        VerifierBackend::Etherscan => {
            if cli.etherscan_api_key.is_none() {
                anyhow::bail!(
                    "--etherscan-api-key (or ETHERSCAN_API_KEY) is required when --verifier=etherscan"
                );
            }
            cli.verifier_url
        }
    };

    let verifier_name = match cli.verifier {
        VerifierBackend::Sourcify => "sourcify",
        VerifierBackend::Etherscan => "etherscan",
    };

    println!("Chain ID:        {chain_id}");
    println!("Verifier:        {verifier_name}");
    println!("Implementation:  {}", cli.impl_address);
    println!("Proxy:           {}", cli.proxy_address);
    println!("SietchVerifier:  {}", cli.verifier_address);
    if let Some(url) = &verifier_url {
        println!("Verifier URL:    {url}");
    }
    println!();

    let base = run::BaseArgs {
        rpc_url: cli.rpc_url.clone(),
        chain_id: chain_id.clone(),
        verifier: verifier_name.to_owned(),
        verifier_url: verifier_url.clone(),
        etherscan_api_key: cli.etherscan_api_key.clone(),
    };

    // 1. SietchBridge implementation -- no constructor args (UUPS proxy pattern).
    println!("[1/3] Verifying SietchBridge implementation...");
    run::forge_verify(
        &base,
        &cli.impl_address,
        "src/SietchBridge.sol:SietchBridge",
        None,
    )?;
    println!("      done.");
    println!();

    // 2. ERC1967Proxy -- constructor(address implementation, bytes data).
    //    The proxy was deployed with `data = 0x` (empty bytes).
    println!("[2/3] Verifying ERC1967Proxy...");
    let proxy_constructor_args =
        run::encode_proxy_constructor_args(&cli.impl_address, &cli.rpc_url)?;
    run::forge_verify(
        &base,
        &cli.proxy_address,
        "lib/openzeppelin-contracts-upgradeable/lib/openzeppelin-contracts/contracts/proxy/ERC1967/ERC1967Proxy.sol:ERC1967Proxy",
        Some(&proxy_constructor_args),
    )?;
    println!("      done.");
    println!();

    // 3. SietchVerifier wrapper -- constructor(address _innerVerifier).
    //    We read the inner verifier address directly from the deployed contract.
    println!("[3/3] Verifying SietchVerifier wrapper...");
    let inner_verifier = run::read_inner_verifier(&cli.verifier_address, &cli.rpc_url)?;
    println!("      Inner verifier (read from chain): {inner_verifier}");
    let verifier_constructor_args =
        run::encode_verifier_constructor_args(&inner_verifier, &cli.rpc_url)?;
    run::forge_verify(
        &base,
        &cli.verifier_address,
        "src/SietchVerifier.sol:SietchVerifier",
        Some(&verifier_constructor_args),
    )?;
    println!("      done.");
    println!();

    println!("All contracts submitted for verification.");
    println!("Check status at:");
    match cli.verifier {
        VerifierBackend::Sourcify => {
            let url = verifier_url.unwrap_or_default();
            println!("  {url}v2/contract/{chain_id}/{}", cli.impl_address);
            println!("  {url}v2/contract/{chain_id}/{}", cli.proxy_address);
            println!("  {url}v2/contract/{chain_id}/{}", cli.verifier_address);
        }
        VerifierBackend::Etherscan => {
            println!(
                "  https://sepolia.etherscan.io/address/{}#code  (or mainnet equivalent)",
                cli.proxy_address
            );
        }
    }

    println!();
    println!("Next: upload function/event selectors to openchain.xyz (optional):");
    println!("  sietch-abi upload-signatures --abi-dir abi");

    Ok(())
}
