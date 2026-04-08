use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

pub struct BaseArgs {
    pub rpc_url: String,
    pub chain_id: String,
    pub verifier: String,
    pub verifier_url: Option<String>,
    pub etherscan_api_key: Option<String>,
}

pub fn infer_chain_id(rpc_url: &str) -> Result<String> {
    let out = Command::new("cast")
        .args(["chain-id", "--rpc-url", rpc_url])
        .stderr(Stdio::inherit())
        .output()
        .context("failed to run 'cast chain-id' -- is Foundry installed?")?;

    if !out.status.success() {
        bail!("'cast chain-id' failed with status {}", out.status);
    }

    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

pub fn read_inner_verifier(verifier_address: &str, rpc_url: &str) -> Result<String> {
    let out = Command::new("cast")
        .args([
            "call",
            verifier_address,
            "INNER_VERIFIER()(address)",
            "--rpc-url",
            rpc_url,
        ])
        .stderr(Stdio::inherit())
        .output()
        .context("failed to run 'cast call' to read INNER_VERIFIER")?;

    if !out.status.success() {
        bail!(
            "'cast call INNER_VERIFIER()' failed with status {}",
            out.status
        );
    }

    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

pub fn encode_proxy_constructor_args(impl_address: &str, rpc_url: &str) -> Result<String> {
    abi_encode_args("constructor(address,bytes)", &[impl_address, "0x"], rpc_url)
}

pub fn encode_verifier_constructor_args(inner_verifier: &str, rpc_url: &str) -> Result<String> {
    abi_encode_args("constructor(address)", &[inner_verifier], rpc_url)
}

fn abi_encode_args(sig: &str, args: &[&str], _rpc_url: &str) -> Result<String> {
    let mut cmd_args = vec!["abi-encode", sig];
    cmd_args.extend_from_slice(args);

    let out = Command::new("cast")
        .args(&cmd_args)
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("failed to run 'cast abi-encode {sig}'"))?;

    if !out.status.success() {
        bail!("'cast abi-encode {sig}' failed with status {}", out.status);
    }

    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

pub fn forge_verify(
    base: &BaseArgs,
    address: &str,
    contract: &str,
    constructor_args: Option<&str>,
) -> Result<()> {
    let mut cmd = Command::new("forge");
    cmd.arg("verify-contract")
        .arg("--rpc-url")
        .arg(&base.rpc_url)
        .arg("--chain")
        .arg(&base.chain_id)
        .arg("--verifier")
        .arg(&base.verifier);

    if let Some(url) = &base.verifier_url {
        cmd.arg("--verifier-url").arg(url);
    }

    if let Some(key) = &base.etherscan_api_key {
        cmd.arg("--etherscan-api-key").arg(key);
    }

    if let Some(args) = constructor_args {
        cmd.arg("--constructor-args").arg(args);
    }

    cmd.arg(address).arg(contract);

    let status = cmd
        .status()
        .with_context(|| format!("failed to run 'forge verify-contract' for {contract}"))?;

    if !status.success() {
        bail!("'forge verify-contract' for {contract} failed with status {status}");
    }

    Ok(())
}
