use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::abi::extract_abi_from_artifact;

/// Export clean ABI JSON arrays from Foundry artifacts into `<abi-dir>/`.
///
/// Mirrors `scripts/export-abi.sh`:
///   - reads  `<out-dir>/<Contract>.sol/<Contract>.json`
///   - writes `<abi-dir>/<Contract>.abi.json`
pub fn run(out_dir: &Path, abi_dir: &Path, contracts: &[String]) -> Result<()> {
    if !out_dir.is_dir() {
        bail!(
            "out/ directory not found at {}. Run 'forge build' first.",
            out_dir.display()
        );
    }

    std::fs::create_dir_all(abi_dir).with_context(|| format!("creating {}", abi_dir.display()))?;

    let mut exported = 0usize;
    for contract in contracts {
        let artifact = out_dir
            .join(format!("{contract}.sol"))
            .join(format!("{contract}.json"));

        if !artifact.is_file() {
            eprintln!(
                "warning: artifact not found, skipping: {}",
                artifact.display()
            );
            continue;
        }

        let abi = extract_abi_from_artifact(&artifact)?;
        let dest = abi_dir.join(format!("{contract}.abi.json"));
        let json = serde_json::to_string_pretty(&abi).context("serializing ABI to JSON")?;
        std::fs::write(&dest, json).with_context(|| format!("writing {}", dest.display()))?;

        println!("exported: {}", dest.display());
        exported += 1;
    }

    if exported == 0 {
        bail!("no artifacts found for the requested contracts");
    }

    Ok(())
}
