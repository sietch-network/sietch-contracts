use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::abi::{abi_files_in, function_signature, load_abi_file};
use crate::keccak::selector_hex;

/// Generate Otterscan-compatible 4-byte selector files from ABI JSON arrays.
///
/// Mirrors `scripts/export-signatures.sh`:
///   - reads all `*.abi.json` files from `<abi-dir>/`
///   - for each function entry computes the 4-byte selector via keccak256
///   - writes `<sig-dir>/<selector>` containing the human-readable signature
///
/// The `signatures/` directory is cleared before writing so stale entries from
/// removed functions are not left behind.
pub fn run(abi_dir: &Path, sig_dir: &Path) -> Result<()> {
    if !abi_dir.is_dir() {
        bail!(
            "abi/ directory not found at {}. Run 'export-abi' first.",
            abi_dir.display()
        );
    }

    // Wipe and recreate the signatures directory to match the shell script
    // behaviour (avoids stale selectors from renamed/removed functions).
    if sig_dir.exists() {
        std::fs::remove_dir_all(sig_dir)
            .with_context(|| format!("removing {}", sig_dir.display()))?;
    }
    std::fs::create_dir_all(sig_dir).with_context(|| format!("creating {}", sig_dir.display()))?;

    let abi_files = abi_files_in(abi_dir)?;
    if abi_files.is_empty() {
        bail!("no *.abi.json files found in {}", abi_dir.display());
    }

    let mut total_sigs = 0usize;
    let mut contracts = 0usize;

    for abi_path in &abi_files {
        let contract = abi_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .trim_end_matches(".abi.json");

        println!("processing: {contract}");

        let entries = load_abi_file(abi_path)?;

        for entry in &entries {
            let Some(sig) = function_signature(entry) else {
                continue;
            };

            let selector = selector_hex(&sig);
            let out_path = sig_dir.join(&selector);

            std::fs::write(&out_path, &sig)
                .with_context(|| format!("writing signature file {}", out_path.display()))?;

            println!("  {selector} -> {sig}");
            total_sigs += 1;
        }

        contracts += 1;
    }

    println!();
    println!(
        "exported {total_sigs} signature(s) from {contracts} contract(s) to {}",
        sig_dir.display()
    );

    Ok(())
}
