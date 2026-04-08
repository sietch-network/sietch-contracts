use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::Value;

/// A parsed ABI entry (function, event, error, constructor, etc.).
pub type AbiEntry = Value;

/// Load an ABI array from a plain `*.abi.json` file that contains a JSON array
/// at the top level (the format produced by `export-abi`).
pub fn load_abi_file(path: &Path) -> Result<Vec<AbiEntry>> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let value: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing JSON in {}", path.display()))?;
    match value {
        Value::Array(entries) => Ok(entries),
        _ => bail!("{} is not a JSON array", path.display()),
    }
}

/// Extract the ABI array from a Foundry artifact JSON (which has the form
/// `{ "abi": [...], "bytecode": { ... }, ... }`).
pub fn extract_abi_from_artifact(artifact_path: &Path) -> Result<Vec<AbiEntry>> {
    let raw = std::fs::read_to_string(artifact_path)
        .with_context(|| format!("reading {}", artifact_path.display()))?;
    let mut value: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing JSON in {}", artifact_path.display()))?;
    let abi = value
        .get_mut("abi")
        .with_context(|| {
            format!(
                "no 'abi' key in Foundry artifact {}",
                artifact_path.display()
            )
        })?
        .take();
    match abi {
        Value::Array(entries) => Ok(entries),
        _ => bail!("'abi' field in {} is not an array", artifact_path.display()),
    }
}

/// Compute the canonical text signature for a function ABI entry.
///
/// Returns `None` when the entry is not a function.
pub fn function_signature(entry: &AbiEntry) -> Option<String> {
    if entry.get("type")?.as_str()? != "function" {
        return None;
    }
    let name = entry.get("name")?.as_str()?;
    let params = canonical_params(entry.get("inputs")?);
    Some(format!("{name}({params})"))
}

/// Compute the canonical text signature for an event ABI entry.
///
/// Returns `None` when the entry is not an event.
pub fn event_signature(entry: &AbiEntry) -> Option<String> {
    if entry.get("type")?.as_str()? != "event" {
        return None;
    }
    let name = entry.get("name")?.as_str()?;
    let params = canonical_params(entry.get("inputs")?);
    Some(format!("{name}({params})"))
}

/// Build a comma-separated list of canonical types from a JSON `inputs` array.
///
/// Handles tuples recursively so that `(uint256,address)` style types are
/// emitted correctly.
fn canonical_params(inputs: &Value) -> String {
    let Some(arr) = inputs.as_array() else {
        return String::new();
    };
    arr.iter().map(canonical_type).collect::<Vec<_>>().join(",")
}

/// Return the canonical ABI type string for a single input/output entry.
fn canonical_type(entry: &Value) -> String {
    let ty = entry
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("uint256");

    if ty == "tuple" || ty.starts_with("tuple[") {
        let components = entry
            .get("components")
            .map(canonical_params)
            .unwrap_or_default();
        // Replace the leading "tuple" with "(components)" to get the full type.
        let suffix = &ty["tuple".len()..]; // e.g. "" or "[]" or "[3]"
        format!("({components}){suffix}")
    } else {
        ty.to_owned()
    }
}

/// Discover all `*.abi.json` files in a directory.
pub fn abi_files_in(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries =
        std::fs::read_dir(dir).with_context(|| format!("reading directory {}", dir.display()))?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(std::result::Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".abi.json"))
        })
        .collect();
    paths.sort();
    Ok(paths)
}
