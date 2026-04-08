use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::Value;

pub type AbiEntry = Value;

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

/// Extract the ABI array from a Foundry build artifact.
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

pub fn function_signature(entry: &AbiEntry) -> Option<String> {
    if entry.get("type")?.as_str()? != "function" {
        return None;
    }
    let name = entry.get("name")?.as_str()?;
    let params = canonical_params(entry.get("inputs")?);
    Some(format!("{name}({params})"))
}

pub fn event_signature(entry: &AbiEntry) -> Option<String> {
    if entry.get("type")?.as_str()? != "event" {
        return None;
    }
    let name = entry.get("name")?.as_str()?;
    let params = canonical_params(entry.get("inputs")?);
    Some(format!("{name}({params})"))
}

/// Handles tuples recursively.
fn canonical_params(inputs: &Value) -> String {
    let Some(arr) = inputs.as_array() else {
        return String::new();
    };
    arr.iter().map(canonical_type).collect::<Vec<_>>().join(",")
}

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
        let suffix = &ty["tuple".len()..];
        format!("({components}){suffix}")
    } else {
        ty.to_owned()
    }
}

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
