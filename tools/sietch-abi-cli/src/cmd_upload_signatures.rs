use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::abi::{abi_files_in, event_signature, function_signature, load_abi_file};

const IMPORT_URL: &str = "https://api.4byte.sourcify.dev/signature-database/v1/import";

/// Upload function and event signatures from ABI JSON files to the openchain.xyz
/// signature database (now hosted at `api.4byte.sourcify.dev`).
///
/// Mirrors `scripts/upload-signatures.sh` (which delegates to `cast upload-signature`).
/// The operation is idempotent -- re-uploading already-known signatures is a no-op
/// on the server side.
///
/// Requires network access. Does not require Foundry.
pub fn run(abi_dir: &Path) -> Result<()> {
    if !abi_dir.is_dir() {
        bail!(
            "abi/ directory not found at {}. Run 'export-abi' first.",
            abi_dir.display()
        );
    }

    let abi_files = abi_files_in(abi_dir)?;
    if abi_files.is_empty() {
        bail!("no *.abi.json files found in {}", abi_dir.display());
    }

    let mut functions: Vec<String> = Vec::new();
    let mut events: Vec<String> = Vec::new();

    for abi_path in &abi_files {
        let contract = abi_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .trim_end_matches(".abi.json");

        println!("collecting signatures from: {contract}");

        let entries = load_abi_file(abi_path)?;
        for entry in &entries {
            if let Some(sig) = function_signature(entry) {
                functions.push(sig);
            } else if let Some(sig) = event_signature(entry) {
                events.push(sig);
            }
        }
    }

    functions.sort();
    functions.dedup();
    events.sort();
    events.dedup();

    println!();
    println!(
        "uploading {} function(s) and {} event(s) to {}",
        functions.len(),
        events.len(),
        IMPORT_URL
    );

    let body = ImportRequest {
        function: functions,
        event: events,
    };

    let mut resp = ureq::post(IMPORT_URL)
        .send_json(&body)
        .context("POST to signature database failed")?;

    let result: ImportResponse = resp
        .body_mut()
        .read_json()
        .context("decoding signature database response")?;

    let fn_imported = result.result.function.imported.len();
    let fn_duped = result.result.function.duplicated.len();
    let ev_imported = result.result.event.imported.len();
    let ev_duped = result.result.event.duplicated.len();

    println!();
    println!("functions: {fn_imported} imported, {fn_duped} already known");
    println!("events:    {ev_imported} imported, {ev_duped} already known");

    if fn_imported > 0 {
        for (selector, sig) in &result.result.function.imported {
            println!("  imported function  {selector} -> {sig}");
        }
    }
    if ev_imported > 0 {
        for (topic, sig) in &result.result.event.imported {
            println!("  imported event     {topic} -> {sig}");
        }
    }

    println!();
    println!("signatures successfully uploaded to openchain.xyz");

    Ok(())
}

#[derive(Serialize)]
struct ImportRequest {
    function: Vec<String>,
    event: Vec<String>,
}

#[derive(Deserialize)]
struct ImportEffect {
    imported: HashMap<String, String>,
    duplicated: HashMap<String, String>,
}

#[derive(Deserialize)]
struct ImportResult {
    function: ImportEffect,
    event: ImportEffect,
}

#[derive(Deserialize)]
struct ImportResponse {
    result: ImportResult,
}
