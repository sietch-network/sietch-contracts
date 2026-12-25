use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::abi::extract_abi_from_artifact;

pub fn run(out_dir: &Path, abi_dir: &Path, contracts: &[String]) -> Result<()> {
    if !out_dir.is_dir() {
        bail!(
            "out/ directory not found at {}. Run 'forge build' first.",
            out_dir.display()
        );
    }

    let artifact_of = |contract: &str| {
        out_dir
            .join(format!("{contract}.sol"))
            .join(format!("{contract}.json"))
    };

    // Before the first write: a partial export leaves abi/ looking complete.
    for contract in contracts {
        let artifact = artifact_of(contract);
        if !artifact.is_file() {
            bail!(
                "artifact not found: {}. Run 'forge build' first.",
                artifact.display()
            );
        }
    }

    std::fs::create_dir_all(abi_dir).with_context(|| format!("creating {}", abi_dir.display()))?;

    for contract in contracts {
        let abi = extract_abi_from_artifact(&artifact_of(contract))?;
        let dest = abi_dir.join(format!("{contract}.abi.json"));
        let json = serde_json::to_string_pretty(&abi).context("serializing ABI to JSON")?;
        std::fs::write(&dest, json).with_context(|| format!("writing {}", dest.display()))?;

        println!("exported: {}", dest.display());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::{Value, json};

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(test: &str) -> Self {
            let name = format!("sietch-abi-{}-{test}", std::process::id());
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_artifact(out_dir: &Path, contract: &str, abi: &Value) {
        let dir = out_dir.join(format!("{contract}.sol"));
        std::fs::create_dir_all(&dir).unwrap();
        let artifact = json!({ "abi": abi, "bytecode": { "object": "0x00" } });
        std::fs::write(dir.join(format!("{contract}.json")), artifact.to_string()).unwrap();
    }

    #[test]
    fn missing_artifact_is_an_error_and_nothing_is_written() {
        let tmp = TempDir::new("missing");
        let (out_dir, abi_dir) = (tmp.0.join("out"), tmp.0.join("abi"));
        write_artifact(&out_dir, "Present", &json!([]));

        let contracts = ["Present".to_owned(), "Absent".to_owned()];
        let error = run(&out_dir, &abi_dir, &contracts).unwrap_err();

        let absent = out_dir.join("Absent.sol").join("Absent.json");
        let message = format!("{error:#}");
        assert!(message.contains(&absent.display().to_string()), "{message}");
        assert!(!abi_dir.join("Present.abi.json").exists());
        assert!(!abi_dir.join("Absent.abi.json").exists());
    }

    #[test]
    fn each_abi_file_holds_exactly_the_artifact_abi() {
        let tmp = TempDir::new("all-present");
        let (out_dir, abi_dir) = (tmp.0.join("out"), tmp.0.join("abi"));
        let first = json!([{ "type": "function", "name": "first", "inputs": [] }]);
        let second = json!([{ "type": "event", "name": "Second", "inputs": [] }]);
        write_artifact(&out_dir, "First", &first);
        write_artifact(&out_dir, "Second", &second);

        let contracts = ["First".to_owned(), "Second".to_owned()];
        run(&out_dir, &abi_dir, &contracts).unwrap();

        for (contract, abi) in [("First", first), ("Second", second)] {
            let path = abi_dir.join(format!("{contract}.abi.json"));
            let written: Value =
                serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            assert_eq!(written, abi, "{contract}");
        }
    }
}
