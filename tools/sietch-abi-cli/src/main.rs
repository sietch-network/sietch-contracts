mod abi;
mod cmd_export_abi;
mod cmd_export_signatures;
mod cmd_gen_configmap;
mod cmd_upload_signatures;
mod keccak;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "sietch-abi",
    version,
    about = "Export ABIs, generate Otterscan signatures, and produce Kubernetes ConfigMaps from Foundry artifacts"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Export clean ABI JSON arrays from Foundry build artifacts.
    ///
    /// Reads <out-dir>/<Contract>.sol/<Contract>.json and writes
    /// <abi-dir>/<Contract>.abi.json for each listed contract.
    /// Run 'forge build' first.
    ExportAbi {
        /// Path to the Foundry output directory (default: ./out)
        #[arg(long, default_value = "out")]
        out_dir: PathBuf,

        /// Directory to write *.abi.json files into (default: ./abi)
        #[arg(long, default_value = "abi")]
        abi_dir: PathBuf,

        /// Contract names to export (may be repeated)
        #[arg(
            long = "contract",
            default_values = [
                "SietchBridge",
                "SietchRoot",
                "SietchValidatorSet",
                "SietchVault",
                "SietchVerifier",
                "SlhDsaVerifier"
            ]
        )]
        contracts: Vec<String>,
    },

    /// Generate Otterscan 4-byte selector files from ABI JSON arrays.
    ///
    /// Reads all *.abi.json files in <abi-dir>, computes a 4-byte keccak256
    /// selector for every function, and writes <sig-dir>/<selector> files.
    /// The signatures directory is cleared before writing.
    ExportSignatures {
        /// Directory containing *.abi.json files (default: ./abi)
        #[arg(long, default_value = "abi")]
        abi_dir: PathBuf,

        /// Directory to write selector files into (default: ./signatures)
        #[arg(long, default_value = "signatures")]
        sig_dir: PathBuf,
    },

    /// Upload function and event signatures from ABI files to the openchain.xyz database.
    ///
    /// Reads all *.abi.json files in <abi-dir> and POSTs their function and event
    /// signatures to api.4byte.sourcify.dev. The operation is idempotent.
    /// Requires network access; does not require Foundry or cast.
    UploadSignatures {
        /// Directory containing *.abi.json files (default: ./abi)
        #[arg(long, default_value = "abi")]
        abi_dir: PathBuf,
    },

    /// Emit a Kubernetes `ConfigMap` YAML with Otterscan signature data.
    ///
    /// Combines selector files from <sig-dir> and event topic0 hashes derived
    /// from <abi-dir> into a single `ConfigMap`. Output goes to stdout -- pipe it
    /// to a file or into 'kubectl apply -f -'.
    GenConfigmap {
        /// Directory containing *.abi.json files (default: ./abi)
        #[arg(long, default_value = "abi")]
        abi_dir: PathBuf,

        /// Directory containing selector files (default: ./signatures)
        #[arg(long, default_value = "signatures")]
        sig_dir: PathBuf,

        /// Name field for the `ConfigMap` metadata
        #[arg(long, default_value = "otterscan-signatures")]
        name: String,

        /// Namespace field for the `ConfigMap` metadata
        #[arg(long, default_value = "sietch-devnet")]
        namespace: String,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::ExportAbi {
            out_dir,
            abi_dir,
            contracts,
        } => cmd_export_abi::run(&out_dir, &abi_dir, &contracts),

        Commands::ExportSignatures { abi_dir, sig_dir } => {
            cmd_export_signatures::run(&abi_dir, &sig_dir)
        }

        Commands::UploadSignatures { abi_dir } => cmd_upload_signatures::run(&abi_dir),

        Commands::GenConfigmap {
            abi_dir,
            sig_dir,
            name,
            namespace,
        } => cmd_gen_configmap::run(&abi_dir, &sig_dir, &name, &namespace),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_abi_defaults_to_every_production_contract() {
        let cli = Cli::try_parse_from(["sietch-abi", "export-abi"]).unwrap();

        let Commands::ExportAbi { contracts, .. } = cli.command else {
            panic!("export-abi parsed as another subcommand");
        };
        assert_eq!(
            contracts,
            [
                "SietchBridge",
                "SietchRoot",
                "SietchValidatorSet",
                "SietchVault",
                "SietchVerifier",
                "SlhDsaVerifier"
            ]
        );
    }
}
