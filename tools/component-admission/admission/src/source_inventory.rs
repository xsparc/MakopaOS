//! Independent read-back gate for a reconstructed source root, without admission authority.
use makopa_component_admission::{MAX_SOURCE_MANIFEST_BYTES, SourceManifestV1, read_bounded};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn run() -> Result<(), &'static str> {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    if arguments.len() != 4 || arguments[0] != "--manifest" || arguments[2] != "--source-root" {
        return Err("arguments");
    }
    let bytes = read_bounded(&PathBuf::from(&arguments[1]), MAX_SOURCE_MANIFEST_BYTES)
        .map_err(|error| error.code())?;
    let manifest = SourceManifestV1::parse(&bytes).map_err(|error| error.code())?;
    manifest
        .verify_staged_root(&PathBuf::from(&arguments[3]))
        .map_err(|error| error.code())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => {
            println!(
                "{{\"schema_version\":1,\"scope\":\"os041a-source-inventory-v1\",\"status\":\"pass\",\"admission_authority\":false}}"
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "{{\"schema_version\":1,\"scope\":\"os041a-source-inventory-v1\",\"status\":\"fail\",\"admission_authority\":false,\"error\":\"{error}\"}}"
            );
            ExitCode::from(2)
        }
    }
}
