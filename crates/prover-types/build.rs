use chrono::prelude::*;
use std::{env, path::Path};

fn protoc_available() -> bool {
    let protoc = env::var("PROTOC").unwrap_or_else(|_| "protoc".to_string());
    std::process::Command::new(&protoc).arg("--version").output().is_ok()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = env::var("OUT_DIR").unwrap();

    if protoc_available() {
        // Add /usr/include if it exists
        let mut includes = vec!["proto/"];
        if Path::new("/usr/include").exists() {
            includes.push("/usr/include");
        }

        // Generate protobuf code to OUT_DIR (default behavior)
        tonic_build::configure()
            .protoc_arg("--experimental_allow_proto3_optional")
            .type_attribute(".", "#[derive(serde::Serialize,serde::Deserialize)]")
            .compile_protos(&["proto/worker.proto", "proto/cluster.proto"], &includes)?;
    } else {
        // Fall back to pre-generated files checked into source tree.
        let generated = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/generated");
        for file in ["worker.rs", "cluster.rs"] {
            std::fs::copy(generated.join(file), Path::new(&out_dir).join(file))?;
        }
    }

    println!("cargo:rerun-if-env-changed=BUILD_GIT_SHA");

    let git_sha = match env::var("BUILD_GIT_SHA") {
        Ok(git_sha) => git_sha,
        Err(_) => "unknown".to_string(),
    };

    let pretty_time = Utc::now().format("%Y-%m-%dT%H:%M:%S");
    let version_string = format!("{} {}", git_sha, pretty_time);
    println!("cargo:rustc-env=BUILD_VERSION={}", version_string);
    Ok(())
}
