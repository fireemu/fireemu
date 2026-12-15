use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

fn main() {
    // Byte-identical copies of fireemu 4e31c2c7f's modules, kept in reference/ so the oracle stays pinned to that
    // release while the firebase-emulator checkout moves on. Refresh a copy and its digest together.
    let reference = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("reference");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut modules = String::new();
    for (name, package, digest) in [
        (
            "codec",
            "fireemu-core-types",
            "660f0b3d475b972e9fe837657767808081f6ade610d5a64c432aa9ece4226293",
        ),
        (
            "host_guard",
            "fireemu-core-session",
            "ddb15f264c56052292a9c1b1c45b3602eb880012e9c4b3149c3b8fd89f161570",
        ),
        (
            "storage_signature",
            "fireemu-adapter-http",
            "4a95649e5e32304041159aaa8cf3db792dc7ab54000a1700b805962288209457",
        ),
    ] {
        // Copied from crates/{package}/src/{name}.rs.
        let _ = package;
        let path = reference.join(format!("{name}.rs"));
        println!("cargo:rerun-if-changed={}", path.display());
        let source = fs::read(path).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&source)),
            digest,
            "{name} differs from 4e31c2c7f"
        );
        fs::write(out.join(format!("{name}.rs")), source).unwrap();
        modules.push_str(&format!("#[allow(dead_code)] pub mod {name};\n"));
    }
    fs::write(out.join("reference.rs"), modules).unwrap();
}
