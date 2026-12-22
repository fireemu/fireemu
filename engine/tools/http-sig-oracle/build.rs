use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

fn main() {
    // Byte-identical copies of fireemu 33fe3b84d's modules, kept in reference/ so the oracle stays pinned to that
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
            "db2aaa29a7be39e4efeba25c10a99996eac2c2617c494e4fd9221b6efd8910d8",
        ),
        (
            "storage_signature",
            "fireemu-adapter-http",
            "7220dff2a253f6144a89a9e5bc0e7b002991ffcf3f27d1cf34649ad567885547",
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
            "{name} differs from 33fe3b84d"
        );
        fs::write(out.join(format!("{name}.rs")), source).unwrap();
        modules.push_str(&format!("#[allow(dead_code)] pub mod {name};\n"));
    }
    fs::write(out.join("reference.rs"), modules).unwrap();
}
