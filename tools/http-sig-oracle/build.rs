use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

fn main() {
    // Byte-identical copies of fireemu b36fa01dd's modules, kept in reference/ so the oracle stays pinned to that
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
            "5779ad77d41de8050045ad1ce1244ee9675b95f3a81cf45fb104a684fe52b879",
        ),
        (
            "storage_signature",
            "fireemu-adapter-http",
            "51c0d5eb9781874c9ad43d6d3922987e491c79001261574d6150b89949e2af82",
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
            "{name} differs from b36fa01dd"
        );
        fs::write(out.join(format!("{name}.rs")), source).unwrap();
        modules.push_str(&format!("#[allow(dead_code)] pub mod {name};\n"));
    }
    fs::write(out.join("reference.rs"), modules).unwrap();
}
