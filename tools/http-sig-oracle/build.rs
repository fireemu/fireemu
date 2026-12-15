use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=FEMU_REFERENCE_REPO");
    let root = env::var_os("FEMU_REFERENCE_REPO")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env::var_os("HOME").unwrap()).join("work/firebase-emulator")
        });
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut modules = String::new();
    for (name, package, digest) in [
        (
            "codec",
            "fireemu-core-types",
            "660f0b3d475b972e9fe837657767808081f6ade610d5a64c432aa9ece4226293",
        ),
        (
            "storage_signature",
            "fireemu-adapter-http",
            "51c0d5eb9781874c9ad43d6d3922987e491c79001261574d6150b89949e2af82",
        ),
    ] {
        let path = root.join(format!("crates/{package}/src/{name}.rs"));
        println!("cargo:rerun-if-changed={}", path.display());
        let source = fs::read(path).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&source)),
            digest,
            "{name} changed since b36fa01dd"
        );
        fs::write(out.join(format!("{name}.rs")), source).unwrap();
        modules.push_str(&format!("#[allow(dead_code)] pub mod {name};\n"));
    }
    fs::write(out.join("reference.rs"), modules).unwrap();
}
