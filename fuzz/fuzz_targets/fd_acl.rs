//! The workspace's one `unsafe` module (ADR-007): the macOS ACL calls of `fireemu-fd-acl`, run
//! under AddressSanitizer over files of arbitrary content and mode. Elsewhere the target does
//! nothing.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[cfg(target_os = "macos")]
fn run(data: &[u8]) {
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;

    use fireemu_fd_acl::{clear_extended_acl, fd_has_extended_acl};

    let [mode, repeats, content @ ..] = data else {
        return;
    };
    let path = std::env::temp_dir().join(format!("fireemu-fuzz-fd-acl-{}", std::process::id()));
    let Ok(mut file) = std::fs::File::create(&path) else {
        return;
    };
    let _ = file.write_all(content);
    let mode = [0o600, 0o640, 0o644, 0o700][usize::from(*mode) % 4];
    let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
    for _ in 0..=(repeats % 3) {
        let _ = fd_has_extended_acl(file.as_fd());
        let _ = clear_extended_acl(file.as_fd());
    }
    assert!(
        matches!(fd_has_extended_acl(file.as_fd()), Ok(false)),
        "an ACL survived the clear"
    );
    drop(file);
    let _ = std::fs::remove_file(&path);
}

#[cfg(not(target_os = "macos"))]
fn run(_data: &[u8]) {}

fuzz_target!(|data: &[u8]| run(data));
