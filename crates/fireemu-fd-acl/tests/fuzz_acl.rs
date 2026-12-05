//! Property tests for `fireemu-fd-acl` over random file contents, permissions, and repeated
//! `fd_has_extended_acl` / `clear_extended_acl` calls.

#![cfg(target_os = "macos")]

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};

use fireemu_fd_acl::{clear_extended_acl, fd_has_extended_acl};
use proptest::prelude::*;

static COUNTER: AtomicU64 = AtomicU64::new(0);

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn acl_query_and_clear_are_idempotent_across_random_files_and_modes(
        payload in proptest::collection::vec(any::<u8>(), 0..512),
        mode in prop_oneof![Just(0o600u32), Just(0o640u32), Just(0o644u32), Just(0o700u32)],
        clear_repeats in 1usize..=3usize,
    ) {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fireemu-fd-acl-prop-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("subject.bin");

        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&file_path)
                .unwrap();
            file.write_all(&payload).unwrap();
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .unwrap();

            let _ = fd_has_extended_acl(file.as_fd()).unwrap();
            for _ in 0..clear_repeats {
                clear_extended_acl(file.as_fd()).unwrap();
                prop_assert!(!fd_has_extended_acl(file.as_fd()).unwrap());
            }
        }

        // Also check on a directory descriptor.
        let dir_fd = File::open(&dir).unwrap();
        clear_extended_acl(dir_fd.as_fd()).unwrap();
        prop_assert!(!fd_has_extended_acl(dir_fd.as_fd()).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
