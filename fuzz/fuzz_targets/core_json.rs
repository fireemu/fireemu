//! The shared JSON reader of `fireemu-core-types`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = fireemu_core_types::json::parse(text);
    }
});
