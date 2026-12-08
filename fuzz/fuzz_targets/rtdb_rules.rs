//! A Realtime Database rules file (`PUT /.settings/rules.json`, `database.rules.json`).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = fireemu_adapter_database::rules_file::compile(text);
    }
});
