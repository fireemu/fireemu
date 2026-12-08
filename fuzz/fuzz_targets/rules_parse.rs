//! Firestore and Storage rules source, as a deploy or the rules REST surface hands it over.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(source) = std::str::from_utf8(data) {
        let _ = fireemu_core_rules::parse::parse_ruleset(source);
    }
});
