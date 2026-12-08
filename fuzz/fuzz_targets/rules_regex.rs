//! A rules regular expression (`matches`, `replace`, `split`) and a subject, split at the first
//! newline. The pattern and the subject both come from a request.
#![no_main]

use fireemu_core_rules::regex::Regex;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (pattern, subject) = text.split_once('\n').unwrap_or((text, ""));
    if let Ok(regex) = Regex::new(pattern) {
        let _ = regex.is_full_match(subject);
        let _ = regex.replace_all(subject, "x");
    }
});
