//! Tokens and secrets a client presents to Auth: an ID token and a TOTP shared secret.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = fireemu_core_auth::jwt::decode_unsigned(text);
        let _ = fireemu_core_auth::base32::decode(text);
    }
});
