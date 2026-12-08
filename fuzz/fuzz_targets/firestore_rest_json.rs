//! A Firestore REST request body, read by the hand-written JSON syntax layer.
#![no_main]

use fireemu_adapter_grpc::rest::json_syntax;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = json_syntax::parse(data);
    let _ = json_syntax::parse_with_key_order(data);
    let _ = json_syntax::parse_official_with_key_order(data);
    let _ = json_syntax::parse_with_batch_field_order(data);
});
