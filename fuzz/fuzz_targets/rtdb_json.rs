//! A Realtime Database request body: the byte decoding the emulator profile shares with the
//! official emulator, then every reading of the JSON text the REST and wire surfaces use.
#![no_main]

use fireemu_adapter_database::{body_text, json_parse, json_text};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let decoded = body_text::decode_as_official(data);
    let text: &str = &decoded;
    let _ = json_parse::parse(text);
    let _ = json_parse::parse_prefix(text);
    let _ = json_parse::parse_with_keys(text);
    let _ = json_parse::parse_claims(text);
    let _ = json_parse::parse_frame(text);
    let _ = json_parse::parse_frame_with_keys(text);
    let _ = json_parse::parse_replacing(text, '\u{fffd}');
    let _ = json_parse::parse_replacing_all(text, '\u{fffd}');
    let _ = json_parse::parse_member_union(text, '\u{fffd}');
    let _ = json_parse::parse_official_members(text, '\u{fffd}', 0);
    let _ = json_parse::parse_noting_irregular(text, Some('\u{fffd}'), true);
    let _ = json_text::parse(text);
});
