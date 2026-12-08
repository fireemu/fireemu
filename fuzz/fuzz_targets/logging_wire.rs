//! The logging WebSocket: the upgrade request head and the client frames after it.
#![no_main]

use fireemu_adapter_logging::wire;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = wire::decode_client_frame(data, 1 << 16);
    if let Ok(head) = std::str::from_utf8(data) {
        let _ = wire::parse_handshake(head);
    }
});
