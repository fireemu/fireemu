//! Bytes a client writes on the Realtime Database WebSocket.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = fireemu_adapter_database::websocket::decode(data, 1 << 16);
});
