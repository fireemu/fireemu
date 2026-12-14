//! WebSocket frames as the reference reads them (`core_websocket.rs`, the reference's own decoder and assembler) in
//! the loop of its `server.rs` `run_realtime`: decode a frame, push it, stop at a violation, a close or the end of the
//! bytes. The input file is one test: the first line is the frame and message limit in bytes, the rest (after the
//! newline) is the client's byte stream. The result is the list of events and how the stream ended.

use crate::core_websocket::{decode, Assembler, Decoded, Message, ProtocolError};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn error_name(e: ProtocolError) -> String {
    let name = match e {
        ProtocolError::Unmasked => "unmasked",
        ProtocolError::ReservedBits => "reserved-bits",
        ProtocolError::UnknownOpcode(_) => "unknown-opcode",
        ProtocolError::BadControlFrame => "bad-control",
        ProtocolError::TooBig => "too-big",
        ProtocolError::UnexpectedContinuation => "unexpected-continuation",
        ProtocolError::ExpectedContinuation => "expected-continuation",
        ProtocolError::InvalidUtf8 => "invalid-utf8",
        ProtocolError::BadClose => "bad-close",
    };
    format!("error {} {name}", e.close_code().code())
}

pub fn run(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let newline = bytes.iter().position(|&b| b == b'\n').ok_or("no limit line")?;
    let limit: usize = std::str::from_utf8(&bytes[..newline]).map_err(|e| e.to_string())?.trim().parse().map_err(|e| format!("{e}"))?;
    let mut buffer = &bytes[newline + 1..];
    let mut assembler = Assembler::new(limit);
    let mut events = Vec::new();
    let end = loop {
        match decode(buffer, limit) {
            Err(e) => break error_name(e),
            Ok(Decoded::Incomplete) => break format!("incomplete {}", buffer.len()),
            Ok(Decoded::Frame(frame, used)) => {
                buffer = &buffer[used..];
                match assembler.push(frame) {
                    Err(e) => break error_name(e),
                    Ok(None) => {}
                    Ok(Some(Message::Text(t))) => events.push(format!("text {}", hex(t.as_bytes()))),
                    Ok(Some(Message::Binary(b))) => events.push(format!("binary {}", hex(&b))),
                    Ok(Some(Message::Ping(p))) => events.push(format!("ping {}", hex(&p))),
                    Ok(Some(Message::Pong)) => events.push("pong".to_string()),
                    Ok(Some(Message::Close(code))) => {
                        break match code {
                            Some(c) => format!("close {c}"),
                            None => "close none".to_string(),
                        }
                    }
                }
            }
        }
    };
    Ok(serde_json::json!({"events": events, "end": end}))
}
