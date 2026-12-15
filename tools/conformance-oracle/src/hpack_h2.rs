//! HPACK as the reference receives it: each header block is framed as a HEADERS frame (with CONTINUATION frames
//! past the 16 KiB frame size) on stream 1, 3, 5, ... and read by h2 0.4.19's `Codec`, the frame reader that hyper's
//! HTTP/2 server uses. The receive limit on the decoded list is hyper 1.11.0's default, 16 KiB.
//!
//! Input: one header block per line, in hex, optionally after a first line `table N` that sets the receive table
//! size (SETTINGS_HEADER_TABLE_SIZE, default 4096). A line `-` is an empty block. Output: one entry per block, until the first connection error:
//! `{"fields": [[name_hex, value_hex], ...], "over_size": bool}` for a decoded block, where pseudo-header fields come
//! first in the order method, scheme, authority, path, protocol, status, followed by the regular fields grouped by
//! name in order of first appearance (the iteration order of `http::HeaderMap`). Errors include a zero-based block
//! index, the scope ("stream" or "connection"), the numeric RST_STREAM or GOAWAY reason and, for resets, the
//! stream ID supplied by h2.

use bytes::Bytes;
use futures_util::StreamExt;
use h2::frame::Frame;
use h2::Codec;
use serde_json::{json, Value};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_FRAME: usize = 16_384;
const HYPER_MAX_HEADER_LIST_SIZE: usize = 16 * 1024;

struct Replay {
    input: Vec<u8>,
    pos: usize,
}

impl AsyncRead for Replay {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let n = buf.remaining().min(self.input.len() - self.pos);
        let start = self.pos;
        buf.put_slice(&self.input[start..start + n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Replay {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn frame_header(out: &mut Vec<u8>, len: usize, kind: u8, flags: u8, stream: u32) {
    out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
}

/// HEADERS with END_STREAM, then CONTINUATION frames; END_HEADERS on the last one.
fn frame_block(out: &mut Vec<u8>, block: &[u8], stream: u32) {
    let chunks: Vec<&[u8]> = if block.is_empty() { vec![block] } else { block.chunks(MAX_FRAME).collect() };
    for (i, chunk) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        let kind = if i == 0 { 0x1 } else { 0x9 };
        let mut flags = if last { 0x4 } else { 0 };
        if i == 0 {
            flags |= 0x1;
        }
        frame_header(out, chunk.len(), kind, flags, stream);
        out.extend_from_slice(chunk);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if text == "-" {
        return Ok(Vec::new());
    }
    if text.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

pub fn run(bytes: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let mut table_size = None;
    if let Some(size) = lines.first().and_then(|l| l.strip_prefix("table ")) {
        table_size = Some(size.trim().parse::<usize>().map_err(|e| e.to_string())?);
        lines.remove(0);
    }
    let blocks: Vec<Vec<u8>> = lines.into_iter().map(unhex).collect::<Result<_, _>>()?;
    let mut input = Vec::new();
    for (i, block) in blocks.iter().enumerate() {
        frame_block(&mut input, block, 1 + 2 * i as u32);
    }
    let runtime = tokio::runtime::Builder::new_current_thread().build().map_err(|e| e.to_string())?;
    let results = runtime.block_on(async move {
        let mut codec: Codec<Replay, Bytes> = Codec::new(Replay { input, pos: 0 });
        codec.set_max_recv_header_list_size(HYPER_MAX_HEADER_LIST_SIZE);
        if let Some(size) = table_size {
            codec.set_recv_header_table_size(size);
        }
        let mut results = Vec::new();
        while results.len() < blocks.len() {
            let block = results.len();
            match codec.next().await {
                Some(Ok(Frame::Headers(headers))) => {
                    let over_size = headers.is_over_size();
                    let (pseudo, fields) = headers.into_parts();
                    let mut list = Vec::new();
                    let mut push = |name: &str, value: &[u8]| list.push(json!([hex(name.as_bytes()), hex(value)]));
                    if let Some(v) = &pseudo.method {
                        push(":method", v.as_str().as_bytes());
                    }
                    if let Some(v) = &pseudo.scheme {
                        push(":scheme", v.as_bytes());
                    }
                    if let Some(v) = &pseudo.authority {
                        push(":authority", v.as_bytes());
                    }
                    if let Some(v) = &pseudo.path {
                        push(":path", v.as_bytes());
                    }
                    if let Some(v) = &pseudo.protocol {
                        push(":protocol", v.as_str().as_bytes());
                    }
                    if let Some(v) = &pseudo.status {
                        push(":status", v.as_str().as_bytes());
                    }
                    for (name, value) in fields.iter() {
                        push(name.as_str(), value.as_bytes());
                    }
                    results.push(json!({"fields": list, "over_size": over_size}));
                }
                Some(Ok(other)) => {
                    results.push(json!({"error": format!("unexpected frame {other:?}")}));
                    break;
                }
                Some(Err(h2::proto::Error::Reset(id, reason, _))) => {
                    results.push(json!({"error": "stream", "block": block, "stream": u32::from(id), "reason": u32::from(reason)}));
                }
                Some(Err(h2::proto::Error::GoAway(_, reason, _))) => {
                    results.push(json!({"error": "connection", "block": block, "reason": u32::from(reason)}));
                    break;
                }
                Some(Err(_)) | None => {
                    results.push(json!({"error": "unexpected end or transport error", "block": block}));
                    break;
                }
            }
        }
        results
    });
    Ok(Value::Array(results))
}
