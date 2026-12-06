//! Pure RFC 6455 helpers and the `EmulatorLog` bundle builder. Nothing here touches a socket,
//! so every rule is unit-testable.

use base64::Engine as _;
use fireemu_core_session::loopback::{authority_is_loopback, origin_is_local};
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::borrow::Cow;

/// The GUID RFC 6455 §1.3 appends to the client key before hashing.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `Sec-WebSocket-Accept`: `base64(SHA-1(key + GUID))`.
#[must_use]
pub fn sec_websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// One field of an `EmulatorLog` frame, before it becomes JSON.
///
/// The daemon fills this from a raw log line plus what it knows about the line's origin. The
/// emulator/function tags land under `data.metadata`, exactly where the official UI's Logs page
/// reads them.
#[derive(Debug, Clone)]
pub struct LogInput {
    /// Severity, any case; lowercased into the frame.
    pub level: String,
    /// Human-readable text; VT/control characters are stripped by [`build_bundle`].
    pub message: String,
    /// Milliseconds since the Unix epoch, from the daemon's virtual clock (so tests are stable).
    pub timestamp_ms: i64,
    /// `data.metadata.emulator.name`, e.g. `functions`.
    pub emulator: Option<String>,
    /// `data.metadata.function.name`, when the line names a function.
    pub function: Option<String>,
    /// Function *user* output: type `USER`, while retaining the production severity.
    pub user: bool,
    /// Arbitrary structured fields emitted by the Functions logger SDK.
    pub fields: Map<String, Value>,
}

impl LogInput {
    /// A line with just a level and text (no origin tags).
    #[must_use]
    pub fn plain(level: impl Into<String>, message: impl Into<String>, timestamp_ms: i64) -> Self {
        Self {
            level: level.into(),
            message: message.into(),
            timestamp_ms,
            emulator: None,
            function: None,
            user: false,
            fields: Map::new(),
        }
    }

    /// Tags the line with `data.metadata.emulator.name`.
    #[must_use]
    pub fn for_emulator(mut self, name: impl Into<String>) -> Self {
        self.emulator = Some(name.into());
        self
    }

    /// Tags the line with `data.metadata.function.name` (and the functions emulator).
    #[must_use]
    pub fn for_function(mut self, name: impl Into<String>) -> Self {
        self.function = Some(name.into());
        self
    }
}

/// Builds one `EmulatorLog` frame as the official transport would serialise it.
///
/// The `data.metadata` object carries the emulator/function tags. `USER` output retains its
/// production severity even though the official emulator forces it to `info`. `message` has its
/// control characters stripped (see [`strip_control`]). The bundle never carries a raw control
/// byte, and `serde_json` escapes every string, so no log content can break the frame.
#[must_use]
pub fn build_bundle(input: &LogInput) -> Value {
    let level = input.level.to_lowercase();
    let mut metadata = serde_json::Map::new();
    if let Some(name) = &input.emulator {
        metadata.insert("emulator".to_owned(), json!({ "name": name }));
    }
    if let Some(name) = &input.function {
        metadata.insert("function".to_owned(), json!({ "name": name }));
    }
    if input.user {
        metadata.insert("type".to_owned(), Value::String("USER".to_owned()));
    }
    let mut data = sanitize_fields(&input.fields);
    if !metadata.is_empty() {
        if let Some(user_metadata) = data.remove("metadata") {
            metadata.insert("user".to_owned(), user_metadata);
        }
        data.insert("metadata".to_owned(), Value::Object(metadata));
    }
    json!({
        "level": level,
        "data": Value::Object(data),
        "timestamp": input.timestamp_ms,
        "message": strip_control(&input.message),
    })
}

fn sanitize_fields(fields: &Map<String, Value>) -> Map<String, Value> {
    let mut sanitized = Map::new();
    // Keep already-safe keys at their canonical spelling. Sanitized collisions remain visible
    // under deterministic suffixes instead of silently replacing either value.
    let mut changed = Vec::new();
    for (key, value) in fields {
        match strip_control_cow(key) {
            Cow::Borrowed(_) => {
                sanitized.insert(key.clone(), sanitize_field_value(value));
            }
            Cow::Owned(clean) => changed.push((clean, value)),
        }
    }
    for (clean, value) in changed {
        let key = if sanitized.contains_key(&clean) {
            let mut collision = 1usize;
            loop {
                let candidate = format!("{clean} [sanitized {collision}]");
                if !sanitized.contains_key(&candidate) {
                    break candidate;
                }
                collision += 1;
            }
        } else {
            clean
        };
        sanitized.insert(key, sanitize_field_value(value));
    }
    sanitized
}

fn sanitize_field_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(strip_control(text)),
        Value::Array(values) => Value::Array(values.iter().map(sanitize_field_value).collect()),
        Value::Object(fields) => Value::Object(sanitize_fields(fields)),
        scalar => scalar.clone(),
    }
}

/// The exact text of one server frame's payload: [`build_bundle`] serialised.
#[must_use]
pub fn bundle_text(input: &LogInput) -> String {
    build_bundle(input).to_string()
}

/// Removes ANSI/VT escape sequences, C0/C1/DEL, and Unicode bidi-formatting controls.
///
/// Node's `util.stripVTControlCharacters` removes the terminal control sequences winston colour
/// output emits; this also drops lone control bytes (NUL included) and visual-order controls,
/// which the security rules forbid in stored/streamed content. Ordinary printable text
/// (including non-ASCII) is untouched.
#[must_use]
pub fn strip_control(text: &str) -> String {
    strip_control_cow(text).into_owned()
}

// The ordinary text prefix is copied in one operation and needs no allocation to classify a key.
fn strip_control_cow(text: &str) -> Cow<'_, str> {
    let Some((start, _)) = text.char_indices().find(|&(_, c)| is_control(c)) else {
        return Cow::Borrowed(text);
    };
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..start]);
    let mut chars = text[start..].chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // ESC: skip a CSI (`ESC [ ... final`) or a two-byte escape.
            match chars.peek() {
                Some('[') => {
                    chars.next();
                    // Parameter/intermediate bytes 0x20..=0x3F, then one final 0x40..=0x7E.
                    while let Some(&p) = chars.peek() {
                        chars.next();
                        if ('\u{40}'..='\u{7e}').contains(&p) {
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        // Drop C0/C1, DEL, and Unicode bidi-formatting controls. Those characters are not log
        // content and can alter a terminal or visual ordering after a WebSocket client parses JSON.
        if !is_control(c) {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

fn is_control(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// The 101 Switching Protocols response for an accepted handshake.
#[must_use]
pub fn handshake_response(key: &str) -> String {
    let accept = sec_websocket_accept(key);
    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )
}

/// Why a handshake was refused, and the HTTP status to answer with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// Not a `GET` request.
    NotGet,
    /// Missing `Upgrade: websocket`.
    NotUpgrade,
    /// Missing `Sec-WebSocket-Key`.
    NoKey,
    /// The `Host` header is not loopback (DNS-rebinding guard).
    ForeignHost,
    /// The browser `Origin` header is not a loopback origin (cross-site hijacking guard).
    ForeignOrigin,
    /// The request line/headers were malformed.
    Malformed,
    /// The peer did not send a complete request head inside the handshake deadline.
    Timeout,
    /// The request head exceeded the accepted size.
    TooLarge,
}

impl HandshakeError {
    /// The status line and short body for the refusal.
    #[must_use]
    pub fn response(&self) -> String {
        let (status, msg) = match self {
            Self::NotGet => (
                "405 Method Not Allowed",
                "the Logging emulator accepts GET only",
            ),
            Self::NotUpgrade => ("400 Bad Request", "expected a WebSocket upgrade"),
            Self::NoKey => ("400 Bad Request", "missing Sec-WebSocket-Key"),
            Self::ForeignHost => (
                "403 Forbidden",
                "the Logging emulator answers loopback Hosts only",
            ),
            Self::ForeignOrigin => (
                "403 Forbidden",
                "the Logging emulator answers loopback Origins only",
            ),
            Self::Malformed => ("400 Bad Request", "malformed handshake"),
            Self::Timeout => (
                "408 Request Timeout",
                "the handshake was not completed in time",
            ),
            Self::TooLarge => (
                "431 Request Header Fields Too Large",
                "the handshake head is too large",
            ),
        };
        format!(
            "HTTP/1.1 {status}\r\n\
             Content-Type: text/plain\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{msg}",
            msg.len()
        )
    }
}

/// The parsed handshake request: the client key to echo back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    /// The `Sec-WebSocket-Key` to feed [`sec_websocket_accept`].
    pub key: String,
}

/// Validates the raw HTTP request head of a WebSocket handshake.
///
/// Enforces `GET`, `Upgrade: websocket`, a `Sec-WebSocket-Key`, the loopback-`Host` guard and
/// the loopback-`Origin` guard. Header names are matched case-insensitively and must be RFC
/// 7230 tokens; the `Upgrade` value is matched case-insensitively. `Connection` is not
/// inspected: requiring `Upgrade: websocket` already excludes every non-WebSocket browser
/// request, since a page cannot set that header on `fetch` or a form.
///
/// WebSocket handshakes are exempt from the same-origin policy, so a browser `Origin` that is
/// not loopback is the one signal that a cross-site page is opening the stream; it is refused
/// with 403 before any frame is written. A request with no `Origin` is a non-browser client
/// (firebase-tools' `ws` client) and is accepted, which is the same policy the Auth/control
/// listener and the Hub apply.
pub fn parse_handshake(head: &str) -> Result<Handshake, HandshakeError> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(HandshakeError::Malformed)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(HandshakeError::Malformed)?;
    // A path and version must be present, but their values do not matter to us.
    if parts.next().is_none() || parts.next().is_none() {
        return Err(HandshakeError::Malformed);
    }
    if !method.eq_ignore_ascii_case("GET") {
        return Err(HandshakeError::NotGet);
    }
    let mut host: Option<&str> = None;
    let mut hosts = 0usize;
    let mut origin: Option<&str> = None;
    let mut origins = 0usize;
    let mut upgrade = false;
    let mut key: Option<&str> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // A bare CR/LF inside a line means the head was not framed the way we read it; a
        // non-token header name (`Origin :`, an embedded NUL) is illegal per RFC 7230 §3.2.
        // Skipping such a line would let a smuggled header read as an absent one, so refuse.
        if line.contains(['\r', '\n']) {
            return Err(HandshakeError::Malformed);
        }
        let (name, value) = line.split_once(':').ok_or(HandshakeError::Malformed)?;
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            return Err(HandshakeError::Malformed);
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            host = Some(value);
            hosts += 1;
        } else if name.eq_ignore_ascii_case("origin") {
            origin = Some(value);
            origins += 1;
        } else if name.eq_ignore_ascii_case("upgrade") {
            if value.eq_ignore_ascii_case("websocket") {
                upgrade = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            key = Some(value);
        }
    }
    // A repeated Host is refused for the same reason a repeated Origin is: resolving an
    // authority header to one of several values is what makes smuggling work. RFC 7230 §5.4
    // requires the refusal, and no real client sends two.
    if hosts > 1 || !host_is_loopback(host) {
        return Err(HandshakeError::ForeignHost);
    }
    // A repeated Origin is never sent by a browser either: refuse rather than pick a value.
    if origins > 1 || !origin_is_loopback(origin) {
        return Err(HandshakeError::ForeignOrigin);
    }
    if !upgrade {
        return Err(HandshakeError::NotUpgrade);
    }
    let key = key.filter(|k| !k.is_empty()).ok_or(HandshakeError::NoKey)?;
    Ok(Handshake {
        key: key.to_owned(),
    })
}

/// Whether a `Host` header names this machine. Mirrors `hub.rs::host_is_local`: an absent Host
/// (HTTP/1.0) is treated as local, and `127.0.0.0/8`, `localhost` and `::1` all pass. A
/// repeated Host never reaches here: [`parse_handshake`] refuses it before asking.
#[must_use]
pub fn host_is_loopback(host: Option<&str>) -> bool {
    host.is_none_or(authority_is_loopback)
}

/// Whether a byte may appear in a header field name (RFC 7230 §3.2.6 `tchar`).
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Whether an `Origin` header may open the stream. An absent `Origin` is a non-browser client
/// and passes; any present value must be an HTTP(S) loopback origin, the same
/// [`origin_is_local`] policy the Auth/control listener and the Hub apply. `null` and every
/// malformed value fail, so an opaque (sandboxed, `file:`, redirected) origin cannot connect.
#[must_use]
pub fn origin_is_loopback(origin: Option<&str>) -> bool {
    origin.is_none_or(origin_is_local)
}

/// A decoded client WebSocket frame that the server acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientFrame {
    /// A data (text/binary/continuation) frame: ignored, but its payload was consumed.
    Data,
    /// A ping; the payload must be echoed in a pong.
    Ping(Vec<u8>),
    /// A pong: ignored.
    Pong,
    /// A close frame; the connection is closed back.
    Close,
}

/// Encodes one unmasked server text frame (server frames are never masked, RFC 6455 §5.1).
#[must_use]
pub fn encode_text_frame(payload: &str) -> Vec<u8> {
    encode_frame(0x1, payload.as_bytes())
}

/// Encodes an unmasked control/data frame with the given opcode.
#[must_use]
pub fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let (header, header_len) = frame_header(opcode, payload.len());
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.extend_from_slice(&header[..header_len]);
    frame.extend_from_slice(payload);
    frame
}

pub(crate) fn frame_header(opcode: u8, len: usize) -> ([u8; 10], usize) {
    let mut header = [0; 10];
    header[0] = 0x80 | (opcode & 0x0f);
    let header_len = if len < 126 {
        header[1] = u8::try_from(len).expect("bounded payload length");
        2
    } else if let Ok(len) = u16::try_from(len) {
        header[1] = 126;
        header[2..4].copy_from_slice(&len.to_be_bytes());
        4
    } else {
        header[1] = 127;
        header[2..].copy_from_slice(&(len as u64).to_be_bytes());
        10
    };
    (header, header_len)
}

/// An unmasked close frame with a normal (1000) status.
#[must_use]
pub fn close_frame() -> Vec<u8> {
    encode_frame(0x8, &1000u16.to_be_bytes())
}

/// Unmasks a payload in place with the four-byte masking key (RFC 6455 §5.3).
pub fn unmask(payload: &mut [u8], mask: [u8; 4]) {
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i % 4];
    }
}

/// Why a client frame was refused. Either one ends the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The frame is not masked (RFC 6455 §5.1: every client frame MUST be masked).
    Unmasked,
    /// The declared payload is larger than the accepted maximum.
    TooLarge,
}

/// Decodes the first client frame at the start of `buf`.
///
/// `Ok(None)` means the frame is not complete yet: the caller keeps `buf` and appends what it
/// reads next. `Ok(Some((frame, consumed)))` means the first `consumed` bytes held one frame.
/// The refusals are decided as soon as the header and the extended length are complete, so an
/// oversized payload is never waited for nor buffered.
pub fn decode_client_frame(
    buf: &[u8],
    max_payload: usize,
) -> Result<Option<(ClientFrame, usize)>, FrameError> {
    let [first, second, rest @ ..] = buf else {
        return Ok(None);
    };
    let opcode = first & 0x0f;
    let masked = second & 0x80 != 0;
    let (payload_len, rest) = match second & 0x7f {
        126 => {
            let Some((ext, rest)) = rest.split_first_chunk::<2>() else {
                return Ok(None);
            };
            (u64::from(u16::from_be_bytes(*ext)), rest)
        }
        127 => {
            let Some((ext, rest)) = rest.split_first_chunk::<8>() else {
                return Ok(None);
            };
            (u64::from_be_bytes(*ext), rest)
        }
        short => (u64::from(short), rest),
    };
    if !masked {
        return Err(FrameError::Unmasked);
    }
    // A length past usize is past every accepted maximum too, even `usize::MAX`.
    let payload_len = match usize::try_from(payload_len) {
        Ok(len) if len <= max_payload => len,
        _ => return Err(FrameError::TooLarge),
    };
    let Some((mask, rest)) = rest.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let Some(payload) = rest.get(..payload_len) else {
        return Ok(None);
    };
    let consumed = buf.len() - rest.len() + payload_len;
    Ok(Some((
        match opcode {
            0x8 => ClientFrame::Close,
            0x9 => {
                let mut payload = payload.to_vec();
                unmask(&mut payload, *mask);
                ClientFrame::Ping(payload)
            }
            0xA => ClientFrame::Pong,
            // 0x0 continuation, 0x1 text, 0x2 binary, and any reserved opcode: ignored.
            _ => ClientFrame::Data,
        },
        consumed,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_matches_the_rfc_example() {
        // RFC 6455 §1.3 worked example.
        assert_eq!(
            sec_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn bundle_has_the_official_shape() {
        let input = LogInput::plain("INFO", "hello", 1_700_000_000_000)
            .for_function("makeUppercase")
            .for_emulator("functions");
        let b = build_bundle(&input);
        assert_eq!(b["level"], "info");
        assert_eq!(b["timestamp"], 1_700_000_000_000_i64);
        assert_eq!(b["message"], "hello");
        assert_eq!(b["data"]["metadata"]["emulator"]["name"], "functions");
        assert_eq!(b["data"]["metadata"]["function"]["name"], "makeUppercase");
    }

    #[test]
    fn user_output_keeps_the_production_severity() {
        let mut input = LogInput::plain("ERROR", "> user log", 1);
        input.user = true;
        let b = build_bundle(&input);
        assert_eq!(b["level"], "error");
        assert_eq!(b["data"]["metadata"]["type"], "USER");
    }

    #[test]
    fn structured_fields_survive_without_overriding_trusted_metadata() {
        let mut input = LogInput::plain("EMERGENCY", "", 1)
            .for_function("settlePayment")
            .for_emulator("functions");
        input.user = true;
        input.fields = serde_json::Map::from_iter([
            ("trace".to_owned(), json!("projects/demo/traces/abc")),
            ("labels".to_owned(), json!({"attempts": [1, 2]})),
            ("metadata".to_owned(), json!({"spoofed": true})),
        ]);

        let b = build_bundle(&input);
        assert_eq!(b["level"], "emergency");
        assert_eq!(b["message"], "");
        assert_eq!(b["data"]["trace"], "projects/demo/traces/abc");
        assert_eq!(b["data"]["labels"]["attempts"], json!([1, 2]));
        assert_eq!(b["data"]["metadata"]["user"]["spoofed"], true);
        assert_eq!(b["data"]["metadata"]["emulator"]["name"], "functions");
        assert_eq!(b["data"]["metadata"]["function"]["name"], "settlePayment");
        assert_eq!(b["data"]["metadata"]["type"], "USER");
    }

    #[test]
    fn structured_field_controls_are_stripped_recursively() {
        let mut input = LogInput::plain("INFO", "safe", 1);
        input.fields = serde_json::Map::from_iter([
            ("labels".to_owned(), json!({"source": "clean"})),
            (
                "la\u{0}bels".to_owned(),
                json!({"ne\u{1b}[31msted": ["a\u{7}b", {"de\u{7}ep": "c\u{7f}\u{9b}\u{202e}d"}]}),
            ),
        ]);

        let b = build_bundle(&input);
        assert_eq!(b["data"]["labels"]["source"], "clean");
        assert_eq!(b["data"]["labels [sanitized 1]"]["nested"][0], "ab");
        assert_eq!(b["data"]["labels [sanitized 1]"]["nested"][1]["deep"], "cd");
        assert!(!bundle_text(&input).contains('\u{1b}'));
        assert!(!bundle_text(&input).contains('\u{9b}'));
        assert!(!bundle_text(&input).contains('\u{202e}'));
    }

    #[test]
    fn control_characters_are_stripped() {
        // ANSI colour around the word, a NUL, and a bell.
        let dirty = "\u{1b}[31mred\u{1b}[0m\u{0}\u{7}end";
        assert_eq!(strip_control(dirty), "redend");
    }

    #[test]
    fn a_bundle_never_carries_a_control_byte() {
        let input = LogInput::plain("info", "a\u{0}b\u{1b}[0mc\nd", 0);
        let text = bundle_text(&input);
        assert!(!text.contains('\u{0}'));
        assert!(!text.contains('\u{1b}'));
        // The message survived minus its control bytes.
        assert!(text.contains("abcd"));
    }

    #[test]
    fn loopback_guard_matches_the_hub() {
        assert!(host_is_loopback(None));
        assert!(host_is_loopback(Some("127.0.0.1:4500")));
        assert!(host_is_loopback(Some("localhost:4500")));
        assert!(host_is_loopback(Some("[::1]:4500")));
        assert!(host_is_loopback(Some("127.9.9.9")));
        assert!(host_is_loopback(Some("LOCALHOST:4500")));
        assert!(!host_is_loopback(Some("evil.example.com")));
        assert!(!host_is_loopback(Some("10.0.0.1:4500")));
        assert!(!host_is_loopback(Some("localhost.")));
        assert!(!host_is_loopback(Some("127.attacker.example")));
        assert!(!host_is_loopback(Some("127.0.0.1.attacker.example")));
    }

    #[test]
    fn handshake_requires_upgrade_key_and_loopback() {
        let good = "GET / HTTP/1.1\r\nHost: 127.0.0.1:4500\r\nUpgrade: websocket\r\n\
                    Connection: Upgrade\r\nSec-WebSocket-Key: abc==\r\n\r\n";
        assert_eq!(parse_handshake(good).unwrap().key, "abc==");

        let foreign = good.replace("127.0.0.1:4500", "evil.example.com");
        assert_eq!(parse_handshake(&foreign), Err(HandshakeError::ForeignHost));

        let no_key = "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\r\n";
        assert_eq!(parse_handshake(no_key), Err(HandshakeError::NoKey));

        let not_get = "POST / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
                       Sec-WebSocket-Key: k\r\n\r\n";
        assert_eq!(parse_handshake(not_get), Err(HandshakeError::NotGet));

        let no_upgrade = "GET / HTTP/1.1\r\nHost: localhost\r\nSec-WebSocket-Key: k\r\n\r\n";
        assert_eq!(parse_handshake(no_upgrade), Err(HandshakeError::NotUpgrade));
    }

    #[test]
    fn handshake_refuses_a_browser_origin_that_is_not_loopback() {
        let with_origin = |origin: &str| {
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:4500\r\nOrigin: {origin}\r\n\
                 Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc==\r\n\r\n"
            )
        };

        // Allowed: the Emulator UI and any other loopback page, on any port and either scheme.
        for origin in [
            "http://localhost:4000",
            "http://127.0.0.1:4000",
            "https://localhost",
            "http://[::1]:4000",
            "HTTP://LocalHost:4000",
        ] {
            assert_eq!(
                parse_handshake(&with_origin(origin)).unwrap().key,
                "abc==",
                "expected {origin} to be accepted"
            );
        }

        // Refused: remote pages, opaque origins, rebinding names and malformed values.
        for origin in [
            "https://attacker.example",
            "http://localhost.attacker.example",
            "http://127.attacker.example",
            "http://localhost./",
            "null",
            "",
            "file://",
            "ws://127.0.0.1:4500",
            "http://user@127.0.0.1:4000",
            "http://127.0.0.1:4000/evil",
            "not an origin",
        ] {
            assert_eq!(
                parse_handshake(&with_origin(origin)),
                Err(HandshakeError::ForeignOrigin),
                "expected {origin} to be refused"
            );
        }
    }

    #[test]
    fn handshake_without_an_origin_is_accepted() {
        // Non-browser clients (firebase-tools' ws client, the UI's Node proxy) send no Origin.
        let head = "GET / HTTP/1.1\r\nHost: 127.0.0.1:4500\r\nUpgrade: websocket\r\n\
                    Connection: Upgrade\r\nSec-WebSocket-Key: abc==\r\n\r\n";
        assert_eq!(parse_handshake(head).unwrap().key, "abc==");
    }

    #[test]
    fn handshake_refuses_more_than_one_origin_header() {
        // A second Origin header is never sent by a browser; refuse rather than pick one.
        let head = "GET / HTTP/1.1\r\nHost: 127.0.0.1:4500\r\nOrigin: http://localhost:4000\r\n\
                    Origin: https://attacker.example\r\nUpgrade: websocket\r\n\
                    Connection: Upgrade\r\nSec-WebSocket-Key: abc==\r\n\r\n";
        assert_eq!(parse_handshake(head), Err(HandshakeError::ForeignOrigin));
    }

    #[test]
    fn handshake_refuses_more_than_one_host_header() {
        // Mirrors the duplicate-Origin rule: never resolve a repeated authority header to one
        // of its values. RFC 7230 §5.4 requires refusing this, and no real client sends it.
        for second in ["evil.example.com", "127.0.0.1:4500"] {
            let head = format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:4500\r\nHost: {second}\r\n\
                 Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc==\r\n\r\n"
            );
            assert_eq!(
                parse_handshake(&head),
                Err(HandshakeError::ForeignHost),
                "expected a duplicate Host with {second} to be refused"
            );
        }

        // The single-Host and absent-Host cases are unaffected.
        let single = "GET / HTTP/1.1\r\nHost: 127.0.0.1:4500\r\nUpgrade: websocket\r\n\
                      Connection: Upgrade\r\nSec-WebSocket-Key: abc==\r\n\r\n";
        assert_eq!(parse_handshake(single).unwrap().key, "abc==");
    }

    #[test]
    fn a_header_name_that_is_not_a_token_is_refused() {
        // RFC 7230 §3.2.4: whitespace before the colon must be refused, because intermediaries
        // disagree on it. Ignoring the line would let a smuggled Origin read as "no Origin".
        for name in ["Origin ", "Origin\t", "Or igin", "Origin\u{0}"] {
            let head = format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:4500\r\n{name}: https://attacker.example\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Key: abc==\r\n\r\n"
            );
            assert_eq!(
                parse_handshake(&head),
                Err(HandshakeError::Malformed),
                "expected {name:?} to be refused"
            );
        }
    }

    #[test]
    fn a_bare_line_feed_cannot_smuggle_an_origin() {
        // The head is framed on CRLF, so a bare LF inside a value is not a header boundary.
        // Refuse it outright rather than leave the framing to interpretation.
        let head = "GET / HTTP/1.1\r\nHost: 127.0.0.1:4500\r\n\
                    Sec-WebSocket-Protocol: x\nOrigin: http://localhost:4000\r\n\
                    Origin: https://attacker.example\r\nUpgrade: websocket\r\n\
                    Sec-WebSocket-Key: abc==\r\n\r\n";
        assert_eq!(parse_handshake(head), Err(HandshakeError::Malformed));
    }

    #[test]
    fn a_duplicate_origin_is_refused_whichever_value_comes_first() {
        let head = "GET / HTTP/1.1\r\nHost: 127.0.0.1:4500\r\nOrigin: https://attacker.example\r\n\
                    Origin: http://localhost:4000\r\nUpgrade: websocket\r\n\
                    Connection: Upgrade\r\nSec-WebSocket-Key: abc==\r\n\r\n";
        assert_eq!(parse_handshake(head), Err(HandshakeError::ForeignOrigin));
    }

    #[test]
    fn a_foreign_origin_is_answered_with_403_and_no_frame_data() {
        let response = HandshakeError::ForeignOrigin.response();
        assert!(response.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(!response.contains("101"));
        assert!(!response
            .to_ascii_lowercase()
            .contains("sec-websocket-accept"));
    }

    #[test]
    fn the_resource_refusals_carry_a_status_and_no_frame_data() {
        for (error, status) in [
            (HandshakeError::Timeout, "408 Request Timeout"),
            (
                HandshakeError::TooLarge,
                "431 Request Header Fields Too Large",
            ),
        ] {
            let response = error.response();
            assert!(response.starts_with(&format!("HTTP/1.1 {status}\r\n")));
            assert!(response.contains("Connection: close"));
            assert!(!response
                .to_ascii_lowercase()
                .contains("sec-websocket-accept"));
        }
    }

    #[test]
    fn text_frame_encoding_is_well_formed() {
        let frame = encode_text_frame("hi");
        assert_eq!(frame[0], 0x81); // FIN + text
        assert_eq!(frame[1], 2); // unmasked, len 2
        assert_eq!(&frame[2..], b"hi");
    }

    #[test]
    fn medium_frame_uses_the_two_byte_length() {
        let payload = "x".repeat(200);
        let frame = encode_text_frame(&payload);
        assert_eq!(frame[0], 0x81);
        assert_eq!(frame[1], 126);
        assert_eq!(u16::from_be_bytes([frame[2], frame[3]]), 200);
    }

    #[test]
    fn unmask_round_trips() {
        let mask = [0x12, 0x34, 0x56, 0x78];
        let mut buf = *b"hello!";
        unmask(&mut buf, mask);
        assert_ne!(&buf, b"hello!");
        unmask(&mut buf, mask);
        assert_eq!(&buf, b"hello!");
    }
}

#[cfg(test)]
mod frame_decoder_tests {
    use super::*;
    use proptest::prelude::*;

    /// How a frame's payload length is written.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum LengthForm {
        Short,
        Ext16,
        Ext64,
    }

    /// Encodes one client frame. `form` may be wider than the minimal encoding (the decoder
    /// accepts it, as the stateless reader did).
    fn client_frame(
        opcode: u8,
        payload: &[u8],
        mask: Option<[u8; 4]>,
        form: LengthForm,
    ) -> Vec<u8> {
        let mask_bit = if mask.is_some() { 0x80 } else { 0 };
        let mut frame = vec![0x80 | opcode];
        match form {
            LengthForm::Short => {
                frame.push(mask_bit | u8::try_from(payload.len()).unwrap());
            }
            LengthForm::Ext16 => {
                frame.push(mask_bit | 0x7e);
                frame.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
            }
            LengthForm::Ext64 => {
                frame.push(mask_bit | 127);
                frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
            }
        }
        if let Some(mask) = mask {
            frame.extend_from_slice(&mask);
            frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        } else {
            frame.extend_from_slice(payload);
        }
        frame
    }

    /// The reference meaning of a decoded frame.
    fn expected_frame(opcode: u8, payload: &[u8]) -> ClientFrame {
        match opcode {
            0x8 => ClientFrame::Close,
            0x9 => ClientFrame::Ping(payload.to_vec()),
            0xA => ClientFrame::Pong,
            _ => ClientFrame::Data,
        }
    }

    /// Feeds `bytes` to the decoder in the pieces `cuts` makes, the way the server loop does:
    /// append a piece, then take every complete frame off the front.
    fn feed(
        bytes: &[u8],
        cuts: &[usize],
        max_payload: usize,
    ) -> (Vec<ClientFrame>, Option<FrameError>, usize) {
        let mut buffer = Vec::new();
        let mut frames = Vec::new();
        let mut start = 0;
        let mut ends: Vec<usize> = cuts
            .iter()
            .copied()
            .filter(|&c| c > 0 && c < bytes.len())
            .collect();
        ends.sort_unstable();
        ends.dedup();
        ends.push(bytes.len());
        for end in ends {
            buffer.extend_from_slice(&bytes[start..end]);
            start = end;
            loop {
                match decode_client_frame(&buffer, max_payload) {
                    Ok(Some((frame, consumed))) => {
                        assert!(consumed > 0 && consumed <= buffer.len());
                        buffer.drain(..consumed);
                        frames.push(frame);
                    }
                    Ok(None) => break,
                    Err(error) => return (frames, Some(error), buffer.len()),
                }
            }
        }
        (frames, None, buffer.len())
    }

    const PICT_OPCODES: [(&str, u8); 4] =
        [("data", 0x1), ("ping", 0x9), ("pong", 0xA), ("close", 0x8)];

    /// The rows PICT generated from docs.local/coverage-ledger/pict/review-1206-logging.pict
    /// (Opcode, Length, Mask, Limit, Delivery), seeds included.
    const PICT_ROWS: &[[&str; 5]] = &[
        ["ping", "short", "masked", "under", "bytewise"],
        ["data", "ext64", "masked", "over", "split_in_ext"],
        ["close", "short", "masked", "under", "whole"],
        ["ping", "ext16", "unmasked", "under", "split_in_header"],
        ["ping", "ext16", "masked", "at", "split_in_mask"],
        ["pong", "ext64", "unmasked", "over", "bytewise"],
        ["pong", "short", "masked", "under", "split_in_mask"],
        ["close", "short", "unmasked", "at", "split_in_header"],
        ["data", "ext16", "unmasked", "at", "bytewise"],
        ["ping", "ext64", "masked", "at", "split_in_payload"],
        ["data", "ext64", "masked", "under", "split_in_mask"],
        ["close", "ext64", "masked", "at", "split_in_mask"],
        ["ping", "ext16", "unmasked", "over", "whole"],
        ["pong", "ext16", "masked", "at", "split_in_payload"],
        ["ping", "ext16", "unmasked", "at", "split_in_ext"],
        ["pong", "ext64", "unmasked", "under", "split_in_ext"],
        ["data", "ext64", "unmasked", "at", "whole"],
        ["pong", "ext64", "masked", "over", "split_in_header"],
        ["close", "short", "masked", "under", "split_in_payload"],
        ["close", "ext16", "unmasked", "over", "bytewise"],
        ["close", "ext16", "unmasked", "over", "split_in_ext"],
        ["data", "short", "unmasked", "over", "split_in_header"],
        ["pong", "short", "unmasked", "under", "whole"],
        ["data", "short", "masked", "under", "split_in_payload"],
    ];

    #[test]
    fn pict_rows_decode_as_expected() {
        for row in PICT_ROWS {
            let [opcode, length, mask, limit, delivery] = *row;
            let opcode = PICT_OPCODES
                .iter()
                .find(|(name, _)| *name == opcode)
                .unwrap()
                .1;
            let (form, len) = match length {
                "short" => (LengthForm::Short, 100),
                "ext16" => (LengthForm::Ext16, 300),
                _ => (LengthForm::Ext64, 70_000),
            };
            let max_payload = match limit {
                "under" => len + 1,
                "at" => len,
                _ => len - 1,
            };
            let payload: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i * 7 % 251).unwrap())
                .collect();
            let masked = mask == "masked";
            let bytes = client_frame(opcode, &payload, masked.then_some([1, 2, 3, 4]), form);
            let header_len = match form {
                LengthForm::Short => 2,
                LengthForm::Ext16 => 4,
                LengthForm::Ext64 => 10,
            };
            let cuts: Vec<usize> = match delivery {
                "whole" => vec![],
                "split_in_header" => vec![1],
                "split_in_ext" => vec![header_len - 1],
                "split_in_mask" => vec![header_len + 2],
                "split_in_payload" => vec![header_len + 4 + len / 2],
                _ => (1..bytes.len()).collect(),
            };
            let (frames, error, _) = feed(&bytes, &cuts, max_payload);
            let expected_error = if !masked {
                Some(FrameError::Unmasked)
            } else if limit == "over" {
                Some(FrameError::TooLarge)
            } else {
                None
            };
            assert_eq!(error, expected_error, "{row:?}");
            if expected_error.is_none() {
                assert_eq!(frames, vec![expected_frame(opcode, &payload)], "{row:?}");
            } else {
                assert!(frames.is_empty(), "{row:?}");
            }
        }
    }

    #[test]
    fn an_oversized_frame_is_refused_from_its_header_alone() {
        // Only the header and the 64-bit length: no mask, no payload yet.
        let mut header = vec![0x82, 0x80 | 127];
        header.extend_from_slice(&(1u64 << 40).to_be_bytes());
        assert_eq!(
            decode_client_frame(&header, 1 << 20),
            Err(FrameError::TooLarge)
        );
        // A length that does not fit usize on any target is still refused, never wrapped.
        let mut header = vec![0x82, 0x80 | 127];
        header.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(
            decode_client_frame(&header, 1 << 20),
            Err(FrameError::TooLarge)
        );
        // On a 32-bit target a 64-bit length past usize is refused even with no limit.
        #[cfg(target_pointer_width = "32")]
        {
            let mut header = vec![0x82, 0x80 | 127];
            header.extend_from_slice(&(1u64 << 32).to_be_bytes());
            assert_eq!(
                decode_client_frame(&header, usize::MAX),
                Err(FrameError::TooLarge)
            );
        }
        // An unmasked frame is refused as soon as its length is known, before the size check.
        let mut header = vec![0x82, 127];
        header.extend_from_slice(&(1u64 << 40).to_be_bytes());
        assert_eq!(
            decode_client_frame(&header, 1 << 20),
            Err(FrameError::Unmasked)
        );
        // An incomplete length is not judged yet.
        assert_eq!(decode_client_frame(&header[..9], 1 << 20), Ok(None));
    }

    #[test]
    fn an_empty_or_short_buffer_is_incomplete() {
        assert_eq!(decode_client_frame(&[], 10), Ok(None));
        assert_eq!(decode_client_frame(&[0x89], 10), Ok(None));
        // Header complete, mask missing.
        assert_eq!(decode_client_frame(&[0x89, 0x80], 10), Ok(None));
        assert_eq!(decode_client_frame(&[0x89, 0x80, 1, 2, 3], 10), Ok(None));
        // An empty masked ping is complete after its mask.
        assert_eq!(
            decode_client_frame(&[0x89, 0x80, 1, 2, 3, 4, 0xFF], 10),
            Ok(Some((ClientFrame::Ping(Vec::new()), 6)))
        );
        // Masked ping with one payload byte: incomplete without it, complete with it.
        assert_eq!(decode_client_frame(&[0x89, 0x81, 1, 2, 3, 4], 10), Ok(None));
        assert_eq!(
            decode_client_frame(&[0x89, 0x81, 1, 2, 3, 4, b'a' ^ 1], 10),
            Ok(Some((ClientFrame::Ping(b"a".to_vec()), 7)))
        );
    }

    fn frame_spec() -> impl Strategy<Value = (u8, Vec<u8>, [u8; 4], LengthForm)> {
        (
            prop_oneof![
                Just(0x0u8),
                Just(0x1),
                Just(0x2),
                Just(0x3),
                Just(0x8),
                Just(0x9),
                Just(0xA),
                Just(0xF)
            ],
            prop_oneof![
                4 => proptest::collection::vec(any::<u8>(), 0..130),
                1 => proptest::collection::vec(any::<u8>(), 60_000..70_000),
            ],
            any::<[u8; 4]>(),
            prop_oneof![
                Just(LengthForm::Short),
                Just(LengthForm::Ext16),
                Just(LengthForm::Ext64)
            ],
        )
            .prop_map(|(opcode, payload, mask, form)| {
                // Use the requested form when it can hold the length, otherwise a wider one.
                let form = match form {
                    LengthForm::Short if payload.len() < 126 => LengthForm::Short,
                    LengthForm::Short | LengthForm::Ext16 if payload.len() <= 0xFFFF => {
                        LengthForm::Ext16
                    }
                    _ => LengthForm::Ext64,
                };
                (opcode, payload, mask, form)
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

        /// O4: wherever the stream is cut, the decoder yields exactly the frames that were
        /// sent, and nothing is left over.
        #[test]
        fn incremental_decoding_matches_the_reference_model(
            specs in proptest::collection::vec(frame_spec(), 0..6),
            cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..40),
        ) {
            let mut bytes = Vec::new();
            let mut expected = Vec::new();
            for (opcode, payload, mask, form) in &specs {
                bytes.extend(client_frame(*opcode, payload, Some(*mask), *form));
                expected.push(expected_frame(*opcode, payload));
            }
            let cuts: Vec<usize> = if bytes.is_empty() {
                Vec::new()
            } else {
                cuts.iter().map(|index| index.index(bytes.len())).collect()
            };
            let (frames, error, left) = feed(&bytes, &cuts, 1 << 20);
            prop_assert_eq!(error, None);
            prop_assert_eq!(left, 0);
            prop_assert_eq!(frames, expected);
        }

        /// O5: arbitrary bytes never panic the decoder, a decoded frame never claims more
        /// bytes than were given, and a prefix of a buffer never decodes differently from
        /// the whole buffer (it is either incomplete or the same outcome).
        #[test]
        fn decoding_arbitrary_bytes_never_panics_or_overconsumes(
            bytes in proptest::collection::vec(any::<u8>(), 0..64),
            max_payload in 0usize..64,
        ) {
            let whole = decode_client_frame(&bytes, max_payload);
            if let Ok(Some((_, consumed))) = &whole {
                prop_assert!(*consumed >= 2 && *consumed <= bytes.len());
            }
            for end in 0..bytes.len() {
                let prefix = decode_client_frame(&bytes[..end], max_payload);
                prop_assert!(prefix == Ok(None) || prefix == whole, "prefix {end}: {prefix:?} vs {whole:?}");
            }
        }
    }
}
