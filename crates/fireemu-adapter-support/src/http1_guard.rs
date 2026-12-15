//! HTTP/1.1 connection guard that enforces RFC 9112 framing and request-target rules
//! that hyper 1.x handles permissively or differently.
//!
//! Specifically:
//! - Rejects raw `#` (fragment delimiter) in the request-target (400) while preserving `%23`.
//! - Normalizes `Transfer-Encoding` lists per RFC 9110 section 5.6.1 (ignores empty elements so
//!   `Transfer-Encoding: chunked,` is accepted), rejects repeated `chunked` or empty lists (400),
//!   and rejects unknown transfer codings such as `gzip, chunked` (501 per RFC 9112 section 6.1).
//! - Validates `chunk-size` extensions strictly per RFC 9112 section 7.1.1 and rejects bare LF
//!   in chunk-size lines, chunk-data terminators, and chunk trailers (preventing hangs on bare LF
//!   in trailers).
//! - Passes HTTP/2 client prefaces (`PRI * HTTP/2.0`) and upgraded connections through untouched.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Upper bound for a single buffered line (header, chunk-size, or trailer) to prevent
/// unbounded memory growth on malicious streams.
const MAX_LINE_BYTES: usize = 64 * 1024;

const RESPONSE_501: &[u8] =
    b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// Reading the HTTP method (before the first SP).
    Method(Vec<u8>),
    /// Reading the request-target (between the first and second SP).
    Target,
    /// Reading the HTTP version up to LF.
    Version(Vec<u8>),
    /// Reading a header line up to LF.
    Header(Vec<u8>),
    /// Passing a fixed-length body through.
    Body(u64),
    /// Reading a chunk-size line up to LF.
    ChunkSize(Vec<u8>),
    /// Passing chunk data through.
    ChunkData(u64),
    /// Expecting CR (`0`) then LF (`1`) after chunk data.
    ChunkEnd(u8),
    /// Reading a trailer line after the final `0` chunk.
    Trailer(Vec<u8>),
    /// Passing everything through untouched (HTTP/2 preface, Upgrade, or delegated hyper 400).
    Passthrough,
}

#[derive(Debug, Clone, Default)]
struct Framing {
    length: Option<u64>,
    ambiguous_length: bool,
    saw_te: bool,
    te_codings: Vec<String>,
    upgrade: bool,
}

/// Outcome of feeding bytes into [`Http1FramingGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardOutcome {
    /// Normal progress; transformed bytes are ready in [`Http1FramingGuard::take_output`].
    Continue,
    /// The request must be answered directly with this HTTP status (e.g. 501 for unknown
    /// `Transfer-Encoding`) and the connection closed before reaching hyper.
    DirectReject(u16),
    /// The chunked request body violated RFC 9112 framing; the reader should fail with
    /// `InvalidData` so hyper aborts body collection and the handler returns 400.
    BodyError(&'static str),
}

/// Sans-I/O HTTP/1.1 framing and request-target guard state machine.
#[derive(Debug)]
pub struct Http1FramingGuard {
    state: State,
    framing: Framing,
    output: Vec<u8>,
}

impl Default for Http1FramingGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Http1FramingGuard {
    /// Creates a new guard starting at the beginning of an HTTP connection.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: State::Method(Vec::new()),
            framing: Framing::default(),
            output: Vec::new(),
        }
    }

    /// Feeds incoming wire bytes into the guard.
    pub fn feed(&mut self, input: &[u8]) -> GuardOutcome {
        let mut at = 0;
        while at < input.len() {
            if let State::Body(left) | State::ChunkData(left) = self.state {
                let take = usize::try_from(left)
                    .unwrap_or(usize::MAX)
                    .min(input.len() - at);
                self.output.extend_from_slice(&input[at..at + take]);
                at += take;
                let rem = left - take as u64;
                self.state = match (&self.state, rem) {
                    (State::Body(_), 0) => State::Method(Vec::new()),
                    (State::Body(_), rem) => State::Body(rem),
                    (_, 0) => State::ChunkEnd(0),
                    (_, rem) => State::ChunkData(rem),
                };
                continue;
            }
            if self.state == State::Passthrough {
                self.output.extend_from_slice(&input[at..]);
                return GuardOutcome::Continue;
            }
            match self.step(input[at]) {
                GuardOutcome::Continue => at += 1,
                other => return other,
            }
        }
        GuardOutcome::Continue
    }

    /// Takes buffered output bytes ready to pass to hyper.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// Whether the guard is currently in passthrough mode.
    #[must_use]
    pub fn is_passthrough(&self) -> bool {
        self.state == State::Passthrough
    }

    fn step(&mut self, byte: u8) -> GuardOutcome {
        let state = std::mem::replace(&mut self.state, State::Passthrough);
        match state {
            State::Method(mut buf) => {
                self.output.push(byte);
                if byte == b' ' {
                    if buf == b"PRI" {
                        // HTTP/2 connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`).
                        self.state = State::Passthrough;
                    } else {
                        self.state = State::Target;
                    }
                } else if byte == b'\n' {
                    self.framing = Framing::default();
                    self.state = State::Header(Vec::new());
                } else {
                    if buf.len() < 16 {
                        buf.push(byte);
                    }
                    self.state = State::Method(buf);
                }
                GuardOutcome::Continue
            }
            State::Target => {
                if byte == b'#' {
                    // Replace raw `#` with NUL so hyper rejects the request-target with 400
                    // Bad Request cleanly (even on pipelined or keep-alive connections).
                    self.output.push(0);
                    self.state = State::Passthrough;
                    return GuardOutcome::Continue;
                }
                self.output.push(byte);
                if byte == b' ' {
                    self.state = State::Version(Vec::new());
                } else if byte == b'\n' {
                    self.framing = Framing::default();
                    self.state = State::Header(Vec::new());
                } else {
                    self.state = State::Target;
                }
                GuardOutcome::Continue
            }
            State::Version(mut buf) => {
                self.output.push(byte);
                if byte == b'\n' {
                    let line = buf.strip_suffix(b"\r").unwrap_or(&buf);
                    if line == b"HTTP/2.0" {
                        self.state = State::Passthrough;
                    } else {
                        self.framing = Framing::default();
                        self.state = State::Header(Vec::new());
                    }
                } else {
                    if buf.len() < 32 {
                        buf.push(byte);
                    }
                    self.state = State::Version(buf);
                }
                GuardOutcome::Continue
            }
            State::Header(mut buf) => {
                if byte == b'\n' {
                    return self.finish_header_line(&buf);
                }
                if buf.len() >= MAX_LINE_BYTES {
                    // Flush buffered bytes and hand off to hyper's own header size limit.
                    self.output.extend_from_slice(&buf);
                    self.output.push(byte);
                    self.state = State::Passthrough;
                    return GuardOutcome::Continue;
                }
                buf.push(byte);
                self.state = State::Header(buf);
                GuardOutcome::Continue
            }
            State::ChunkSize(mut buf) => {
                if byte == b'\n' {
                    let Some(line) = buf.strip_suffix(b"\r") else {
                        return GuardOutcome::BodyError("bare LF in chunk-size line");
                    };
                    let Some(size) = parse_chunk_size_line(line) else {
                        return GuardOutcome::BodyError("invalid chunk-size line");
                    };
                    self.output.extend_from_slice(&buf);
                    self.output.push(b'\n');
                    self.state = if size == 0 {
                        State::Trailer(Vec::new())
                    } else {
                        State::ChunkData(size)
                    };
                    return GuardOutcome::Continue;
                }
                if buf.len() >= MAX_LINE_BYTES {
                    return GuardOutcome::BodyError("chunk-size line too long");
                }
                buf.push(byte);
                self.state = State::ChunkSize(buf);
                GuardOutcome::Continue
            }
            State::ChunkEnd(0) => {
                if byte != b'\r' {
                    return GuardOutcome::BodyError("expected CR after chunk data");
                }
                self.output.push(byte);
                self.state = State::ChunkEnd(1);
                GuardOutcome::Continue
            }
            State::ChunkEnd(_) => {
                if byte != b'\n' {
                    return GuardOutcome::BodyError("expected LF after chunk data");
                }
                self.output.push(byte);
                self.state = State::ChunkSize(Vec::new());
                GuardOutcome::Continue
            }
            State::Trailer(mut buf) => {
                if byte == b'\n' {
                    let Some(line) = buf.strip_suffix(b"\r") else {
                        return GuardOutcome::BodyError("bare LF in chunk trailer");
                    };
                    self.output.extend_from_slice(&buf);
                    self.output.push(b'\n');
                    self.state = if line.is_empty() {
                        State::Method(Vec::new())
                    } else {
                        State::Trailer(Vec::new())
                    };
                    return GuardOutcome::Continue;
                }
                if buf.len() >= MAX_LINE_BYTES {
                    return GuardOutcome::BodyError("chunk trailer line too long");
                }
                buf.push(byte);
                self.state = State::Trailer(buf);
                GuardOutcome::Continue
            }
            State::Body(_) | State::ChunkData(_) | State::Passthrough => {
                self.state = state;
                GuardOutcome::Continue
            }
        }
    }

    fn finish_header_line(&mut self, raw: &[u8]) -> GuardOutcome {
        let stripped = raw.strip_suffix(b"\r").unwrap_or(raw);
        if stripped.is_empty() {
            // End of header block: evaluate any collected Transfer-Encoding headers.
            if self.framing.saw_te {
                let codings = &self.framing.te_codings;
                if codings.is_empty() {
                    // Empty Transfer-Encoding list -> force hyper 400.
                    self.output.extend_from_slice(b"Transfer-Encoding: invalid\r\n");
                    self.output.extend_from_slice(raw);
                    self.output.push(b'\n');
                    self.state = State::Passthrough;
                    return GuardOutcome::Continue;
                }
                let has_unknown = codings.iter().any(|c| c != "chunked");
                let chunked_count = codings.iter().filter(|c| c.as_str() == "chunked").count();
                if chunked_count > 1 {
                    // RFC 9112 section 7: chunked MUST NOT be applied more than once -> 400.
                    self.output.extend_from_slice(b"Transfer-Encoding: invalid\r\n");
                    self.output.extend_from_slice(raw);
                    self.output.push(b'\n');
                    self.state = State::Passthrough;
                    return GuardOutcome::Continue;
                }
                if has_unknown {
                    // RFC 9112 section 6.1: unknown transfer coding -> 501 Not Implemented.
                    self.state = State::Passthrough;
                    return GuardOutcome::DirectReject(501);
                }
                // Valid single `chunked` (after ignoring empty list elements).
                self.output.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
                self.output.extend_from_slice(raw);
                self.output.push(b'\n');
                if self.framing.upgrade
                    || self.framing.length.is_some()
                    || self.framing.ambiguous_length
                {
                    // Let hyper reject TE+CL conflict or handle Upgrade.
                    self.state = State::Passthrough;
                } else {
                    self.state = State::ChunkSize(Vec::new());
                }
                return GuardOutcome::Continue;
            }

            self.output.extend_from_slice(raw);
            self.output.push(b'\n');
            self.state = if self.framing.upgrade || self.framing.ambiguous_length {
                State::Passthrough
            } else if let Some(len) = self.framing.length {
                if len == 0 {
                    State::Method(Vec::new())
                } else {
                    State::Body(len)
                }
            } else {
                State::Method(Vec::new())
            };
            return GuardOutcome::Continue;
        }

        // Parse header name and value.
        if let Some(colon) = stripped.iter().position(|&b| b == b':') {
            let name = &stripped[..colon];
            let value = &stripped[colon + 1..];
            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                self.framing.saw_te = true;
                if let Ok(text) = std::str::from_utf8(value) {
                    for part in text.split(',') {
                        let trimmed = part.trim_matches(|c| c == ' ' || c == '\t');
                        if !trimmed.is_empty() {
                            self.framing.te_codings.push(trimmed.to_ascii_lowercase());
                        }
                    }
                } else {
                    // Non-UTF8 transfer coding -> treat as unknown/invalid.
                    self.framing.te_codings.push("\u{FFFD}".to_owned());
                }
                // Hold Transfer-Encoding line until the end of the header block.
                self.state = State::Header(Vec::new());
                return GuardOutcome::Continue;
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                if let Ok(text) = std::str::from_utf8(value) {
                    let trimmed = text.trim_matches(|c| c == ' ' || c == '\t');
                    let digits = !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit());
                    match (
                        self.framing.length,
                        digits.then(|| trimmed.parse::<u64>().ok()).flatten(),
                    ) {
                        (None, Some(len)) => self.framing.length = Some(len),
                        _ => self.framing.ambiguous_length = true,
                    }
                } else {
                    self.framing.ambiguous_length = true;
                }
            } else if name.eq_ignore_ascii_case(b"upgrade") {
                self.framing.upgrade = true;
            }
        }

        self.output.extend_from_slice(raw);
        self.output.push(b'\n');
        self.state = State::Header(Vec::new());
        GuardOutcome::Continue
    }
}

/// Parses a `chunk-size` line (without trailing CRLF) per RFC 9112 section 7.1 and 7.1.1:
/// `chunk-size = 1*HEXDIG`
/// `chunk-ext  = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )`
#[must_use]
pub fn parse_chunk_size_line(line: &[u8]) -> Option<u64> {
    let mut i = 0;
    while i < line.len() && line[i].is_ascii_hexdigit() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let hex_str = std::str::from_utf8(&line[..i]).ok()?;
    let size = u64::from_str_radix(hex_str, 16).ok()?;

    while i < line.len() {
        // BWS before ';'
        while i < line.len() && is_bws(line[i]) {
            i += 1;
        }
        // Trailing whitespace without a following ';' is invalid per RFC 9112 7.1.1.
        if i >= line.len() || line[i] != b';' {
            return None;
        }
        i += 1;
        // BWS after ';'
        while i < line.len() && is_bws(line[i]) {
            i += 1;
        }
        // chunk-ext-name = token (1*tchar)
        let name_start = i;
        while i < line.len() && is_tchar(line[i]) {
            i += 1;
        }
        if i == name_start {
            return None;
        }
        // Optional BWS "=" BWS chunk-ext-val
        let after_name = i;
        while i < line.len() && is_bws(line[i]) {
            i += 1;
        }
        if i < line.len() && line[i] == b'=' {
            i += 1;
            while i < line.len() && is_bws(line[i]) {
                i += 1;
            }
            if i >= line.len() {
                return None;
            }
            if line[i] == b'"' {
                // quoted-string
                i += 1;
                let mut closed = false;
                while i < line.len() {
                    let b = line[i];
                    if b == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if b == b'\\' {
                        i += 1;
                        if i >= line.len() || !is_quoted_pair_char(line[i]) {
                            return None;
                        }
                        i += 1;
                    } else if is_qdtext(b) {
                        i += 1;
                    } else {
                        return None;
                    }
                }
                if !closed {
                    return None;
                }
            } else {
                // token
                let val_start = i;
                while i < line.len() && is_tchar(line[i]) {
                    i += 1;
                }
                if i == val_start {
                    return None;
                }
            }
        } else {
            // Not '=': rewind BWS so the next iteration checks for ';' (and rejects trailing BWS).
            i = after_name;
        }
    }
    Some(size)
}

const fn is_bws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// RFC 9110 section 5.6.2 `tchar`.
const fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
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

/// RFC 9110 section 5.6.4 `qdtext = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text`.
const fn is_qdtext(b: u8) -> bool {
    matches!(b, b'\t' | b' ' | 0x21 | 0x23..=0x5B | 0x5D..=0x7E | 0x80..=0xFF)
}

/// RFC 9110 section 5.6.4 `quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )`.
const fn is_quoted_pair_char(b: u8) -> bool {
    matches!(b, b'\t' | b' ' | 0x21..=0x7E | 0x80..=0xFF)
}

/// Async I/O wrapper that applies [`Http1FramingGuard`] to a TCP or duplex stream before hyper.
pub struct Http1GuardIo<S> {
    inner: S,
    guard: Http1FramingGuard,
    pending_read: Vec<u8>,
    deferred_body_error: Option<&'static str>,
    reject_write: Option<(&'static [u8], usize)>,
    rejected_eof: bool,
}

impl<S> Http1GuardIo<S> {
    /// Wraps a freshly accepted connection stream.
    #[must_use]
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            guard: Http1FramingGuard::new(),
            pending_read: Vec::new(),
            deferred_body_error: None,
            reject_write: None,
            rejected_eof: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Http1GuardIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;

        // If a direct rejection (e.g. 501) is being written out, finish writing and flushing it,
        // then signal EOF to hyper so hyper closes without sending a conflicting response.
        if let Some((response, written)) = &mut this.reject_write {
            while *written < response.len() {
                match Pin::new(&mut this.inner).poll_write(cx, &response[*written..]) {
                    Poll::Ready(Ok(0)) => {
                        this.reject_write = None;
                        this.rejected_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Ok(n)) => *written += n,
                    Poll::Ready(Err(e)) => {
                        this.reject_write = None;
                        this.rejected_eof = true;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            match Pin::new(&mut this.inner).poll_flush(cx) {
                Poll::Ready(_) => {
                    this.reject_write = None;
                    this.rejected_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        if this.rejected_eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !this.pending_read.is_empty() {
                let n = this.pending_read.len().min(buf.remaining());
                buf.put_slice(&this.pending_read[..n]);
                this.pending_read.drain(..n);
                return Poll::Ready(Ok(()));
            }
            if let Some(reason) = this.deferred_body_error.take() {
                this.rejected_eof = true;
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, reason)));
            }
            if this.guard.is_passthrough() {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            let mut scratch = [0u8; 4096];
            let mut scratch_buf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut this.inner).poll_read(cx, &mut scratch_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = scratch_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    match this.guard.feed(filled) {
                        GuardOutcome::Continue => {
                            let out = this.guard.take_output();
                            if !out.is_empty() {
                                this.pending_read.extend_from_slice(&out);
                            }
                            // If all bytes were buffered (e.g. a Transfer-Encoding line), loop to
                            // read more from `inner` instead of returning 0 bytes (which means EOF).
                        }
                        GuardOutcome::DirectReject(501) => {
                            this.reject_write = Some((RESPONSE_501, 0));
                            return Pin::new(this).poll_read(cx, buf);
                        }
                        GuardOutcome::DirectReject(_) => {
                            this.rejected_eof = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "rejected HTTP/1.1 request",
                            )));
                        }
                        GuardOutcome::BodyError(reason) => {
                            // Flush any already-validated header/body bytes before surfacing the
                            // error, so hyper dispatches the request and its body reader returns
                            // a 400 response instead of dropping the connection silently.
                            let out = this.guard.take_output();
                            if !out.is_empty() {
                                this.pending_read.extend_from_slice(&out);
                                this.deferred_body_error = Some(reason);
                            } else {
                                this.rejected_eof = true;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    reason,
                                )));
                            }
                        }
                    }
                }
                other => return other,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Http1GuardIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_guard(chunks: &[&[u8]]) -> (GuardOutcome, Vec<u8>) {
        let mut guard = Http1FramingGuard::new();
        let mut out = Vec::new();
        for chunk in chunks {
            let outcome = guard.feed(chunk);
            out.extend_from_slice(&guard.take_output());
            if outcome != GuardOutcome::Continue {
                return (outcome, out);
            }
        }
        (GuardOutcome::Continue, out)
    }

    #[test]
    fn raw_hash_in_target_is_invalidated_while_percent23_is_preserved() {
        let (outcome, out) = run_guard(&[b"GET /a#b HTTP/1.1\r\nHost: localhost\r\n\r\n"]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert!(out.starts_with(b"GET /a\x00b HTTP/1.1\r\n"));

        let (outcome, out) = run_guard(&[b"GET /a%23b HTTP/1.1\r\nHost: localhost\r\n\r\n"]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert_eq!(out, b"GET /a%23b HTTP/1.1\r\nHost: localhost\r\n\r\n");
    }

    #[test]
    fn transfer_encoding_lists_follow_rfc9112() {
        // Trailing comma (empty list element) is normalized to `chunked`.
        let (outcome, out) = run_guard(&[
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked,\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert_eq!(
            out,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        );

        // Leading comma and empty header line + chunked are normalized too.
        let (outcome, out) = run_guard(&[
            b"POST /x HTTP/1.1\r\nTransfer-Encoding:\r\nTransfer-Encoding: , chunked,\r\n\r\n0\r\n\r\n",
        ]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert_eq!(
            out,
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        );

        // Repeated chunked -> rewritten to invalid so hyper responds 400.
        let (outcome, out) = run_guard(&[
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
        ]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert!(String::from_utf8_lossy(&out).contains("Transfer-Encoding: invalid\r\n"));

        // Unknown coding (`gzip, chunked`) -> direct 501.
        let (outcome, _) = run_guard(&[
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        ]);
        assert_eq!(outcome, GuardOutcome::DirectReject(501));
    }

    #[test]
    fn chunk_size_extensions_and_trailer_bare_lf_are_checked() {
        for valid in [
            b"3".as_slice(),
            b"3;ext",
            b"3;a=1",
            b"3 ; a = \"b\\\"c\" ; flag",
            b"0;done=yes",
        ] {
            assert!(parse_chunk_size_line(valid).is_some(), "{valid:?}");
        }
        for invalid in [
            b"3 ".as_slice(),
            b"3;",
            b"3;a=",
            b"3;a=\"b",
            b"3;a b",
            b"3;a=1 ",
            b"",
            b"xyz",
        ] {
            assert!(parse_chunk_size_line(invalid).is_none(), "{invalid:?}");
        }

        // Invalid chunk-ext in stream -> BodyError.
        for bad_chunk in [
            b"3 \r\n".as_slice(),
            b"3;\r\n",
            b"3;a=\r\n",
            b"3;a=\"b\r\n",
            b"3;a b\r\n",
        ] {
            let mut wire = b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            wire.extend_from_slice(bad_chunk);
            let (outcome, _) = run_guard(&[&wire]);
            assert!(
                matches!(outcome, GuardOutcome::BodyError(_)),
                "{bad_chunk:?} -> {outcome:?}"
            );
        }

        // Bare LF in trailer (header line or empty line) -> BodyError (never hangs).
        for trailer in [b"A: 1\n\r\n".as_slice(), b"\n"] {
            let mut wire = b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
            wire.extend_from_slice(trailer);
            let (outcome, _) = run_guard(&[&wire]);
            assert!(
                matches!(outcome, GuardOutcome::BodyError(_)),
                "{trailer:?} -> {outcome:?}"
            );
        }
    }

    #[test]
    fn http2_preface_and_keep_alive_pass_cleanly() {
        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00#";
        let (outcome, out) = run_guard(&[preface]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert_eq!(out, preface);

        let keep_alive = concat!(
            "POST /a HTTP/1.1\r\nTransfer-Encoding: chunked,\r\n\r\n3;ext=\"v\"\r\nabc\r\n0\r\nX-T: 1\r\n\r\n",
            "GET /b%23c HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let (outcome, out) = run_guard(&[keep_alive.as_bytes()]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            concat!(
                "POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=\"v\"\r\nabc\r\n0\r\nX-T: 1\r\n\r\n",
                "GET /b%23c HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
        );
    }
}
