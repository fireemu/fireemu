//! HTTP/1.1 connection guard that enforces RFC 9112 framing and request-target rules
//! that hyper 1.x handles permissively or differently.
//!
//! Specifically:
//! - Rejects raw `#` (fragment delimiter) in the request-target (400) while preserving `%23`.
//! - Normalizes `Transfer-Encoding` lists per RFC 9110 section 5.6.1 (ignores empty elements so
//!   `Transfer-Encoding: chunked,` is accepted), and rejects empty lists, non-chunked final
//!   codings, repeated `chunked`, unknown transfer codings (e.g. `gzip, chunked`), and
//!   TE+Content-Length conflicts via hyper's normal 400 response path so pipelined responses,
//!   100-continue, and streaming bodies never interleave out of order.
//! - Validates `chunk-size` extensions strictly per RFC 9112 section 7.1.1 and rejects bare LF
//!   in chunk-size lines, chunk-data terminators, and chunk trailers (preventing hangs on bare LF
//!   in trailers).
//! - Passes only an exact initial HTTP/2 client connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`)
//!   and confirmed `101 Switching Protocols` upgrades through untouched, holding bytes received
//!   immediately after an `Upgrade` request until the server's status line decides whether the
//!   upgrade succeeded.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Exact 24-byte HTTP/2 client connection preface (RFC 9113 section 3.4).
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Upper bound for a single buffered line (header, chunk-size, or trailer).
const MAX_LINE_BYTES: usize = 64 * 1024;

/// Upper bound for a single HTTP/1.1 header block to prevent unbounded buffering when
/// `Transfer-Encoding` lines are held before header completion.
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;

/// Upper bound for parsed `Transfer-Encoding` coding elements per request.
const MAX_TE_CODINGS: usize = 64;

/// Maximum inner reads per `poll_read` call when bytes are buffered without producing output,
/// preventing task starvation on pathological streams.
const MAX_READ_ITERS_PER_POLL: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// Checking the exact initial 24-byte HTTP/2 client preface before HTTP/1.1 parsing.
    Http2Preface(usize),
    /// Reading the HTTP method (before the first SP).
    Method(Vec<u8>),
    /// Reading the request-target (between the first and second SP).
    Target,
    /// Reading the HTTP version up to LF.
    Version,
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
    /// An `Upgrade` request's headers were forwarded; holding subsequent bytes raw until the
    /// response status line confirms `101` (passthrough) or declines (resume HTTP/1.1 parsing).
    AwaitingUpgradeDecision,
    /// Passing everything through untouched (exact HTTP/2 preface, confirmed 101 Upgrade,
    /// or delegated hyper 400).
    Passthrough,
}

#[derive(Debug, Clone, Default)]
struct Framing {
    length: Option<u64>,
    ambiguous_length: bool,
    saw_te: bool,
    te_codings: Vec<String>,
    upgrade: bool,
    header_bytes: usize,
}

/// Outcome of feeding bytes into [`Http1FramingGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardOutcome {
    /// Normal progress; transformed bytes are ready in [`Http1FramingGuard::take_output`].
    Continue,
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
    deferred_after_upgrade: Vec<u8>,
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
            state: State::Http2Preface(0),
            framing: Framing::default(),
            output: Vec::new(),
            deferred_after_upgrade: Vec::new(),
        }
    }

    /// Confirms that the server answered `101 Switching Protocols`: moves any bytes received
    /// after the `Upgrade` request straight to output untouched and enters passthrough mode.
    pub fn confirm_upgrade(&mut self) {
        self.state = State::Passthrough;
        if !self.deferred_after_upgrade.is_empty() {
            self.output
                .extend_from_slice(&std::mem::take(&mut self.deferred_after_upgrade));
        }
    }

    /// Records that the server answered an `Upgrade` request with a non-101 status: replays
    /// any bytes held after the `Upgrade` request through normal HTTP/1.1 inspection.
    pub fn decline_upgrade(&mut self) -> GuardOutcome {
        if self.state != State::AwaitingUpgradeDecision {
            return GuardOutcome::Continue;
        }
        self.state = State::Method(Vec::new());
        let held = std::mem::take(&mut self.deferred_after_upgrade);
        if held.is_empty() {
            GuardOutcome::Continue
        } else {
            self.feed(&held)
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
            if self.state == State::AwaitingUpgradeDecision {
                self.deferred_after_upgrade.extend_from_slice(&input[at..]);
                return GuardOutcome::Continue;
            }
            match self.step(input[at]) {
                GuardOutcome::Continue => at += 1,
                other @ GuardOutcome::BodyError(_) => return other,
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

    /// Whether the guard is holding post-`Upgrade` bytes pending the server's status line.
    #[must_use]
    pub fn is_awaiting_upgrade(&self) -> bool {
        self.state == State::AwaitingUpgradeDecision
    }

    fn step(&mut self, byte: u8) -> GuardOutcome {
        let state = std::mem::replace(&mut self.state, State::Passthrough);
        match state {
            State::Http2Preface(matched) => self.step_http2_preface(matched, byte),
            State::Method(buf) => self.step_method(buf, byte),
            State::Target => self.step_target(byte),
            State::Version => self.step_version(byte),
            State::Header(buf) => self.step_header(buf, byte),
            State::ChunkSize(buf) => self.step_chunk_size(buf, byte),
            State::ChunkEnd(pos) => self.step_chunk_end(pos, byte),
            State::Trailer(buf) => self.step_trailer(buf, byte),
            State::Body(_)
            | State::ChunkData(_)
            | State::AwaitingUpgradeDecision
            | State::Passthrough => {
                self.state = state;
                GuardOutcome::Continue
            }
        }
    }

    fn step_http2_preface(&mut self, matched: usize, byte: u8) -> GuardOutcome {
        if byte == HTTP2_PREFACE[matched] {
            let next = matched + 1;
            if next == HTTP2_PREFACE.len() {
                self.output.extend_from_slice(HTTP2_PREFACE);
                self.state = State::Passthrough;
            } else {
                self.state = State::Http2Preface(next);
            }
            return GuardOutcome::Continue;
        }
        self.state = State::Method(Vec::new());
        for &b in &HTTP2_PREFACE[..matched] {
            let outcome = self.step(b);
            if outcome != GuardOutcome::Continue {
                return outcome;
            }
        }
        self.step(byte)
    }

    fn step_method(&mut self, mut buf: Vec<u8>, byte: u8) -> GuardOutcome {
        self.output.push(byte);
        if byte == b' ' {
            self.state = State::Target;
        } else if byte == b'\n' {
            if buf.is_empty() || buf == b"\r" {
                // RFC 9112 section 2.2: ignore leading empty lines before the request-line.
                self.state = State::Method(Vec::new());
            } else {
                self.framing = Framing::default();
                self.state = State::Header(Vec::new());
            }
        } else {
            if buf.len() < 16 {
                buf.push(byte);
            }
            self.state = State::Method(buf);
        }
        GuardOutcome::Continue
    }

    fn step_target(&mut self, byte: u8) -> GuardOutcome {
        if byte == b'#' {
            // Replace raw `#` with NUL so hyper rejects the request-target with 400
            // Bad Request cleanly (even on pipelined or keep-alive connections).
            self.output.push(0);
            self.state = State::Passthrough;
            return GuardOutcome::Continue;
        }
        self.output.push(byte);
        if byte == b' ' {
            self.state = State::Version;
        } else if byte == b'\n' {
            self.framing = Framing::default();
            self.state = State::Header(Vec::new());
        } else {
            self.state = State::Target;
        }
        GuardOutcome::Continue
    }

    fn step_version(&mut self, byte: u8) -> GuardOutcome {
        self.output.push(byte);
        if byte == b'\n' {
            self.framing = Framing::default();
            self.state = State::Header(Vec::new());
        } else {
            self.state = State::Version;
        }
        GuardOutcome::Continue
    }

    fn step_header(&mut self, mut buf: Vec<u8>, byte: u8) -> GuardOutcome {
        self.framing.header_bytes = self.framing.header_bytes.saturating_add(1);
        if self.framing.header_bytes > MAX_HEADER_BLOCK_BYTES || buf.len() >= MAX_LINE_BYTES {
            self.output
                .extend_from_slice(b"Transfer-Encoding: invalid\r\n\r\n");
            self.state = State::Passthrough;
            return GuardOutcome::Continue;
        }
        if byte == b'\n' {
            return self.finish_header_line(&buf);
        }
        buf.push(byte);
        self.state = State::Header(buf);
        GuardOutcome::Continue
    }

    fn step_chunk_size(&mut self, mut buf: Vec<u8>, byte: u8) -> GuardOutcome {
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

    fn step_chunk_end(&mut self, pos: u8, byte: u8) -> GuardOutcome {
        if pos == 0 {
            if byte != b'\r' {
                return GuardOutcome::BodyError("expected CR after chunk data");
            }
            self.output.push(byte);
            self.state = State::ChunkEnd(1);
            return GuardOutcome::Continue;
        }
        if byte != b'\n' {
            return GuardOutcome::BodyError("expected LF after chunk data");
        }
        self.output.push(byte);
        self.state = State::ChunkSize(Vec::new());
        GuardOutcome::Continue
    }

    fn step_trailer(&mut self, mut buf: Vec<u8>, byte: u8) -> GuardOutcome {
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

    fn finish_header_line(&mut self, raw: &[u8]) -> GuardOutcome {
        let stripped = raw.strip_suffix(b"\r").unwrap_or(raw);
        if stripped.is_empty() {
            return self.finish_header_block(raw);
        }

        if let Some(colon) = stripped.iter().position(|&b| b == b':') {
            let name = &stripped[..colon];
            let value = &stripped[colon + 1..];
            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                self.framing.saw_te = true;
                if let Ok(text) = std::str::from_utf8(value) {
                    for part in text.split(',') {
                        let trimmed = part.trim_matches(|c| c == ' ' || c == '\t');
                        if !trimmed.is_empty() {
                            if self.framing.te_codings.len() >= MAX_TE_CODINGS {
                                self.output
                                    .extend_from_slice(b"Transfer-Encoding: invalid\r\n\r\n");
                                self.state = State::Passthrough;
                                return GuardOutcome::Continue;
                            }
                            self.framing.te_codings.push(trimmed.to_ascii_lowercase());
                        }
                    }
                } else {
                    if self.framing.te_codings.len() >= MAX_TE_CODINGS {
                        self.output
                            .extend_from_slice(b"Transfer-Encoding: invalid\r\n\r\n");
                        self.state = State::Passthrough;
                        return GuardOutcome::Continue;
                    }
                    self.framing.te_codings.push("\u{FFFD}".to_owned());
                }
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
                        (Some(existing), Some(len)) if existing == len => {}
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

    fn finish_header_block(&mut self, raw_end: &[u8]) -> GuardOutcome {
        if self.framing.saw_te {
            let codings = &self.framing.te_codings;
            let single_chunked = codings.len() == 1 && codings[0] == "chunked";
            let has_cl_conflict =
                self.framing.length.is_some() || self.framing.ambiguous_length;

            // Accept only a single effective `chunked` coding (after ignoring empty list
            // elements per RFC 9110 section 5.6.1). Empty lists, repeated `chunked`, unknown
            // codings (e.g. `gzip, chunked`), non-chunked final codings, and TE+CL conflicts are
            // rewritten to `Transfer-Encoding: invalid` so hyper rejects with 400 in response
            // order and closes the connection.
            if !single_chunked || has_cl_conflict {
                self.output
                    .extend_from_slice(b"Transfer-Encoding: invalid\r\n");
                self.output.extend_from_slice(raw_end);
                self.output.push(b'\n');
                self.state = State::Passthrough;
                return GuardOutcome::Continue;
            }

            self.output
                .extend_from_slice(b"Transfer-Encoding: chunked\r\n");
            self.output.extend_from_slice(raw_end);
            self.output.push(b'\n');
            self.state = State::ChunkSize(Vec::new());
            return GuardOutcome::Continue;
        }

        self.output.extend_from_slice(raw_end);
        self.output.push(b'\n');
        if self.framing.ambiguous_length {
            self.state = State::Passthrough;
            return GuardOutcome::Continue;
        }
        self.state = match self.framing.length {
            None | Some(0) if self.framing.upgrade => State::AwaitingUpgradeDecision,
            None | Some(0) => State::Method(Vec::new()),
            Some(len) => State::Body(len),
        };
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
        while i < line.len() && is_bws(line[i]) {
            i += 1;
        }
        if i >= line.len() || line[i] != b';' {
            return None;
        }
        i += 1;
        while i < line.len() && is_bws(line[i]) {
            i += 1;
        }
        let name_start = i;
        while i < line.len() && is_tchar(line[i]) {
            i += 1;
        }
        if i == name_start {
            return None;
        }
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
                let val_start = i;
                while i < line.len() && is_tchar(line[i]) {
                    i += 1;
                }
                if i == val_start {
                    return None;
                }
            }
        } else {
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
    rejected_eof: bool,
    read_waker: Option<Waker>,
    /// Prefix of the current outbound response status line, used to detect confirmed `101`.
    response_prefix: Vec<u8>,
    at_response_start: bool,
    wrote_in_current_response: bool,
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
            rejected_eof: false,
            read_waker: None,
            response_prefix: Vec::new(),
            at_response_start: true,
            wrote_in_current_response: false,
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

        if this.rejected_eof {
            return Poll::Ready(Ok(()));
        }

        let mut iters = 0;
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
            if this.guard.is_awaiting_upgrade() {
                this.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if iters >= MAX_READ_ITERS_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            iters += 1;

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
                        }
                        GuardOutcome::BodyError(reason) => {
                            let out = this.guard.take_output();
                            if out.is_empty() {
                                this.rejected_eof = true;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    reason,
                                )));
                            }
                            this.pending_read.extend_from_slice(&out);
                            this.deferred_body_error = Some(reason);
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
        let this = &mut *self;
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = poll {
            if n > 0 {
                this.wrote_in_current_response = true;
            }
            if this.at_response_start && n > 0 && !this.guard.is_passthrough() {
                let need = 12usize.saturating_sub(this.response_prefix.len());
                let take = need.min(n);
                this.response_prefix.extend_from_slice(&buf[..take]);
                if this.response_prefix.len() >= 12 {
                    let is_101 = this.response_prefix.starts_with(b"HTTP/1.1 101")
                        || this.response_prefix.starts_with(b"HTTP/1.0 101");
                    let is_100 = this.response_prefix.starts_with(b"HTTP/1.1 100")
                        || this.response_prefix.starts_with(b"HTTP/1.0 100");
                    if is_101 {
                        this.guard.confirm_upgrade();
                        let out = this.guard.take_output();
                        if !out.is_empty() {
                            this.pending_read.extend_from_slice(&out);
                        }
                        if let Some(waker) = this.read_waker.take() {
                            waker.wake();
                        }
                    } else if !is_100 && this.guard.is_awaiting_upgrade() {
                        match this.guard.decline_upgrade() {
                            GuardOutcome::Continue => {
                                let out = this.guard.take_output();
                                if !out.is_empty() {
                                    this.pending_read.extend_from_slice(&out);
                                }
                            }
                            GuardOutcome::BodyError(reason) => {
                                let out = this.guard.take_output();
                                if !out.is_empty() {
                                    this.pending_read.extend_from_slice(&out);
                                }
                                this.deferred_body_error = Some(reason);
                            }
                        }
                        if let Some(waker) = this.read_waker.take() {
                            waker.wake();
                        }
                    }
                    this.at_response_start = false;
                }
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let poll = Pin::new(&mut this.inner).poll_flush(cx);
        if let Poll::Ready(Ok(())) = poll {
            if this.wrote_in_current_response {
                this.wrote_in_current_response = false;
                this.response_prefix.clear();
                this.at_response_start = true;
            }
        }
        poll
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

        let (outcome, out) = run_guard(&[b"\r\nGET /a#b HTTP/1.1\r\nHost: localhost\r\n\r\n"]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert!(out.starts_with(b"\r\nGET /a\x00b HTTP/1.1\r\n"));

        let (outcome, out) = run_guard(&[b"GET /a%23b HTTP/1.1\r\nHost: localhost\r\n\r\n"]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert_eq!(out, b"GET /a%23b HTTP/1.1\r\nHost: localhost\r\n\r\n");
    }

    #[test]
    fn transfer_encoding_lists_follow_rfc9112() {
        let (outcome, out) = run_guard(&[
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked,\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert_eq!(
            out,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        );

        let (outcome, out) = run_guard(&[
            b"POST /x HTTP/1.1\r\nTransfer-Encoding:\r\nTransfer-Encoding: , chunked,\r\n\r\n0\r\n\r\n",
        ]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert_eq!(
            out,
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        );

        for bad_te in [
            b"Transfer-Encoding: chunked, chunked\r\n".as_slice(),
            b"Transfer-Encoding: gzip, chunked\r\n",
            b"Transfer-Encoding: gzip\r\n",
            b"Transfer-Encoding: chunked, gzip\r\n",
            b"Transfer-Encoding: chunked\r\nContent-Length: 3\r\n",
            b"Transfer-Encoding: \r\n",
        ] {
            let mut req = b"POST /x HTTP/1.1\r\n".to_vec();
            req.extend_from_slice(bad_te);
            req.extend_from_slice(b"\r\n0\r\n\r\n");
            let (outcome, out) = run_guard(&[&req]);
            assert_eq!(outcome, GuardOutcome::Continue, "{bad_te:?}");
            assert!(
                String::from_utf8_lossy(&out).contains("Transfer-Encoding: invalid\r\n"),
                "{bad_te:?} -> {}",
                String::from_utf8_lossy(&out)
            );
        }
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
    fn upgrade_holds_following_bytes_until_101_or_decline() {
        // 1. Confirmed 101 preserves raw `#` and arbitrary frame bytes untouched.
        let mut guard = Http1FramingGuard::new();
        let req = b"GET /.ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\r\nGET /a#b\r\n";
        assert_eq!(guard.feed(req), GuardOutcome::Continue);
        assert_eq!(
            guard.take_output(),
            b"GET /.ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\r\n"
        );
        assert!(guard.is_awaiting_upgrade());
        guard.confirm_upgrade();
        assert_eq!(guard.take_output(), b"GET /a#b\r\n");

        // 2. Declined upgrade replays held bytes through HTTP/1.1 guard.
        let mut guard = Http1FramingGuard::new();
        let req = b"GET /ok HTTP/1.1\r\nHost: localhost\r\nUpgrade: arbitrary\r\n\r\nGET /a#b HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(guard.feed(req), GuardOutcome::Continue);
        let _ = guard.take_output();
        assert!(guard.is_awaiting_upgrade());
        assert_eq!(guard.decline_upgrade(), GuardOutcome::Continue);
        assert!(
            String::from_utf8_lossy(&guard.take_output()).contains("GET /a\x00b HTTP/1.1")
        );
    }

    #[test]
    fn exact_http2_preface_passes_while_pri_http1_remains_guarded() {
        let (outcome, out) = run_guard(&[b"PRI * HTTP/", b"2.0\r\n\r\nSM\r\n\r\n", b"\x00#"]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert_eq!(out, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00#");

        let (outcome, out) = run_guard(&[
            b"PRI / HTTP/1.1\r\nHost: localhost\r\n\r\nGET /a#b HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ]);
        assert_eq!(outcome, GuardOutcome::Continue);
        assert!(String::from_utf8_lossy(&out).contains("GET /a\x00b HTTP/1.1"));
    }
}
