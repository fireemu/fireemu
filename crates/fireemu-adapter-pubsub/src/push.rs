//! Bounded loopback push delivery for Pub/Sub subscriptions.
//!
//! The official emulator accepts push configuration and sends ordinary HTTP POST requests. The
//! local emulator keeps the same acknowledgement boundary while restricting endpoints to the
//! loopback interface so a test fixture cannot turn a local publish into an arbitrary outbound
//! request.

use base64::Engine as _;
use std::fmt::Write as _;
use std::time::Duration;

use fireemu_core_pubsub::{ReceivedMessage, SubscriptionName};
use fireemu_core_types::time::LogicalDuration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::lookup_host;

const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_INFORMATIONAL_RESPONSES: usize = 8;

/// Which completed HTTP status codes count as a push acknowledgment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushAckPolicy {
    /// Official emulator compatibility: any 2xx response acknowledges.
    Any2xx,
    /// Documented Cloud Pub/Sub push contract: only 102, 200, 201, 202 and 204 acknowledge.
    StrictDocumented,
}

impl PushAckPolicy {
    pub(crate) fn is_ack(self, status: u16) -> bool {
        match self {
            Self::Any2xx => (200..300).contains(&status),
            Self::StrictDocumented => matches!(status, 102 | 200 | 201 | 202 | 204),
        }
    }
}

/// Failure classification for a single push delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PushDeliveryError {
    /// The endpoint completed a valid HTTP response whose status is not an acknowledgment.
    NegativeAck { status: u16 },
    /// The delivery did not complete a valid HTTP response (lookup, connect, timeout, framing, size).
    Transport(String),
}

/// Shortest wait the push backoff imposes on a subscription after one failed push attempt.
///
/// Push delivery carries a subscription-level backoff of its own, separate from the per-message
/// retry policy: the service slows a subscription down while its endpoint keeps failing, and it
/// cannot be turned off. The documented bounds are 100 ms to 60 s
/// (<https://docs.cloud.google.com/pubsub/docs/push>).
pub(crate) const PUSH_BACKOFF_MINIMUM_MILLIS: i64 = 100;
/// Longest wait the push backoff imposes, the documented ceiling of the production backoff.
pub(crate) const PUSH_BACKOFF_MAXIMUM_MILLIS: i64 = 60_000;
/// Doubling steps beyond which the wait is already clamped to the maximum. It only keeps the
/// shift below the width of the type; the `min` decides the result.
const MAX_BACKOFF_DOUBLINGS: u32 = 20;

/// The wait a subscription owes after `consecutive_failures` failed push attempts in a row.
///
/// The progression doubles from [`PUSH_BACKOFF_MINIMUM_MILLIS`] and clamps at
/// [`PUSH_BACKOFF_MAXIMUM_MILLIS`]. The documentation states those two bounds but not the curve
/// between them, so exponential growth is this emulator's choice and is recorded as unobserved
/// in the capability notes. A subscription with no failure owes nothing.
pub(crate) fn push_backoff_after(consecutive_failures: u32) -> LogicalDuration {
    if consecutive_failures == 0 {
        return LogicalDuration::ZERO;
    }
    let doublings = (consecutive_failures - 1).min(MAX_BACKOFF_DOUBLINGS);
    let millis = PUSH_BACKOFF_MINIMUM_MILLIS
        .saturating_mul(1_i64 << doublings)
        .min(PUSH_BACKOFF_MAXIMUM_MILLIS);
    LogicalDuration::from_millis(millis)
}

#[derive(Debug, Clone)]
struct Endpoint {
    host: String,
    port: u16,
    authority: String,
    path: String,
}

fn parse_endpoint(value: &str) -> Result<Endpoint, String> {
    let rest = value
        .strip_prefix("http://")
        .ok_or_else(|| "push endpoint must use http://".to_owned())?;
    if rest.is_empty()
        || rest
            .bytes()
            .any(|byte| matches!(byte, b'\r' | b'\n' | b' ' | b'\t'))
    {
        return Err("push endpoint is malformed".to_owned());
    }
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, String::from("/")), |(host, path)| {
            (host, format!("/{path}"))
        });
    if authority.is_empty() || authority.contains('@') || path.contains('#') {
        return Err("push endpoint is malformed".to_owned());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| "push endpoint has an invalid IPv6 host".to_owned())?;
        let host = &bracketed[..end];
        let suffix = &bracketed[end + 1..];
        let port = if suffix.is_empty() {
            80
        } else {
            suffix
                .strip_prefix(':')
                .ok_or_else(|| "push endpoint has an invalid port".to_owned())?
                .parse::<u16>()
                .map_err(|_| "push endpoint has an invalid port".to_owned())?
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err("IPv6 push endpoints must use brackets".to_owned());
        }
        (
            host,
            port.parse::<u16>()
                .map_err(|_| "push endpoint has an invalid port".to_owned())?,
        )
    } else {
        (authority, 80)
    };
    if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return Err("push endpoint must resolve to loopback".to_owned());
    }
    Ok(Endpoint {
        host: host.to_owned(),
        port,
        authority: authority.to_owned(),
        path,
    })
}

pub(crate) fn validate_endpoint(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    parse_endpoint(value).map(|_| ())
}

/// Delivers one message to a push endpoint within `timeout`. `report_delivery_attempt` carries
/// the attempt count in the payload, which the service does only for a subscription with a
/// dead-letter policy.
pub(crate) async fn deliver(
    endpoint: &str,
    subscription: &SubscriptionName,
    received: &ReceivedMessage,
    report_delivery_attempt: bool,
    timeout: Duration,
    ack_policy: PushAckPolicy,
) -> Result<(), PushDeliveryError> {
    deliver_with_timeout(
        endpoint,
        subscription,
        received,
        report_delivery_attempt,
        timeout,
        ack_policy,
    )
    .await
}

async fn deliver_with_timeout(
    endpoint: &str,
    subscription: &SubscriptionName,
    received: &ReceivedMessage,
    report_delivery_attempt: bool,
    timeout: Duration,
    ack_policy: PushAckPolicy,
) -> Result<(), PushDeliveryError> {
    let endpoint = parse_endpoint(endpoint).map_err(PushDeliveryError::Transport)?;
    let body = push_body(subscription, received, report_delivery_attempt);
    tokio::time::timeout(timeout, deliver_async(&endpoint, &body, ack_policy))
        .await
        .map_err(|_| PushDeliveryError::Transport("push endpoint deadline exceeded".to_owned()))?
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_status_line(line: &[u8]) -> Result<u16, String> {
    let line = std::str::from_utf8(line)
        .map_err(|_| "push endpoint returned a non-UTF-8 status line".to_owned())?;
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| "push endpoint returned an invalid HTTP status line".to_owned())?;
    let bytes = rest.as_bytes();
    if bytes.len() < 3
        || !bytes[..3].iter().all(u8::is_ascii_digit)
        || (bytes.len() > 3 && bytes[3] != b' ')
    {
        return Err("push endpoint returned an invalid status".to_owned());
    }
    rest[..3]
        .parse::<u16>()
        .map_err(|_| "push endpoint returned an invalid status".to_owned())
}

#[cfg(test)]
fn parse_response_status(response: &[u8]) -> Result<u16, String> {
    let mut remaining = response;
    for _ in 0..=MAX_INFORMATIONAL_RESPONSES {
        let header_end = find_header_end(remaining)
            .ok_or_else(|| "push endpoint returned an incomplete HTTP response".to_owned())?;
        let header_block = &remaining[..header_end];
        let line_end = header_block
            .windows(2)
            .position(|window| window == b"\r\n")
            .unwrap_or(header_block.len());
        let status = parse_status_line(&header_block[..line_end])?;
        if !(100..200).contains(&status) {
            return Ok(status);
        }
        let next = &remaining[header_end + 4..];
        if next.is_empty() {
            if status == 102 {
                return Ok(102);
            }
            return Err("push endpoint closed after an informational response".to_owned());
        }
        remaining = next;
    }
    Err("push endpoint sent too many informational responses".to_owned())
}

fn trim_ascii_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t'))
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

fn parse_content_length_and_chunked(headers: &[u8]) -> Result<(Option<usize>, bool), String> {
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    // Split on CRLF at the byte level so unrelated headers containing obs-text (RFC 9110)
    // bytes such as 0xE9 do not reject an otherwise valid HTTP response.
    let mut rest = headers;
    let mut first = true;
    while !rest.is_empty() {
        let (line, next) = match rest.windows(2).position(|w| w == b"\r\n") {
            Some(pos) => (&rest[..pos], &rest[pos + 2..]),
            None => (rest, &[][..]),
        };
        rest = next;
        if first {
            first = false;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err("push endpoint returned a malformed HTTP header".to_owned());
        };
        let name = trim_ascii_ows(&line[..colon]);
        let value = trim_ascii_ows(&line[colon + 1..]);
        if name.eq_ignore_ascii_case(b"content-length") {
            let text = std::str::from_utf8(value)
                .map_err(|_| "push endpoint returned an invalid Content-Length".to_owned())?;
            let parsed = text
                .parse::<usize>()
                .map_err(|_| "push endpoint returned an invalid Content-Length".to_owned())?;
            if let Some(existing) = content_length {
                if existing != parsed {
                    return Err(
                        "push endpoint returned conflicting Content-Length headers".to_owned()
                    );
                }
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            let text = std::str::from_utf8(value)
                .map_err(|_| "push endpoint returned an invalid Transfer-Encoding".to_owned())?;
            if text
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        }
    }
    Ok((content_length, chunked))
}

async fn read_more(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
    total_read: &mut usize,
) -> Result<usize, PushDeliveryError> {
    let mut chunk = [0_u8; 4096];
    let n = stream.read(&mut chunk).await.map_err(|error| {
        PushDeliveryError::Transport(format!("push endpoint read failed: {error}"))
    })?;
    if n == 0 {
        return Ok(0);
    }
    *total_read = total_read.saturating_add(n);
    if *total_read > MAX_RESPONSE_BYTES {
        return Err(PushDeliveryError::Transport(
            "push endpoint response is too large".to_owned(),
        ));
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(n)
}

async fn read_chunked_body(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
    total_read: &mut usize,
) -> Result<(), PushDeliveryError> {
    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if read_more(stream, buf, total_read).await? == 0 {
                return Err(PushDeliveryError::Transport(
                    "push endpoint closed before completing chunked response".to_owned(),
                ));
            }
        };
        let size_line = std::str::from_utf8(&buf[..line_end]).map_err(|_| {
            PushDeliveryError::Transport("push endpoint returned invalid chunk size".to_owned())
        })?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex, 16).map_err(|_| {
            PushDeliveryError::Transport("push endpoint returned invalid chunk size".to_owned())
        })?;
        buf.drain(..line_end + 2);
        if chunk_size == 0 {
            // Consume optional trailers until the terminating CRLF.
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    return Ok(());
                }
                if let Some(pos) = find_header_end(buf) {
                    buf.drain(..pos + 4);
                    return Ok(());
                }
                if read_more(stream, buf, total_read).await? == 0 {
                    return Err(PushDeliveryError::Transport(
                        "push endpoint closed before terminating chunked response".to_owned(),
                    ));
                }
            }
        }
        let needed = chunk_size.checked_add(2).ok_or_else(|| {
            PushDeliveryError::Transport("push endpoint response is too large".to_owned())
        })?;
        while buf.len() < needed {
            if read_more(stream, buf, total_read).await? == 0 {
                return Err(PushDeliveryError::Transport(
                    "push endpoint closed before completing chunked response".to_owned(),
                ));
            }
        }
        if &buf[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err(PushDeliveryError::Transport(
                "push endpoint returned malformed chunk framing".to_owned(),
            ));
        }
        buf.drain(..needed);
    }
}

async fn read_http_response_status(
    stream: &mut tokio::net::TcpStream,
) -> Result<u16, PushDeliveryError> {
    let mut buf = Vec::new();
    let mut total_read = 0usize;
    for _ in 0..=MAX_INFORMATIONAL_RESPONSES {
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            if read_more(stream, &mut buf, &mut total_read).await? == 0 {
                return Err(PushDeliveryError::Transport(
                    "push endpoint returned an incomplete HTTP response".to_owned(),
                ));
            }
        };
        let header_block = buf[..header_end].to_vec();
        let line_end = header_block
            .windows(2)
            .position(|window| window == b"\r\n")
            .unwrap_or(header_block.len());
        let status =
            parse_status_line(&header_block[..line_end]).map_err(PushDeliveryError::Transport)?;
        buf.drain(..header_end + 4);

        if (100..200).contains(&status) {
            if buf.is_empty() && read_more(stream, &mut buf, &mut total_read).await? == 0 {
                if status == 102 {
                    return Ok(102);
                }
                return Err(PushDeliveryError::Transport(
                    "push endpoint closed after an informational response".to_owned(),
                ));
            }
            continue;
        }

        let (content_length, chunked) = parse_content_length_and_chunked(&header_block)
            .map_err(PushDeliveryError::Transport)?;

        // 204 and 304 responses carry no body per RFC 9112; complete immediately without waiting
        // for the peer to close the socket.
        if matches!(status, 204 | 304) {
            return Ok(status);
        }
        if chunked {
            read_chunked_body(stream, &mut buf, &mut total_read).await?;
            return Ok(status);
        }
        if let Some(expected_len) = content_length {
            if expected_len > MAX_RESPONSE_BYTES {
                return Err(PushDeliveryError::Transport(
                    "push endpoint response is too large".to_owned(),
                ));
            }
            let mut body_read = buf.len();
            buf.clear();
            while body_read < expected_len {
                let n = read_more(stream, &mut buf, &mut total_read).await?;
                if n == 0 {
                    return Err(PushDeliveryError::Transport(
                        "push endpoint closed before completing response body".to_owned(),
                    ));
                }
                body_read = body_read.saturating_add(n);
                buf.clear();
            }
            return Ok(status);
        }
        // Close-delimited response (no Content-Length or Transfer-Encoding: chunked).
        buf.clear();
        while read_more(stream, &mut buf, &mut total_read).await? > 0 {
            buf.clear();
        }
        return Ok(status);
    }
    Err(PushDeliveryError::Transport(
        "push endpoint sent too many informational responses".to_owned(),
    ))
}

async fn deliver_async(
    endpoint: &Endpoint,
    body: &str,
    ack_policy: PushAckPolicy,
) -> Result<(), PushDeliveryError> {
    let address = lookup_host((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|error| {
            PushDeliveryError::Transport(format!("push endpoint lookup failed: {error}"))
        })?
        .find(|address| address.ip().is_loopback())
        .ok_or_else(|| {
            PushDeliveryError::Transport("push endpoint has no loopback address".to_owned())
        })?;
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .map_err(|error| {
            PushDeliveryError::Transport(format!("push endpoint connection failed: {error}"))
        })?;
    // Keep small messages in one write. A large already formatted JSON payload can be sent from
    // its original buffer without allocating another copy of the complete HTTP request.
    let inline_body = body.len() < 64 * 1024;
    let inline_bytes = if inline_body { body.len() } else { 0 };
    let mut request =
        String::with_capacity(endpoint.path.len() + endpoint.authority.len() + 128 + inline_bytes);
    let _ = write!(
        request,
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.path,
        endpoint.authority,
        body.len(),
    );
    if inline_body {
        request.push_str(body);
    }
    let write = async {
        stream.write_all(request.as_bytes()).await?;
        if !inline_body {
            stream.write_all(body.as_bytes()).await?;
        }
        Ok::<(), std::io::Error>(())
    };
    write.await.map_err(|error| {
        PushDeliveryError::Transport(format!("push endpoint write failed: {error}"))
    })?;
    stream.flush().await.map_err(|error| {
        PushDeliveryError::Transport(format!("push endpoint write failed: {error}"))
    })?;
    let status = read_http_response_status(&mut stream).await?;
    if ack_policy.is_ack(status) {
        Ok(())
    } else {
        Err(PushDeliveryError::NegativeAck { status })
    }
}

fn push_body(
    subscription: &SubscriptionName,
    received: &ReceivedMessage,
    report_delivery_attempt: bool,
) -> String {
    let stored = &received.message;
    let mut attributes = String::from("{");
    for (index, (key, value)) in stored.message.attributes.iter().enumerate() {
        if index > 0 {
            attributes.push(',');
        }
        attributes.push('"');
        json_escape_into(&mut attributes, key);
        attributes.push_str("\":\"");
        json_escape_into(&mut attributes, value);
        attributes.push('"');
    }
    attributes.push('}');
    let publish_time = stored
        .publish_time
        .to_rfc3339()
        .unwrap_or_else(|_| stored.publish_time.to_string());
    let ordering_key = if stored.message.ordering_key.is_empty() {
        String::new()
    } else {
        format!(
            ",\"orderingKey\":\"{}\"",
            json_escape(&stored.message.ordering_key)
        )
    };
    let delivery_attempt = if report_delivery_attempt {
        format!(",\"deliveryAttempt\":{}", received.delivery_attempt)
    } else {
        String::new()
    };
    let message_id = json_escape(&stored.message_id);
    let publish_time = json_escape(&publish_time);
    let subscription = json_escape(&subscription.to_full());
    let mut body = String::with_capacity(
        stored.message.data.len().div_ceil(3) * 4
            + message_id.len()
            + publish_time.len()
            + attributes.len()
            + ordering_key.len()
            + subscription.len()
            + delivery_attempt.len()
            + 128,
    );
    body.push_str("{\"message\":{\"data\":\"");
    base64::engine::general_purpose::STANDARD.encode_string(&stored.message.data, &mut body);
    let _ = write!(
        body,
        "\",\"messageId\":\"{message_id}\",\"publishTime\":\"{publish_time}\",\"attributes\":{attributes}{ordering_key}}},\"subscription\":\"{subscription}\"{delivery_attempt}}}",
    );
    body
}

fn json_escape(value: &str) -> String {
    let mut output = String::new();
    json_escape_into(&mut output, value);
    output
}

fn json_escape_into(output: &mut String, value: &str) {
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_control() => {
                let _ = write!(output, "\\u{:04x}", character as u32);
            }
            character => output.push(character),
        }
    }
}

#[cfg(test)]
fn base64(bytes: &[u8]) -> String {
    fireemu_core_types::hash::base64_standard(bytes)
}

#[cfg(test)]
mod tests {
    use super::{
        base64, deliver_with_timeout, parse_endpoint, parse_response_status, push_body,
        PushAckPolicy, PushDeliveryError,
    };
    use fireemu_core_pubsub::{PubsubMessage, ReceivedMessage, StoredMessage, SubscriptionName};
    use fireemu_core_types::time::LogicalInstant;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    fn received() -> ReceivedMessage {
        ReceivedMessage {
            ack_id: "ack".to_owned(),
            message: Arc::new(StoredMessage {
                message_id: "7".to_owned(),
                publish_time: LogicalInstant::from_unix_seconds(1_700_000_000),
                message: PubsubMessage {
                    data: b"hello".to_vec(),
                    ..Default::default()
                },
            }),
            delivery_attempt: 1,
        }
    }

    #[tokio::test]
    async fn slow_bytewise_response_is_stopped_by_the_absolute_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_write_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let mut request = [0_u8; 4096];
            let mut received = Vec::new();
            while !received.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut request).unwrap();
                if count == 0 {
                    return;
                }
                received.extend_from_slice(&request[..count]);
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline {
                if stream.write_all(b"x").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        let subscription = SubscriptionName::new("demo-app", "push").unwrap();
        let endpoint = format!("http://{address}/push");
        let started = Instant::now();
        let outcome = deliver_with_timeout(
            &endpoint,
            &subscription,
            &received(),
            false,
            Duration::from_millis(250),
            PushAckPolicy::StrictDocumented,
        )
        .await;
        assert!(matches!(outcome, Err(PushDeliveryError::Transport(_))));
        assert!(started.elapsed() < Duration::from_secs(1));
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn oversized_response_is_rejected_without_retaining_the_response_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request);
            let payload = vec![b'x'; super::MAX_RESPONSE_BYTES + 1];
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&payload);
        });
        let subscription = SubscriptionName::new("demo-app", "push").unwrap();
        let endpoint = format!("http://{address}/push");
        let error = deliver_with_timeout(
            &endpoint,
            &subscription,
            &received(),
            false,
            Duration::from_secs(1),
            PushAckPolicy::StrictDocumented,
        )
        .await
        .expect_err("an oversized response must be refused");
        let PushDeliveryError::Transport(message) = error else {
            panic!("expected transport error, got {error:?}");
        };
        assert!(message.contains("too large"));
        assert!(!message.contains('x'));
        worker.join().unwrap();
    }

    #[test]
    fn endpoint_validation_is_loopback_only_and_does_not_follow_redirects() {
        assert!(parse_endpoint("http://127.0.0.1:8080/push").is_ok());
        assert!(parse_endpoint("http://localhost/push").is_ok());
        assert!(parse_endpoint("https://127.0.0.1:8080/push").is_err());
        assert!(parse_endpoint("http://169.254.169.254/latest").is_err());
        assert!(parse_endpoint("http://127.0.0.1:8080/a#redirect").is_err());
        assert!(parse_endpoint("http://[::1]garbage/push").is_err());
    }

    #[test]
    fn push_body_uses_pubsub_base64_and_subscription_shape() {
        let subscription = SubscriptionName::new("demo-app", "push").unwrap();
        let body = push_body(&subscription, &received(), false);
        assert!(body.contains("\"data\":\"aGVsbG8=\""));
        assert!(body.contains("projects/demo-app/subscriptions/push"));
        assert!(
            !body.contains("deliveryAttempt"),
            "without a dead-letter policy the payload reports no attempt: {body}"
        );
        assert_eq!(base64(b""), "");
    }

    #[tokio::test]
    async fn large_push_request_keeps_exact_headers_and_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let subscription = SubscriptionName::new("demo-app", "push").unwrap();
        let mut received = received();
        Arc::make_mut(&mut received.message)
            .message
            .data
            .resize(65_537, 0xab);
        let expected_body = format!(
            r#"{{"message":{{"data":"{}","messageId":"7","publishTime":"2023-11-14T22:13:20Z","attributes":{{}}}},"subscription":"projects/demo-app/subscriptions/push","deliveryAttempt":1}}"#,
            base64(&received.message.message.data)
        );
        let expected = format!(
            "POST /large HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{expected_body}",
            expected_body.len()
        );
        let worker = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(2), async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; expected.len()];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request, expected.as_bytes());
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            })
            .await
            .unwrap();
        });
        let answer = deliver_with_timeout(
            &format!("http://{address}/large"),
            &subscription,
            &received,
            true,
            Duration::from_secs(3),
            PushAckPolicy::StrictDocumented,
        )
        .await;
        worker.await.unwrap();
        assert!(answer.is_ok(), "{answer:?}");
    }

    #[test]
    fn push_body_reports_the_delivery_attempt_for_a_dead_letter_subscription() {
        let subscription = SubscriptionName::new("demo-app", "push").unwrap();
        let mut received = received();
        received.delivery_attempt = 4;
        let body = push_body(&subscription, &received, true);
        assert!(body.contains("\"deliveryAttempt\":4"), "{body}");
        assert!(body.ends_with('}'), "{body}");
    }

    #[test]
    fn ack_policy_matches_strict_documented_and_emulator_sets() {
        for status in [102, 200, 201, 202, 204] {
            assert!(
                PushAckPolicy::StrictDocumented.is_ack(status),
                "strict must ack HTTP {status}"
            );
        }
        for status in [
            100, 103, 203, 205, 206, 207, 208, 226, 301, 400, 404, 429, 500, 503,
        ] {
            assert!(
                !PushAckPolicy::StrictDocumented.is_ack(status),
                "strict must nack HTTP {status}"
            );
        }
        assert!(PushAckPolicy::Any2xx.is_ack(207));
        assert!(!PushAckPolicy::Any2xx.is_ack(102));
        assert!(!PushAckPolicy::Any2xx.is_ack(503));
    }

    #[test]
    fn response_status_parser_handles_informational_framing_and_errors() {
        assert_eq!(
            parse_response_status(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"),
            Ok(204)
        );
        assert_eq!(parse_response_status(b"HTTP/1.0 200 OK\r\n\r\n"), Ok(200));
        assert_eq!(
            parse_response_status(b"HTTP/1.1 102 Processing\r\n\r\n"),
            Ok(102)
        );
        assert_eq!(
            parse_response_status(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"),
            Ok(204)
        );
        assert_eq!(
            parse_response_status(
                b"HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\nHTTP/1.1 207 Multi-Status\r\n\r\n"
            ),
            Ok(207)
        );
        assert!(parse_response_status(b"HTTP/1.1 100 Continue\r\n\r\n").is_err());
        assert!(parse_response_status(b"HTTP/1.1 204 No Content\r\n").is_err());
        assert!(parse_response_status(b"GARBAGE 200 OK\r\n\r\n").is_err());
        assert!(parse_response_status(b"HTTP/1.1 2000 OK\r\n\r\n").is_err());
    }

    #[tokio::test]
    async fn deliver_distinguishes_negative_ack_from_transport_failure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let subscription = SubscriptionName::new("demo-app", "push").unwrap();
        let endpoint = format!("http://{address}/push");

        let server = tokio::spawn(async move {
            for response in [
                &b"HTTP/1.1 207 Multi-Status\r\nContent-Length: 0\r\n\r\n"[..],
                &b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"[..],
                &b"HTTP/1.1 102 Processing\r\n\r\n"[..],
                &b"HTTP/1.1 100 Continue\r\n\r\n"[..],
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0_u8; 4096];
                let _ = stream.read(&mut buf).await;
                stream.write_all(response).await.unwrap();
                let _ = stream.shutdown().await;
            }
        });

        let nack = deliver_with_timeout(
            &endpoint,
            &subscription,
            &received(),
            false,
            Duration::from_secs(2),
            PushAckPolicy::StrictDocumented,
        )
        .await;
        assert_eq!(nack, Err(PushDeliveryError::NegativeAck { status: 207 }));

        let ack_after_100 = deliver_with_timeout(
            &endpoint,
            &subscription,
            &received(),
            false,
            Duration::from_secs(2),
            PushAckPolicy::StrictDocumented,
        )
        .await;
        assert_eq!(ack_after_100, Ok(()));

        let ack_102 = deliver_with_timeout(
            &endpoint,
            &subscription,
            &received(),
            false,
            Duration::from_secs(2),
            PushAckPolicy::StrictDocumented,
        )
        .await;
        assert_eq!(ack_102, Ok(()));

        let truncated_100 = deliver_with_timeout(
            &endpoint,
            &subscription,
            &received(),
            false,
            Duration::from_secs(2),
            PushAckPolicy::StrictDocumented,
        )
        .await;
        assert!(matches!(
            truncated_100,
            Err(PushDeliveryError::Transport(_))
        ));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn deliver_enforces_http_body_framing_and_completes_204_without_waiting_for_close() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let subscription = SubscriptionName::new("demo-app", "push").unwrap();
        let endpoint = format!("http://{address}/framing");

        let server = tokio::spawn(async move {
            // 1. Truncated Content-Length body -> must fail as transport error.
            {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0_u8; 4096];
                let _ = stream.read(&mut buf).await;
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nx")
                    .await
                    .unwrap();
                let _ = stream.shutdown().await;
            }
            // 2. Unterminated chunked response -> must fail as transport error.
            {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0_u8; 4096];
                let _ = stream.read(&mut buf).await;
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n")
                    .await
                    .unwrap();
                let _ = stream.shutdown().await;
            }
            // 3. Complete chunked response -> must succeed without waiting for close.
            {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0_u8; 4096];
                let _ = stream.read(&mut buf).await;
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                    )
                    .await
                    .unwrap();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    drop(stream);
                });
            }
            // 4. Complete 204 response with non-UTF-8 obs-text auxiliary header and delayed close
            //    -> must ack immediately without waiting for close.
            {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0_u8; 4096];
                let _ = stream.read(&mut buf).await;
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nX-Note: caf\xe9\r\n\r\n")
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });

        let truncated_cl = deliver_with_timeout(
            &endpoint,
            &subscription,
            &received(),
            false,
            Duration::from_secs(2),
            PushAckPolicy::StrictDocumented,
        )
        .await;
        assert!(
            matches!(truncated_cl, Err(PushDeliveryError::Transport(_))),
            "truncated Content-Length must fail: {truncated_cl:?}"
        );

        let truncated_chunked = deliver_with_timeout(
            &endpoint,
            &subscription,
            &received(),
            false,
            Duration::from_secs(2),
            PushAckPolicy::StrictDocumented,
        )
        .await;
        assert!(
            matches!(truncated_chunked, Err(PushDeliveryError::Transport(_))),
            "unterminated chunked body must fail: {truncated_chunked:?}"
        );

        let complete_chunked = deliver_with_timeout(
            &endpoint,
            &subscription,
            &received(),
            false,
            Duration::from_millis(500),
            PushAckPolicy::StrictDocumented,
        )
        .await;
        assert_eq!(complete_chunked, Ok(()));

        let fast_204 = deliver_with_timeout(
            &endpoint,
            &subscription,
            &received(),
            false,
            Duration::from_millis(500),
            PushAckPolicy::StrictDocumented,
        )
        .await;
        assert_eq!(fast_204, Ok(()));

        server.abort();
    }
}

#[cfg(test)]
mod base64_compatibility_tests {
    use base64::Engine as _;

    proptest::proptest! {
        #[test]
        fn push_base64_matches_standard_engine(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..8192)) {
            proptest::prop_assert_eq!(super::base64(&bytes), base64::engine::general_purpose::STANDARD.encode(&bytes));
        }
    }

    #[test]
    fn push_base64_keeps_padding_and_standard_alphabet() {
        for len in 0..=128 {
            let bytes = vec![255; len];
            assert_eq!(
                super::base64(&bytes),
                base64::engine::general_purpose::STANDARD.encode(&bytes)
            );
        }
    }
}
