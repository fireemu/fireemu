//! The RFC 6455 server: a dedicated tokio accept loop on the logging port. No hyper upgrade is
//! needed; the handshake is a handful of headers and the frames are small.

use std::io::{self, IoSlice};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast::error::RecvError;

use crate::bus::LogBus;
use crate::wire::{
    close_frame, decode_client_frame, encode_frame, encode_text_frame, frame_header,
    handshake_response, parse_handshake, ClientFrame, FrameError, HandshakeError,
};

/// The largest handshake request head accepted, in bytes. A well-formed handshake is a few
/// hundred bytes; anything larger is refused rather than buffered.
const MAX_HANDSHAKE_BYTES: usize = 8 * 1024;

/// How long a peer may take to send its complete handshake head.
const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// The bounds a connection's handshake must stay inside. Both exist so one peer cannot hold a
/// task and a file descriptor open for free; neither is reachable by a well-formed client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeLimits {
    /// How long the peer may take to send the complete request head.
    pub read_timeout: Duration,
    /// The largest request head accepted, in bytes.
    pub max_head_bytes: usize,
}

impl Default for HandshakeLimits {
    fn default() -> Self {
        Self {
            read_timeout: HANDSHAKE_READ_TIMEOUT,
            max_head_bytes: MAX_HANDSHAKE_BYTES,
        }
    }
}

/// The largest client frame payload accepted, in bytes. Clients send only tiny control frames;
/// a larger frame closes the connection rather than allocating for it.
const MAX_CLIENT_PAYLOAD: usize = 1 << 20;

/// How much one socket read may append to a connection's inbound buffer. The buffer therefore
/// never holds more than one frame header, [`MAX_CLIENT_PAYLOAD`] and one chunk.
const READ_CHUNK_BYTES: usize = 8 * 1024;

/// The inbound buffer capacity kept between frames; a larger one, left by a large frame, is
/// released once the buffer is nearly empty again.
const RETAINED_INBOUND_BYTES: usize = 64 * 1024;

/// Serves the Logging emulator on `listener` until the task is dropped. Each accepted connection
/// is handled on its own task; a failing connection never affects the others or the daemon.
///
/// # Errors
///
/// Returns the `accept()` error that says the listener can no longer accept (see
/// [`fireemu_adapter_support::accept::accept_with_backoff`]); transient and resource errors
/// are retried.
pub async fn serve_logging(listener: TcpListener, bus: LogBus) -> io::Result<()> {
    serve_logging_with_limits(listener, bus, HandshakeLimits::default()).await
}

/// [`serve_logging`] with explicit handshake bounds. Tests use it to exercise the deadline and
/// the header-size cap without waiting for the production values.
pub async fn serve_logging_with_limits(
    listener: TcpListener,
    bus: LogBus,
    limits: HandshakeLimits,
) -> io::Result<()> {
    serve_accepting(|| listener.accept(), bus, limits).await
}

/// The accept loop over any source of connections, so tests can script `accept()` errors.
async fn serve_accepting<F, Fut>(
    mut accept: F,
    bus: LogBus,
    limits: HandshakeLimits,
) -> io::Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<(TcpStream, std::net::SocketAddr)>>,
{
    loop {
        // A transient accept error must not tear the whole emulator down, and descriptor
        // exhaustion must be waited out rather than retried in a busy loop. Only an error that
        // says the listener itself is broken ends the server (the daemon then reports it).
        let (stream, _peer) =
            fireemu_adapter_support::accept::accept_with_backoff("logging", &mut accept).await?;
        // Disable Nagle so a single small log frame reaches the client immediately.
        let _ = stream.set_nodelay(true);
        let bus = bus.clone();
        tokio::spawn(async move {
            let _ = handle_connection(stream, bus, limits).await;
        });
    }
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    bus: LogBus,
    limits: HandshakeLimits,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream);

    // The head must arrive whole, inside the deadline and inside the size cap. A peer that
    // stalls or floods is answered once and dropped, so it cannot hold this task and its file
    // descriptor open. Nothing of the log stream is written on any of these paths.
    let head = match tokio::time::timeout(
        limits.read_timeout,
        read_handshake_head(&mut reader, limits.max_head_bytes),
    )
    .await
    {
        Ok(outcome) => match outcome? {
            HeadOutcome::Head(head) => head,
            // The peer closed first: there is nobody left to answer.
            HeadOutcome::Closed => return Ok(()),
            HeadOutcome::TooLarge => return refuse(&mut reader, &HandshakeError::TooLarge).await,
        },
        Err(_elapsed) => return refuse(&mut reader, &HandshakeError::Timeout).await,
    };
    let handshake = match parse_handshake(&head) {
        Ok(h) => h,
        Err(e) => return refuse(&mut reader, &e).await,
    };

    reader
        .get_mut()
        .write_all(handshake_response(&handshake.key).as_bytes())
        .await?;

    // Snapshot history and subscribe atomically, then replay history before any live frame.
    let mut sub = bus.subscribe();
    for frame in &sub.history {
        write_text_frame(reader.get_mut(), frame).await?;
    }
    drop(sub.history);

    // Client bytes are appended to `inbound` and frames are taken off its front. The only
    // read raced against the log stream is a single `read`, which is cancel safe: when a log
    // line wins, no byte has been taken from the socket, and a partly received frame stays
    // in `inbound` for the next round. `inbound.len()` stays under one frame header,
    // MAX_CLIENT_PAYLOAD and one chunk, because an oversized frame is refused from its header.
    let mut inbound = Vec::new();
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    loop {
        // Take every complete frame, then drop the decoded bytes in one move.
        let mut decoded = 0;
        while let Some((frame, consumed)) =
            decode_client_frame(&inbound[decoded..], MAX_CLIENT_PAYLOAD).map_err(frame_error)?
        {
            decoded += consumed;
            match frame {
                ClientFrame::Ping(payload) => {
                    reader
                        .get_mut()
                        .write_all(&encode_frame(0xA, &payload))
                        .await?;
                }
                ClientFrame::Close => {
                    let _ = reader.get_mut().write_all(&close_frame()).await;
                    let _ = reader.get_mut().shutdown().await;
                    return Ok(());
                }
                // Data and pong frames carry no request; ignore and keep streaming.
                ClientFrame::Data | ClientFrame::Pong => {}
            }
        }
        inbound.drain(..decoded);
        release_spare_capacity(&mut inbound);
        tokio::select! {
            live = sub.live.recv() => match live {
                Ok(text) => {
                    write_text_frame(reader.get_mut(), &text).await?;
                }
                // The client fell behind the live buffer: it keeps the history it has and the
                // stream continues from here (a documented divergence: no replay of the gap).
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return Ok(()),
            },
            read = reader.read(&mut chunk) => match read? {
                // The client's half closed, possibly mid-frame: stop.
                0 => return Ok(()),
                n => inbound.extend_from_slice(&chunk[..n]),
            },
        }
    }
}

/// Releases the allocation a near-limit frame left behind, so it is not pinned for the life of
/// the connection: once the buffer holds at most one chunk again, a capacity above
/// [`RETAINED_INBOUND_BYTES`] is cut back to one chunk.
fn release_spare_capacity(inbound: &mut Vec<u8>) {
    if inbound.capacity() > RETAINED_INBOUND_BYTES && inbound.len() <= READ_CHUNK_BYTES {
        inbound.shrink_to(READ_CHUNK_BYTES);
    }
}

/// A refused client frame ends the connection with `InvalidData`.
fn frame_error(error: FrameError) -> io::Error {
    let message = match error {
        FrameError::Unmasked => "client frame is not masked",
        FrameError::TooLarge => "client frame payload too large",
    };
    io::Error::new(io::ErrorKind::InvalidData, message)
}

// Keep the text borrowed from its Arc while the socket consumes the frame.
async fn write_text_frame(writer: &mut (impl AsyncWrite + Unpin), text: &str) -> io::Result<()> {
    if text.len() < 126 {
        return writer.write_all(&encode_text_frame(text)).await;
    }
    let (header, header_len) = frame_header(0x1, text.len());
    let mut slices = [
        IoSlice::new(&header[..header_len]),
        IoSlice::new(text.as_bytes()),
    ];
    let mut remaining = slices.as_mut_slice();
    while !remaining.is_empty() {
        let written = writer.write_vectored(remaining).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut remaining, written);
    }
    Ok(())
}

/// Answers one refused handshake and closes the connection. No frame is ever written here.
async fn refuse<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    error: &HandshakeError,
) -> io::Result<()> {
    reader
        .get_mut()
        .write_all(error.response().as_bytes())
        .await?;
    let _ = reader.get_mut().shutdown().await;
    Ok(())
}

/// How reading the request head ended.
enum HeadOutcome {
    /// The complete head, up to and including the blank line.
    Head(String),
    /// The peer closed before the head was complete.
    Closed,
    /// The head exceeded the accepted size.
    TooLarge,
}

/// Reads the request head up to the blank line that ends the headers, refusing one larger than
/// `max_head_bytes`. The caller bounds this in time.
async fn read_handshake_head<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    max_head_bytes: usize,
) -> io::Result<HeadOutcome> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            return Ok(HeadOutcome::Closed);
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(HeadOutcome::Head(
                String::from_utf8_lossy(&buf).into_owned(),
            ));
        }
        if buf.len() > max_head_bytes {
            return Ok(HeadOutcome::TooLarge);
        }
    }
}

#[cfg(test)]
mod write_tests {
    use super::*;
    use crate::bus::LogInput;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use tokio::io::{DuplexStream, ReadBuf};
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

    /// The server side of an in-memory connection that reports how many bytes each completed
    /// read took, so a test can tell when the server has consumed what the client wrote.
    struct ObservedStream {
        inner: DuplexStream,
        reads: UnboundedSender<usize>,
    }

    impl AsyncRead for ObservedStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
            let taken = buf.filled().len() - before;
            if taken > 0 {
                let _ = self.reads.send(taken);
            }
            polled
        }
    }

    impl AsyncWrite for ObservedStream {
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

    /// A masked client frame with the minimal length encoding.
    fn masked_frame(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let (header, header_len) = frame_header(opcode, payload.len());
        let mut frame = header[..header_len].to_vec();
        frame[1] |= 0x80;
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        frame
    }

    /// Reads one server frame from the client side, `(opcode, payload)`, failing the test
    /// rather than hanging when the server never writes it.
    async fn server_frame(client: &mut DuplexStream) -> (u8, Vec<u8>) {
        tokio::time::timeout(Duration::from_secs(5), read_server_frame(client))
            .await
            .expect("the server did not write the expected frame")
    }

    async fn read_server_frame(client: &mut DuplexStream) -> (u8, Vec<u8>) {
        let mut header = [0u8; 2];
        client.read_exact(&mut header).await.unwrap();
        let len = match header[1] & 0x7f {
            126 => {
                let mut ext = [0u8; 2];
                client.read_exact(&mut ext).await.unwrap();
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                client.read_exact(&mut ext).await.unwrap();
                usize::try_from(u64::from_be_bytes(ext)).unwrap()
            }
            short => usize::from(short),
        };
        let mut payload = vec![0u8; len];
        client.read_exact(&mut payload).await.unwrap();
        (header[0] & 0x0f, payload)
    }

    /// Waits until the server has read exactly `expected` more bytes.
    async fn server_consumed(reads: &mut UnboundedReceiver<usize>, expected: usize) {
        let mut taken = 0;
        while taken < expected {
            taken += tokio::time::timeout(Duration::from_secs(5), reads.recv())
                .await
                .expect("the server did not read the partial frame")
                .expect("the connection task ended");
        }
        assert_eq!(taken, expected, "the server read past what was written");
    }

    /// L10, deterministically: each piece of a split stream is read by the server *before* a
    /// log line wins the select!, so the partial frame sits in the reader while the live
    /// branch runs. Every frame must still be decoded whole and in order.
    #[tokio::test]
    async fn frames_read_in_pieces_survive_log_lines_winning_between_the_pieces() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let (reads, mut read_events) = unbounded_channel();
        let bus = LogBus::with_capacity(16);
        let connection = tokio::spawn(handle_connection(
            ObservedStream {
                inner: server,
                reads,
            },
            bus.clone(),
            HandshakeLimits::default(),
        ));

        client
            .write_all(
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n\
                  Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  Sec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            client.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 101"));
        while read_events.try_recv().is_ok() {}

        // A 100-byte ping (short length), a 300-byte binary frame (16-bit length) and a
        // 3-byte ping, cut inside every part of the first two frames.
        let first_ping: Vec<u8> = (0..100).collect();
        let data: Vec<u8> = (0..300u16)
            .map(|i| u8::try_from(i % 256).unwrap())
            .collect();
        let mut stream = masked_frame(0x9, &first_ping, [1, 2, 3, 4]);
        let data_at = stream.len();
        stream.extend(masked_frame(0x2, &data, [5, 6, 7, 8]));
        stream.extend(masked_frame(0x9, b"end", [9, 10, 11, 12]));
        let cuts = [
            1,
            4,
            30,
            data_at + 1,
            data_at + 3,
            data_at + 6,
            data_at + 150,
            stream.len() - 2,
            stream.len(),
        ];

        let mut start = 0;
        for (index, &end) in cuts.iter().enumerate() {
            client.write_all(&stream[start..end]).await.unwrap();
            server_consumed(&mut read_events, end - start).await;
            start = end;
            // The pongs are written before the next log line, in stream order.
            if end == data_at + 1 {
                assert_eq!(server_frame(&mut client).await, (0xA, first_ping.clone()));
            }
            if end == stream.len() {
                break;
            }
            let message = format!("between pieces {index}");
            bus.publish(&LogInput::plain("info", &message, 1));
            let (opcode, text) = server_frame(&mut client).await;
            assert_eq!(opcode, 0x1);
            assert!(String::from_utf8(text).unwrap().contains(&message));
        }
        assert_eq!(server_frame(&mut client).await, (0xA, b"end".to_vec()));

        // Still streaming, and a close ends the connection cleanly.
        bus.publish(&LogInput::plain("info", "after", 2));
        assert_eq!(server_frame(&mut client).await.0, 0x1);
        client
            .write_all(&masked_frame(0x8, &[], [0; 4]))
            .await
            .unwrap();
        assert_eq!(server_frame(&mut client).await.0, 0x8);
        connection.await.unwrap().unwrap();
    }

    /// The inbound buffer gives back what a large frame left behind, and only then: an 8 KiB
    /// read chunk, a 64 KiB retained capacity.
    #[test]
    fn spare_inbound_capacity_is_released_only_after_a_large_frame() {
        // A 1 MiB frame was decoded; one partial chunk remains.
        let mut inbound = Vec::with_capacity(1 << 20);
        inbound.resize(8 * 1024, 0);
        release_spare_capacity(&mut inbound);
        assert!(inbound.capacity() < 64 * 1024, "{}", inbound.capacity());
        assert_eq!(inbound.len(), 8 * 1024);

        // A partial large frame is still being received: keep its allocation.
        let mut inbound = Vec::with_capacity(1 << 20);
        inbound.resize(8 * 1024 + 1, 0);
        release_spare_capacity(&mut inbound);
        assert!(inbound.capacity() >= 1 << 20);

        // An ordinary buffer is left alone.
        let mut inbound = Vec::with_capacity(32 * 1024);
        inbound.resize(100, 0);
        release_spare_capacity(&mut inbound);
        assert!(inbound.capacity() >= 32 * 1024);

        // One byte above the retained capacity is released.
        let mut inbound = Vec::with_capacity(64 * 1024 + 1);
        inbound.resize(100, 0);
        release_spare_capacity(&mut inbound);
        assert!(inbound.capacity() < 64 * 1024, "{}", inbound.capacity());

        // Exactly at the retained capacity is not above it.
        let mut inbound = Vec::with_capacity(64 * 1024);
        release_spare_capacity(&mut inbound);
        assert!(inbound.capacity() >= 64 * 1024);
    }

    /// L9: descriptor exhaustion is waited out with the shared backoff instead of being
    /// retried in a busy loop, an aborted connection is skipped at once, and an error that
    /// says the listener is broken ends the server with that error.
    #[tokio::test(start_paused = true)]
    async fn resource_accept_errors_are_waited_out_and_a_fatal_one_ends_the_server() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let accept = move || {
            let call = counter.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Err(match call {
                0 => io::Error::from(io::ErrorKind::ConnectionAborted),
                1..=3 => io::Error::from(io::ErrorKind::OutOfMemory),
                4 => io::Error::other("the listener is gone"),
                _ => panic!("accept called {call} times: the loop did not stop"),
            }))
        };
        let start = tokio::time::Instant::now();
        let error = serve_accepting(accept, LogBus::new(), HandshakeLimits::default())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "the listener is gone");
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        // 100 + 200 + 400 ms for the three resource errors, nothing for the aborted one.
        assert_eq!(start.elapsed(), Duration::from_millis(700));
    }

    #[tokio::test]
    async fn text_frame_keeps_every_byte_across_partial_writes() {
        for size in [125, 126, 65_535, 65_536] {
            let text = "x".repeat(size);
            let expected = encode_text_frame(&text);
            let (mut writer, mut reader) = tokio::io::duplex(257);
            let read = async {
                let mut frame = vec![0; expected.len()];
                reader.read_exact(&mut frame).await.unwrap();
                assert_eq!(frame, expected);
            };
            let write = async {
                let outcome = write_text_frame(&mut writer, &text).await;
                writer.shutdown().await.unwrap();
                outcome
            };
            let (outcome, ()) = tokio::join!(write, read);
            outcome.unwrap();
        }
    }
}
