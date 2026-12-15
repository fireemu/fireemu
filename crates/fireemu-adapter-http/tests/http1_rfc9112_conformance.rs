//! End-to-end HTTP/1.1 RFC 9112 conformance tests against the real Storage listener:
//! - raw `#` fragment in request-target (400) vs `%23` (preserved)
//! - duplicate and syntactically invalid `Host` headers (400) vs policy-disallowed `Host` (403)
//! - absolute-form authority validation (400 / 403)
//! - `Transfer-Encoding` empty list elements (`chunked,`), duplicate `chunked` (400), and unknown
//!   transfer codings (`gzip, chunked` -> 501)
//! - RFC 9112 section 7.1.1 chunk-size extensions (400) and bare LF in trailers (400, no hang)

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fireemu_adapter_http::storage::{StorageRulesRegistry, StorageState};
use fireemu_adapter_http::storage_server::serve_storage;
use fireemu_core_auth::jwt::TokenAcceptance;
use fireemu_core_auth::mfa::TotpPolicy;
use fireemu_core_auth::store::{AuthRegistry, AuthStore};
use fireemu_core_rules::runtime::{LoadedRules, RulesetSlot};
use fireemu_core_session::clock::VirtualClock;
use fireemu_core_storage::store::StorageState as ObjectStore;
use fireemu_core_types::determinism::SplitMix64;
use fireemu_core_types::time::LogicalInstant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ALLOW_ALL_RULES: &str = "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, write: if true; } } }";

fn emulator_storage_state() -> StorageState {
    StorageState {
        store: Mutex::new(ObjectStore::new(11)),
        clock: Arc::new(Mutex::new(VirtualClock::new(
            LogicalInstant::from_unix_seconds(1_788_004_860),
        ))),
        auth: Arc::new(AuthRegistry::new(
            "demo-app",
            Arc::new(Mutex::new(AuthStore::new(
                "demo-app",
                SplitMix64::new(5),
                TotpPolicy::default(),
            ))),
        )),
        tenancy: None,
        rules: Arc::new(StorageRulesRegistry::global(Arc::new(RulesetSlot::new(
            LoadedRules::from_source(ALLOW_ALL_RULES).unwrap(),
        )))),
        project: "demo-app".to_owned(),
        events: None,
        barrier: None,
        firestore: None,
        faults: None,
        clock_observer: None,
        app_check_policy: None,
        admin_capability: None,
        server_requests: fireemu_adapter_http::storage::StorageServerRequests::default(),
        caller_times: fireemu_adapter_http::CallerTimes::default(),
        token_acceptance: TokenAcceptance::EmulatorMock,
        allow_unsigned_id_tokens: true,
        control_token: None,
    }
}

async fn spawn_storage() -> (SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(serve_storage(listener, Arc::new(emulator_storage_state())));
    (addr, handle)
}

async fn send_raw(addr: SocketAddr, raw: &[u8]) -> (u16, String) {
    let fut = async {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    };
    let text = tokio::time::timeout(Duration::from_secs(2), fut)
        .await
        .expect("server must respond promptly without hanging");
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("expected HTTP status line, got: {text:?}"));
    (status, text)
}

#[tokio::test]
async fn target_fragment_is_400_and_percent23_is_preserved() {
    let (addr, server) = spawn_storage().await;

    let (status, _) = send_raw(
        addr,
        b"PUT /demo-app.appspot.com/a#b HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
    )
    .await;
    assert_eq!(status, 400, "raw # in request-target must be 400");

    let (status, _) = send_raw(
        addr,
        b"PUT /demo-app.appspot.com/a%23b HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
    )
    .await;
    assert_eq!(status, 200, "%23 in request-target must be preserved");

    server.abort();
}

#[tokio::test]
async fn host_duplicate_invalid_and_absolute_form_return_rfc9112_statuses() {
    let (addr, server) = spawn_storage().await;

    // Duplicate Host -> 400
    let (status, _) = send_raw(
        addr,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nhOsT: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 400);

    // Invalid Host syntax -> 400
    for host in [
        "local host",
        "localhost:80a",
        "localhost:80:1",
        "[::g]",
        "[::1",
        "[::1]x",
        "local%2g",
        "user@localhost",
        "a/b",
    ] {
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let (status, resp) = send_raw(addr, req.as_bytes()).await;
        assert_eq!(status, 400, "Host: {host} -> {resp}");
    }

    // Syntactically valid Host disallowed by policy -> 403
    for host in ["example.com", "localhost:99999", "localhost:", "[v1.x]"] {
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let (status, resp) = send_raw(addr, req.as_bytes()).await;
        assert_eq!(status, 403, "Host: {host} -> {resp}");
    }

    // Absolute-form invalid / empty-host authority -> 400
    for uri in ["http://localhost:80a/", "http://:80/"] {
        let req = format!("GET {uri} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let (status, resp) = send_raw(addr, req.as_bytes()).await;
        assert_eq!(status, 400, "URI: {uri} -> {resp}");
    }

    // Absolute-form policy-disallowed authority (even when Host is localhost) -> 403
    for uri in ["http://example.com/", "http://localhost:/", "http://[v1.x]/"] {
        let req = format!("GET {uri} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let (status, resp) = send_raw(addr, req.as_bytes()).await;
        assert_eq!(status, 403, "URI: {uri} -> {resp}");
    }

    server.abort();
}

#[tokio::test]
async fn transfer_encoding_and_chunked_framing_follow_rfc9112() {
    let (addr, server) = spawn_storage().await;

    // 1. Trailing comma (`chunked,`) -> accepted (200) and body decoded.
    let (status, resp) = send_raw(
        addr,
        b"PUT /demo-app.appspot.com/te-ok HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked,\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "chunked, should succeed: {resp}");

    // 2. Repeated chunked (`chunked, chunked`) -> 400.
    let (status, resp) = send_raw(
        addr,
        b"PUT /demo-app.appspot.com/te-dup HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked, chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(status, 400, "chunked, chunked must be 400: {resp}");

    // 3. Unknown transfer coding before final `chunked` (`gzip, chunked`) -> 501;
    //    non-chunked final coding (`gzip`, `chunked, gzip`) and TE+CL -> 400.
    let (status, resp) = send_raw(
        addr,
        b"PUT /demo-app.appspot.com/te-gzip HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(status, 501, "gzip, chunked must be 501: {resp}");

    for bad_te in [
        "Transfer-Encoding: gzip\r\n",
        "Transfer-Encoding: chunked, gzip\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 3\r\n",
    ] {
        let req = format!(
            "PUT /demo-app.appspot.com/te-bad HTTP/1.1\r\nHost: localhost\r\n{bad_te}Connection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        );
        let (status, resp) = send_raw(addr, req.as_bytes()).await;
        assert_eq!(status, 400, "{bad_te} must be 400: {resp}");
    }

    // 3b. Pipelined normal request followed by `gzip, chunked` preserves response order (200/404 then 501).
    let (first_status, full_resp) = send_raw(
        addr,
        b"PUT /demo-app.appspot.com/pipe-ok HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nokPUT /demo-app.appspot.com/pipe-501 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(first_status, 200, "pipelined first request must succeed: {full_resp}");
    assert!(
        full_resp.contains("HTTP/1.1 501 Not Implemented"),
        "pipelined second request must receive 501 after first response: {full_resp}"
    );

    // 3c. Unconfirmed `Upgrade` header on keep-alive must not disable guard for subsequent requests.
    let (first_status, full_resp) = send_raw(
        addr,
        b"PUT /demo-app.appspot.com/up-ok HTTP/1.1\r\nHost: localhost\r\nUpgrade: arbitrary\r\nContent-Length: 2\r\n\r\nokGET /demo-app.appspot.com/a#b HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(first_status, 200, "first request must succeed: {full_resp}");
    assert!(
        full_resp.contains("HTTP/1.1 400 Bad Request"),
        "raw # after unconfirmed Upgrade must still be 400: {full_resp}"
    );

    // 4. Invalid chunk-size extensions -> 400.
    for bad_chunk in [
        b"3 \r\nabc\r\n0\r\n\r\n".as_slice(),
        b"3;\r\nabc\r\n0\r\n\r\n",
        b"3;a=\r\nabc\r\n0\r\n\r\n",
        b"3;a=\"b\r\nabc\r\n0\r\n\r\n",
        b"3;a b\r\nabc\r\n0\r\n\r\n",
    ] {
        let mut req = b"PUT /demo-app.appspot.com/chunk-ext HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        req.extend_from_slice(bad_chunk);
        let (status, resp) = send_raw(addr, &req).await;
        assert_eq!(status, 400, "bad chunk {bad_chunk:?} -> {resp}");
    }

    // 5. Bare LF in chunk trailer -> 400 promptly (must not hang).
    for trailer in [b"0\r\nA: 1\n\r\n".as_slice(), b"0\r\n\n"] {
        let mut req = b"PUT /demo-app.appspot.com/trailer-lf HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        req.extend_from_slice(trailer);
        let (status, resp) = send_raw(addr, &req).await;
        assert_eq!(status, 400, "bare LF trailer {trailer:?} -> {resp}");
    }

    server.abort();
}
