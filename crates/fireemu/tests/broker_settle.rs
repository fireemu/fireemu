//! Integration tests for Pub/Sub push broker settle diagnostics and compact `awaitIdle` output.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_fireemu")
}

fn scratch(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "fireemu-broker-settle-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_json(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, serde_json::Value) {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    req.push_str("\r\n");
    req.push_str(payload);
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, rest) = text.split_once("\r\n\r\n").expect("valid HTTP response");
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let parsed = if rest.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(rest.trim()).unwrap_or_else(|e| {
            panic!("invalid JSON body ({status}): {e}\n{rest}");
        })
    };
    (status, parsed)
}

#[allow(clippy::too_many_lines)]
#[test]
fn pubsub_push_retry_state_is_visible_in_await_idle_and_settles_after_clock_advance() {
    let dir = scratch("push-retry");
    let ready = dir.join("ready.json");

    // Local push receiver: first attempt returns 503 (triggering backoff), second returns 204.
    let push_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let push_addr = push_listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_bg = attempts.clone();
    std::thread::spawn(move || {
        while let Ok((mut conn, _)) = push_listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            let n = attempts_bg.fetch_add(1, Ordering::SeqCst);
            let resp = if n == 0 {
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            let _ = conn.write_all(resp.as_bytes());
        }
    });

    let mut daemon = Command::new(bin())
        .args([
            "up",
            "--no-config-discovery",
            "--only",
            "pubsub",
            "--pubsub-port",
            "0",
            "--http-port",
            "0",
            "--ui-port",
            "0",
            "--hub-port",
            "0",
            "--logging-port",
            "0",
            "--clock-start",
            "2026-01-01T00:00:00Z",
            "--owner-stdin",
            "--ready-file",
        ])
        .arg(&ready)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(15);
    while !ready.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(ready.exists(), "daemon ready file was not published");

    let desc: serde_json::Value = serde_json::from_slice(&std::fs::read(&ready).unwrap()).unwrap();
    let control_url = desc["controlUrl"].as_str().unwrap();
    let control_addr = control_url
        .strip_prefix("http://")
        .unwrap()
        .trim_end_matches('/');
    let control_token = desc["controlToken"].as_str().unwrap();
    let project = desc["projectId"].as_str().unwrap();
    let pubsub_addr = desc["environment"]["PUBSUB_EMULATOR_HOST"]
        .as_str()
        .unwrap();
    let auth_header = format!("Bearer {control_token}");
    let ctl_headers = [("Authorization", auth_header.as_str())];

    // Create topic and push subscription pointing at our local receiver.
    let (status, _) = http_json(
        pubsub_addr,
        "PUT",
        &format!("/v1/projects/{project}/topics/orders"),
        &[],
        Some("{}"),
    );
    assert_eq!(status, 200);

    let sub_body = serde_json::json!({
        "topic": format!("projects/{project}/topics/orders"),
        "pushConfig": {
            "pushEndpoint": format!("http://{push_addr}/push")
        }
    })
    .to_string();
    let (status, _) = http_json(
        pubsub_addr,
        "PUT",
        &format!("/v1/projects/{project}/subscriptions/orders-push"),
        &[],
        Some(&sub_body),
    );
    assert_eq!(status, 200);

    // Publish one message; the first push hits 503 and enters virtual-clock backoff.
    let (status, _) = http_json(
        pubsub_addr,
        "POST",
        &format!("/v1/projects/{project}/topics/orders:publish"),
        &[],
        Some(r#"{"messages":[{"data":"aGVsbG8="}]}"#),
    );
    assert_eq!(status, 200);

    // Wait for runnable work to settle (the first 503 attempt finishes and becomes deferred).
    let (status, body) = http_json(
        control_addr,
        "POST",
        "/v1/sessions/default:awaitIdle",
        &ctl_headers,
        Some(r#"{"scope":"runnable","includeBroker":true,"compact":true,"timeoutSeconds":10}"#),
    );
    assert_eq!(
        status, 200,
        "unexpected awaitIdle runnable response: {body}"
    );
    assert_eq!(body["idle"], true);
    assert_eq!(body["scope"], "runnable");
    assert!(
        body.get("status").is_none(),
        "compact mode omits status: {body}"
    );
    assert_eq!(body["broker"]["inFlight"], 0, "broker: {body}");
    assert_eq!(body["broker"]["deferred"], 1, "broker: {body}");
    let next_retry = body["broker"]["nextEligibleRetryAt"]
        .as_str()
        .expect("nextEligibleRetryAt must be populated while deferred");
    assert!(
        next_retry != "2026-01-01T00:00:00Z" && next_retry.starts_with("2026-01-01T00:00:"),
        "expected future retry timestamp, got {next_retry}"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    // Existing scope without includeBroker still returns idle immediately (backward compatible).
    let (status, legacy_body) = http_json(
        control_addr,
        "POST",
        "/v1/sessions/default:awaitIdle",
        &ctl_headers,
        Some(r#"{"scope":"all","timeoutSeconds":1}"#),
    );
    assert_eq!(status, 200);
    assert_eq!(legacy_body["idle"], true);
    assert!(legacy_body.get("broker").is_none());

    // With includeBroker=true and scope=all, deferred push prevents idle and returns 504 with broker diagnostics.
    let (status, timeout_body) = http_json(
        control_addr,
        "POST",
        "/v1/sessions/default:awaitIdle",
        &ctl_headers,
        Some(r#"{"scope":"all","includeBroker":true,"compact":true,"timeoutSeconds":0.05}"#),
    );
    assert_eq!(
        status, 504,
        "expected 504 while push is deferred: {timeout_body}"
    );
    let detail = &timeout_body["error"]["status"];
    assert_eq!(
        detail["broker"]["deferred"], 1,
        "timeout detail: {timeout_body}"
    );
    assert_eq!(
        detail["broker"]["nextEligibleRetryAt"], next_retry,
        "timeout detail: {timeout_body}"
    );

    // Advance the virtual clock past the backoff threshold so the push retries and gets 204.
    let (status, _) = http_json(
        control_addr,
        "POST",
        "/v1/sessions/default/clock:advance",
        &ctl_headers,
        Some(r#"{"seconds":30}"#),
    );
    assert_eq!(status, 200);

    // Now scope=all with includeBroker=true settles to idle with zero deferred work.
    let (status, settled_body) = http_json(
        control_addr,
        "POST",
        "/v1/sessions/default:awaitIdle",
        &ctl_headers,
        Some(r#"{"scope":"all","includeBroker":true,"compact":true,"timeoutSeconds":10}"#),
    );
    assert_eq!(status, 200, "expected settled broker: {settled_body}");
    assert_eq!(settled_body["idle"], true);
    assert_eq!(settled_body["broker"]["inFlight"], 0);
    assert_eq!(settled_body["broker"]["ready"], 0);
    assert_eq!(settled_body["broker"]["deferred"], 0);
    assert!(settled_body["broker"]["nextEligibleRetryAt"].is_null());
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    drop(daemon.stdin.take());
    let _ = daemon.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[allow(clippy::too_many_lines)]
#[test]
fn deleting_the_last_deferred_push_subscription_wakes_await_idle_all() {
    let dir = scratch("delete-deferred");
    let ready = dir.join("ready.json");

    let push_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let push_addr = push_listener.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((mut conn, _)) = push_listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            let resp =
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = conn.write_all(resp.as_bytes());
        }
    });

    let mut daemon = Command::new(bin())
        .args([
            "up",
            "--no-config-discovery",
            "--only",
            "pubsub",
            "--pubsub-port",
            "0",
            "--http-port",
            "0",
            "--ui-port",
            "0",
            "--hub-port",
            "0",
            "--logging-port",
            "0",
            "--clock-start",
            "2026-01-01T00:00:00Z",
            "--owner-stdin",
            "--ready-file",
        ])
        .arg(&ready)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(15);
    while !ready.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(ready.exists(), "daemon ready file was not published");

    let desc: serde_json::Value = serde_json::from_slice(&std::fs::read(&ready).unwrap()).unwrap();
    let control_addr = desc["controlUrl"]
        .as_str()
        .unwrap()
        .strip_prefix("http://")
        .unwrap()
        .trim_end_matches('/')
        .to_owned();
    let control_token = desc["controlToken"].as_str().unwrap().to_owned();
    let project = desc["projectId"].as_str().unwrap().to_owned();
    let pubsub_addr = desc["environment"]["PUBSUB_EMULATOR_HOST"]
        .as_str()
        .unwrap()
        .to_owned();
    let auth_header = format!("Bearer {control_token}");

    let (status, _) = http_json(
        &pubsub_addr,
        "PUT",
        &format!("/v1/projects/{project}/topics/orders"),
        &[],
        Some("{}"),
    );
    assert_eq!(status, 200);
    let sub_body = serde_json::json!({
        "topic": format!("projects/{project}/topics/orders"),
        "pushConfig": {"pushEndpoint": format!("http://{push_addr}/push")}
    })
    .to_string();
    let (status, _) = http_json(
        &pubsub_addr,
        "PUT",
        &format!("/v1/projects/{project}/subscriptions/orders-del"),
        &[],
        Some(&sub_body),
    );
    assert_eq!(status, 200);
    let (status, _) = http_json(
        &pubsub_addr,
        "POST",
        &format!("/v1/projects/{project}/topics/orders:publish"),
        &[],
        Some(r#"{"messages":[{"data":"aGVsbG8="}]}"#),
    );
    assert_eq!(status, 200);

    // Wait until the first 503 attempt finishes and is deferred.
    let (status, body) = http_json(
        &control_addr,
        "POST",
        "/v1/sessions/default:awaitIdle",
        &[("Authorization", auth_header.as_str())],
        Some(r#"{"scope":"runnable","includeBroker":true,"timeoutSeconds":10}"#),
    );
    assert_eq!(status, 200);
    assert_eq!(body["broker"]["deferred"], 1);

    // Start awaitIdle(scope=all, includeBroker=true) in a background thread, then delete the
    // subscription; the waiter must wake and return 200 promptly instead of timing out with 504.
    let ctl_addr_bg = control_addr.clone();
    let auth_bg = auth_header.clone();
    let waiter = std::thread::spawn(move || {
        http_json(
            &ctl_addr_bg,
            "POST",
            "/v1/sessions/default:awaitIdle",
            &[("Authorization", auth_bg.as_str())],
            Some(r#"{"scope":"all","includeBroker":true,"compact":true,"timeoutSeconds":10}"#),
        )
    });

    std::thread::sleep(Duration::from_millis(100));
    let (del_status, _) = http_json(
        &pubsub_addr,
        "DELETE",
        &format!("/v1/projects/{project}/subscriptions/orders-del"),
        &[],
        None,
    );
    assert_eq!(del_status, 200);

    let (wait_status, wait_body) = waiter.join().unwrap();
    assert_eq!(
        wait_status, 200,
        "deleting last deferred subscription must wake awaitIdle(all): {wait_body}"
    );
    assert_eq!(wait_body["broker"]["deferred"], 0);

    drop(daemon.stdin.take());
    let _ = daemon.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
