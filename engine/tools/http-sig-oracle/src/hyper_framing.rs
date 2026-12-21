//! Serve each input to hyper's HTTP/1 server, built as fireemu builds it
//! (`http1::Builder::new()`), and report what the service saw.
//!
//! Input: records of a 4-byte big-endian length followed by that many bytes.
//! Output: one JSON object per record. `verdict` is `accept` when the service received the
//! first request and its whole body, `refuse` when hyper answered an error or the body
//! failed to decode, and `incomplete` when hyper waited for bytes that never came. `host`
//! is fireemu's own `Host` guard (`host_guard.rs`, every well-formed name allowed), `extra`
//! tells that something followed the first message, and `second` names the target of a
//! second request.
use crate::host_guard::{admits_with_authority, AllowedHost, HostPolicy, HttpVersion};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{body::Incoming, server::conn::http1, Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(next) = source {
        text.push_str(": ");
        text.push_str(&next.to_string());
        source = next.source();
    }
    text
}

#[derive(Default)]
struct Seen {
    first: Option<Value>,
    second: Option<String>,
    served: usize,
}

fn head(parts: &hyper::http::request::Parts, policy: &HostPolicy) -> Value {
    let headers: Vec<Value> = parts
        .headers
        .iter()
        .map(|(name, value)| json!([name.as_str(), hex(value.as_bytes())]))
        .collect();
    let hosts: Vec<&[u8]> = parts
        .headers
        .get_all(hyper::header::HOST)
        .iter()
        .map(|value| value.as_bytes())
        .collect();
    let version = match parts.version {
        hyper::Version::HTTP_10 => HttpVersion::Http10,
        hyper::Version::HTTP_2 => HttpVersion::Http2,
        _ => HttpVersion::Http11,
    };
    let authority = parts
        .uri
        .authority()
        .map(|value| value.as_str().as_bytes())
        .or_else(|| parts.uri.scheme().map(|_| b"".as_slice()));
    let host_status = match admits_with_authority(policy, version, authority, hosts) {
        Ok(()) => None,
        Err(refusal) => Some(refusal.status_code()),
    };
    json!({
        "method": parts.method.as_str(),
        "target": parts.uri.to_string(),
        "version": format!("{:?}", parts.version),
        "headers": headers,
        "host": host_status.is_none(),
        "host_status": host_status,
        // Until the body ends, the request is still arriving.
        "verdict": "incomplete",
    })
}

async fn serve(case: &[u8], policy: Arc<HostPolicy>) -> Value {
    let (client, server) = tokio::io::duplex(case.len() + (1 << 20));
    let seen = Arc::new(Mutex::new(Seen::default()));
    let service_seen = Arc::clone(&seen);
    let service = hyper::service::service_fn(move |request: Request<Incoming>| {
        let seen = Arc::clone(&service_seen);
        let policy = Arc::clone(&policy);
        async move {
            let (parts, body) = request.into_parts();
            let first = {
                let mut seen = seen.lock().unwrap();
                seen.served += 1;
                let first = seen.first.is_none();
                if first {
                    seen.first = Some(head(&parts, &policy));
                } else if seen.second.is_none() {
                    seen.second = Some(parts.uri.to_string());
                }
                first
            };
            let collected = body.collect().await;
            if first {
                let mut seen = seen.lock().unwrap();
                let out = seen.first.as_mut().unwrap();
                match collected {
                    Ok(collected) => {
                        out["verdict"] = json!("accept");
                        out["body"] = json!(hex(&collected.to_bytes()));
                    }
                    Err(error) => {
                        out["verdict"] = json!("refuse");
                        out["error"] = json!(chain(&error));
                    }
                }
            }
            Ok::<_, Infallible>(Response::new(Empty::<Bytes>::new()))
        }
    });
    let connection = http1::Builder::new().serve_connection(TokioIo::new(server), service);
    let (mut reader, mut writer) = tokio::io::split(client);
    // The client keeps its side open, as a real client waiting for an answer does. The clock
    // is paused, so the deadline passes as soon as hyper has nothing left to do but wait.
    writer.write_all(case).await.unwrap();
    let connection_error = tokio::select! {
        finished = connection => finished.err().map(|error| chain(&error)),
        () = tokio::time::sleep(Duration::from_secs(60)) => None,
    };
    let mut written = Vec::new();
    let _ = reader.read_to_end(&mut written).await;
    // Final responses on the wire, without interim `100 Continue`.
    let statuses: Vec<u16> = written
        .windows(12)
        .enumerate()
        .filter(|(at, w)| {
            w.starts_with(b"HTTP/1.1 ")
                && (*at == 0 || written[..*at].ends_with(b"\r\n"))
                && !w.starts_with(b"HTTP/1.1 1")
        })
        .filter_map(|(_, w)| std::str::from_utf8(&w[9..12]).ok()?.parse().ok())
        .collect();
    let seen = seen.lock().unwrap();
    let mut out = match &seen.first {
        Some(first) => first.clone(),
        None => match statuses.first() {
            Some(status) => json!({"verdict": "refuse", "status": status}),
            None => json!({"verdict": "incomplete"}),
        },
    };
    // Anything after the first message: another request served or another answer written.
    out["extra"] = json!(seen.served > 1 || statuses.len() > 1);
    if let Some(second) = &seen.second {
        out["second"] = json!(second);
    }
    if let Some(error) = connection_error {
        out["connection"] = json!(error);
    }
    out
}

pub fn batch(input: &[u8]) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let policy = Arc::new(HostPolicy::new(vec![AllowedHost::Any], false));
    let mut rest = input;
    while !rest.is_empty() {
        let length = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        let case = &rest[4..4 + length];
        rest = &rest[4 + length..];
        println!("{}", runtime.block_on(serve(case, Arc::clone(&policy))));
    }
}
