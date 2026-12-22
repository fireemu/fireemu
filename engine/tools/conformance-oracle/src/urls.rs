//! Copied from fireemu 0.79.4. The http crate is the one re-exported by axum.
//! Splits `http::Uri` acceptance, component extraction (scheme, authority, host, port,
//! path_and_query, host_without_port, normalize_name, push::parse_endpoint), and fireemu
//! admission policies (push_emulator, push_https, push_local, push_strict, origin_local)
//! into separate fields so each layer can be compared independently.
use std::borrow::Cow;
use std::io::{BufRead, Write};

mod axum {
    pub use http;
}

// fireemu-adapter-http/src/identity_toolkit.rs
fn uri_is_absolute(uri: &str) -> bool {
    match uri.find(':') {
        Some(i) if i > 0 => {
            let scheme = &uri[..i];
            scheme
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        }
        _ => false,
    }
}

// fireemu-adapter-http/src/storage_signature.rs
fn host_without_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((name, port))
            if !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && (!name.contains(':') || name.ends_with(']')) =>
        {
            name
        }
        _ => host,
    }
}

// fireemu-core-session/src/host_guard.rs
const MAX_NAME_BYTES: usize = 253;
fn normalize_name(name: &str) -> Option<Cow<'_, str>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return None;
    }
    let mut needs_lowercase = false;
    let mut label_is_empty = true;
    for byte in name.bytes() {
        match byte {
            b'.' if !label_is_empty => label_is_empty = true,
            b'A'..=b'Z' => {
                label_is_empty = false;
                needs_lowercase = true;
            }
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => label_is_empty = false,
            _ => return None,
        }
    }
    if label_is_empty {
        return None;
    }
    Some(if needs_lowercase {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    })
}

// Copied verbatim from fireemu-adapter-pubsub/src/push.rs (`parse_endpoint`).
struct ParsedPushEndpoint {
    host: String,
    port: u16,
    authority: String,
    path: String,
}

fn parse_push_endpoint(value: &str) -> Result<ParsedPushEndpoint, String> {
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
    Ok(ParsedPushEndpoint {
        host: host.to_owned(),
        port,
        authority: authority.to_owned(),
        path,
    })
}

// The two None arms of identity_toolkit.rs idp_continuation_authority.
// C has no LocalOidcTrust variant.
fn tag_len(strict_signed: bool) -> usize {
    match None::<()> {
        None if strict_signed => "strict-signed-oidc-v1".to_owned(),
        None => "fixture-idp-v1".to_owned(),
        Some(_) => unreachable!(),
    }
    .len()
}

pub fn run() {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    writeln!(out, "[{},{}]", tag_len(true), tag_len(false)).unwrap();
    for line in std::io::stdin().lock().lines() {
        let value: String = serde_json::from_str(&line.unwrap()).unwrap();
        let parsed = value.parse::<axum::http::Uri>().ok();
        let http_uri = match &parsed {
            Some(uri) => serde_json::json!({
                "accepted": true,
                "scheme": uri.scheme_str(),
                "authority": uri.authority().map(|a| a.as_str()),
                "host": uri.host(),
                "port": uri.port_u16(),
                "path_and_query": uri.path_and_query().map(|p| p.as_str()),
            }),
            None => serde_json::json!({
                "accepted": false,
                "scheme": null,
                "authority": null,
                "host": null,
                "port": null,
                "path_and_query": null,
            }),
        };
        let push_parsed = parse_push_endpoint(&value);
        let push_local = push_parsed.is_ok();
        let push_endpoint = match push_parsed {
            Ok(ep) => serde_json::json!({
                "ok": true,
                "host": ep.host,
                "port": ep.port,
                "authority": ep.authority,
                "path": ep.path,
            }),
            Err(err) => serde_json::json!({
                "ok": false,
                "error": err,
            }),
        };
        let push_emulator = parsed.as_ref().is_some_and(|uri| {
            uri.host().is_some() && matches!(uri.scheme_str(), Some("http" | "https"))
        });
        let push_https = push_emulator
            && parsed
                .as_ref()
                .is_some_and(|uri| uri.scheme_str() == Some("https"));
        let push_strict = push_emulator && (push_https || push_local);
        let origin_local = crate::core_loopback::origin_is_local(&value);
        let row = serde_json::json!({
            "http_uri": http_uri,
            "extract": {
                "uri_is_absolute": uri_is_absolute(&value),
                "host_without_port": host_without_port(&value),
                "normalize_name": normalize_name(&value),
                "push_endpoint": push_endpoint,
            },
            "policy": {
                "push_emulator": push_emulator,
                "push_https": push_https,
                "push_local": push_local,
                "push_strict": push_strict,
                "origin_local": origin_local,
            },
        });
        serde_json::to_writer(&mut out, &row).unwrap();
        writeln!(out).unwrap();
    }
}
