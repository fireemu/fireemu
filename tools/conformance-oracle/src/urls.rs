//! Copied from fireemu 0.79.3. The http crate is the one re-exported by axum.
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

// The valid predicate inside fireemu-adapter-pubsub/src/convert.rs, before strict policy checks.
fn push(endpoint: &str) -> bool {
    let uri = endpoint.parse::<axum::http::Uri>().ok();
    let valid = uri.as_ref().is_some_and(|uri| {
        uri.host().is_some() && matches!(uri.scheme_str(), Some("http" | "https"))
    });
    valid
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
        let row = (
            uri_is_absolute(&value),
            push(&value),
            host_without_port(&value),
            normalize_name(&value),
        );
        serde_json::to_writer(&mut out, &row).unwrap();
        writeln!(out).unwrap();
    }
}
