//! Copied from the Rust fireemu 0.79.3 reference, crates/fireemu-core-auth/src/jwt.rs: `base64url_decode` and the
//! unsigned branch of `decode_token` (`decode_unsigned`, `signer == None`), which every emulator surface uses to read
//! an `alg: none` ID token. Do not edit; re-copy on a reference update.

use crate::core_json::{parse, JsonValue};

#[derive(Debug)]
#[allow(dead_code)] // the algorithm is kept as the reference keeps it
pub enum JwtError {
    Malformed,
    UnsupportedAlgorithm(String),
}

pub fn base64url_decode(text: &str) -> Result<Vec<u8>, JwtError> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(JwtError::Malformed),
        };
        buffer = (buffer << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    if text.len() % 4 == 1 {
        return Err(JwtError::Malformed);
    }
    Ok(out)
}

/// `decode_token(token, None)`: the algorithm and the payload text.
pub fn decode_unsigned(token: &str) -> Result<(String, String), JwtError> {
    let parts: Vec<&str> = token.split('.').collect();
    let [header_b64, payload, signature] = parts.as_slice() else {
        return Err(JwtError::Malformed);
    };
    let header = String::from_utf8(base64url_decode(header_b64)?).map_err(|_| JwtError::Malformed)?;
    let header = parse(&header).map_err(|_| JwtError::Malformed)?;
    let alg = header.get("alg").and_then(JsonValue::as_str).ok_or(JwtError::Malformed)?;
    if alg != "none" {
        return Err(JwtError::UnsupportedAlgorithm(alg.to_owned()));
    }
    if !signature.is_empty() {
        return Err(JwtError::Malformed);
    }
    let payload_json = String::from_utf8(base64url_decode(payload)?).map_err(|_| JwtError::Malformed)?;
    let parsed = parse(&payload_json).map_err(|_| JwtError::Malformed)?;
    if !matches!(parsed, JsonValue::Object(_)) {
        return Err(JwtError::Malformed);
    }
    Ok((alg.to_owned(), payload_json))
}
