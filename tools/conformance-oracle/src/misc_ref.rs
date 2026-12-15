//! Line-oriented oracles for small reference modules. Each input line is one case; the value is the list of answers.
//!
//! `time`: `P <hex>` parses RFC 3339 (`ok <nanos> <to_rfc3339|E> <to_rfc3339_protobuf|E>` or
//! `err <offset> <expected>`); `F <nanos>` formats (`<to_rfc3339|E> <to_rfc3339_protobuf|E>`).
//! `jwt`: `U <hex token>` reads an unsigned ID token as the reference does (`ok <hex payload>` or `err <kind>`).
//! `origin`: `O <hex origin>` gives `1` when the reference's origin_is_local admits it, else `0` (non-UTF-8: `0`).
//! `disposition`: `D <hex name>` gives the default disposition, `R <hex stored|-|E> <hex name>` the read header (hex;
//! `-` none stored, `E` an empty stored value).
//! `glob`: `V <hex pattern>` validates (`ok` or `err <message>`); `M <hex pattern> <hex name>` matches (`0` or `1`).

use crate::core_glob::{validate, Glob};
use crate::core_time::LogicalInstant;

fn unhex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s == "-" {
        return Ok(Vec::new());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|e| e.to_string())
}

fn unhex(s: &str) -> Result<String, String> {
    String::from_utf8(unhex_bytes(s)?).map_err(|e| e.to_string())
}

fn formats(t: LogicalInstant) -> String {
    let a = t.to_rfc3339().unwrap_or_else(|_| "E".into());
    let b = t.to_rfc3339_protobuf().unwrap_or_else(|_| "E".into());
    format!("{a} {b}")
}

pub fn run_time(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        if let Some(h) = line.strip_prefix("P ") {
            out.push(match LogicalInstant::parse_rfc3339(&unhex(h)?) {
                Ok(t) => format!("ok {} {}", t.as_nanos(), formats(t)),
                Err(e) => format!("err {} {}", e.offset, e.expected),
            });
        } else if let Some(n) = line.strip_prefix("F ") {
            let nanos: i128 = n.trim().parse().map_err(|e| format!("{e}"))?;
            out.push(formats(LogicalInstant::from_nanos(nanos)));
        } else {
            return Err(format!("bad line {line}"));
        }
    }
    Ok(serde_json::Value::from(out))
}

pub fn run_glob(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        if let Some(h) = line.strip_prefix("V ") {
            out.push(match validate(&unhex(h)?) {
                Ok(()) => "ok".to_string(),
                Err(m) => format!("err {m}"),
            });
        } else if let Some(rest) = line.strip_prefix("M ") {
            let (p, n) = rest.split_once(' ').ok_or("bad M line")?;
            out.push(if Glob::new(&unhex(p)?).matches(&unhex(n)?) { "1" } else { "0" }.to_string());
        } else {
            return Err(format!("bad line {line}"));
        }
    }
    Ok(serde_json::Value::from(out))
}

pub fn run_jwt(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let Some(h) = line.strip_prefix("U ") else {
            return Err(format!("bad line {line}"));
        };
        let raw = unhex_bytes(h)?;
        let token = match std::str::from_utf8(&raw) {
            Ok(s) => s,
            Err(_) => {
                out.push("err malformed".to_string());
                continue;
            }
        };
        out.push(match crate::core_jwt::decode_unsigned(token) {
            Ok((_, payload)) => format!("ok {}", hex(payload.as_bytes())),
            Err(crate::core_jwt::JwtError::Malformed) => "err malformed".to_string(),
            Err(crate::core_jwt::JwtError::UnsupportedAlgorithm(_)) => "err alg".to_string(),
        });
    }
    Ok(serde_json::Value::from(out))
}

pub fn run_disposition(bytes: &[u8]) -> Result<serde_json::Value, String> {
    use crate::core_disposition::{default_disposition, read_disposition};
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        if let Some(h) = line.strip_prefix("D ") {
            out.push(hex(default_disposition(&unhex(h)?).as_bytes()));
        } else if let Some(rest) = line.strip_prefix("R ") {
            let (st, n) = rest.split_once(' ').ok_or("bad R line")?;
            // `-` is no stored disposition, `E` an empty one (a form field sent empty), else the stored bytes.
            let stored = if st == "E" { Some(String::new()) } else if st == "-" { None } else { Some(unhex(st)?) };
            out.push(hex(read_disposition(stored.as_deref(), &unhex(n)?).as_bytes()));
        } else {
            return Err(format!("bad line {line}"));
        }
    }
    Ok(serde_json::Value::from(out))
}

pub fn run_origin(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let Some(h) = line.strip_prefix("O ") else {
            return Err(format!("bad line {line}"));
        };
        // `parse_origin_headers` refuses a value that is not UTF-8 before the policy sees it.
        let raw: Vec<u8> = if h == "-" {
            Vec::new()
        } else {
            (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16)).collect::<Result<_, _>>()
                .map_err(|e| e.to_string())?
        };
        let local = std::str::from_utf8(&raw).is_ok_and(crate::core_loopback::origin_is_local);
        out.push(if local { "1" } else { "0" }.to_string());
    }
    Ok(serde_json::Value::from(out))
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_string();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
