//! JSON as the reference reads it, two ways: serde_json 1.0.157 (`Value`, objects in a `BTreeMap`, so keys sorted
//! and the last duplicate kept), which the reference's adapters use, and the reference's own core parser
//! (`core_json.rs`, depth 64, for tokens, claims and control payloads). Each result is the value written back as
//! compact JSON with sorted keys, or the error.
//!
//! The `f64` mode reads one IEEE 754 bit pattern per line (16 hex digits) and returns how serde_json writes each
//! double.

use crate::core_json::{self, JsonValue};

fn core_text(v: &JsonValue, out: &mut String) {
    match v {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Int(i) => out.push_str(&i.to_string()),
        JsonValue::Float(f) if f.is_finite() => out.push_str(&serde_json::to_string(f).expect("finite")),
        JsonValue::Float(f) => out.push_str(&format!("\"<non-finite {f}>\"")),
        JsonValue::String(s) => out.push_str(&serde_json::to_string(s).expect("string")),
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                core_text(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(members) => {
            out.push('{');
            for (i, (k, item)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("key"));
                out.push(':');
                core_text(item, out);
            }
            out.push('}');
        }
    }
}

pub fn run(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let serde = match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(v) => serde_json::json!({"ok": true, "text": serde_json::to_string(&v).expect("value")}),
        Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
    };
    let core = match std::str::from_utf8(bytes) {
        Err(_) => serde_json::json!({"ok": false, "error": "not UTF-8"}),
        Ok(text) => match core_json::parse(text) {
            Ok(v) => {
                let mut s = String::new();
                core_text(&v, &mut s);
                serde_json::json!({"ok": true, "text": s})
            }
            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
        },
    };
    Ok(serde_json::json!({"serde": serde, "core": core}))
}

pub fn run_f64(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let bits = u64::from_str_radix(line.trim(), 16).map_err(|e| format!("{line}: {e}"))?;
        let v = f64::from_bits(bits);
        out.push(if v.is_finite() { serde_json::to_string(&v).expect("finite") } else { String::new() });
    }
    Ok(serde_json::Value::from(out))
}
