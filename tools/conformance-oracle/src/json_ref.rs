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

// ErrorCode is private. Each fixed message in serde_json 1.0.157 identifies a unique variant.
fn error_kind(message: &str) -> &'static str {
    match message {
        "EOF while parsing a list" => "EofWhileParsingList",
        "EOF while parsing an object" => "EofWhileParsingObject",
        "EOF while parsing a string" => "EofWhileParsingString",
        "EOF while parsing a value" => "EofWhileParsingValue",
        "expected `:`" => "ExpectedColon",
        "expected `,` or `]`" => "ExpectedListCommaOrEnd",
        "expected `,` or `}`" => "ExpectedObjectCommaOrEnd",
        "expected ident" => "ExpectedSomeIdent",
        "expected value" => "ExpectedSomeValue",
        "expected `\"`" => "ExpectedDoubleQuote",
        "invalid escape" => "InvalidEscape",
        "invalid number" => "InvalidNumber",
        "number out of range" => "NumberOutOfRange",
        "invalid unicode code point" => "InvalidUnicodeCodePoint",
        "control character (\\u0000-\\u001F) found while parsing a string" => "ControlCharacterWhileParsingString",
        "key must be a string" => "KeyMustBeAString",
        "invalid value: expected key to be a number in quotes" => "ExpectedNumericKey",
        "float key must be finite (got NaN or +/-inf)" => "FloatKeyMustBeFinite",
        "lone leading surrogate in hex escape" => "LoneLeadingSurrogateInHexEscape",
        "trailing comma" => "TrailingComma",
        "trailing characters" => "TrailingCharacters",
        "unexpected end of hex escape" => "UnexpectedEndOfHexEscape",
        "recursion limit exceeded" => "RecursionLimitExceeded",
        "unsupported nesting of RawValue" => "NestedRawValue",
        "RawValue has leading or trailing whitespace" => "RawValueWhitespace",
        _ => "Message",
    }
}

pub fn diagnostics() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{self, BufRead, Write};
    let mut out = io::BufWriter::new(io::stdout().lock());
    for frame in io::stdin().lock().lines() {
        let frame = frame?;
        let (size, hex) = frame.split_once(':').ok_or("missing size")?;
        if !hex.is_ascii() || size.parse::<usize>()?.checked_mul(2) != Some(hex.len()) {
            return Err("invalid hex size".into());
        }
        let bytes = (0..hex.len()).step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()?;
        match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(_) => writeln!(out, "ok - - 0 0 0:")?,
            Err(e) => {
                let display = e.to_string();
                let suffix = format!(" at line {} column {}", e.line(), e.column());
                let kind = match e.classify() {
                    serde_json::error::Category::Data => "Message",
                    serde_json::error::Category::Io => "Io",
                    _ => error_kind(display.strip_suffix(&suffix).unwrap_or(&display)),
                };
                write!(out, "err {kind} {:?} {} {} {}:", e.classify(), e.line(), e.column(), display.len())?;
                for b in display.bytes() {
                    write!(out, "{b:02x}")?;
                }
                writeln!(out)?;
            }
        }
    }
    Ok(out.flush()?)
}
