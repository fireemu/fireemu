//! The syntax and diagnostic branches of identity_toolkit::parse_custom_claims.
//! Reserved names and account updates belong to the product layer.
use fireemu_core_types::json::{parse as core_parse, JsonValue};
use serde_json::{json, Value};

fn value(input: JsonValue) -> Value {
    match input {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(v) => Value::Bool(v),
        JsonValue::Int(v) => v.into(),
        JsonValue::Float(v) => serde_json::Number::from_f64(v)
            .expect("finite test value")
            .into(),
        JsonValue::String(v) => v.into(),
        JsonValue::Array(v) => Value::Array(v.into_iter().map(value).collect()),
        JsonValue::Object(v) => Value::Object(v.into_iter().map(|(k, v)| (k, value(v))).collect()),
    }
}

pub fn parse(input: &str) -> Value {
    if input.trim().is_empty() {
        return json!({"error":"nonobject", "value":null, "message":"Not a JSON Object: null"});
    }
    if let Ok(v @ JsonValue::Object(_)) = core_parse(input) {
        return json!({"value": value(v)});
    }
    if core_parse(input).is_ok() {
        if let Ok(v) = serde_json::from_str::<Value>(input) {
            return json!({"error":"nonobject", "value":v, "message":format!("Not a JSON Object: {v}")});
        }
    }
    if let Some((values, _)) = parse_lenient_gson_object(input) {
        return json!({"value": value(JsonValue::Object(values))});
    }
    let rendered = malformed_custom_attributes_message(input);
    let message = rendered.strip_prefix("INVALID_CLAIMS : ").unwrap();
    if let Some((_, position)) = message.split_once("Expected ':' at line ") {
        let (line, rest) = position.split_once(" column ").unwrap();
        let (column, rest) = rest.split_once(" path ").unwrap();
        let (path, _) = rest.split_once('\n').unwrap();
        return json!({"error":"colon", "line":line.parse::<usize>().unwrap(),
            "column":column.parse::<usize>().unwrap(), "path":path, "message":message});
    }
    json!({"error":"malformed", "message":message})
}

// Private adapters copied from fireemu 33fe3b84d.
fn parse_lenient_gson_object(
    attrs: &str,
) -> Option<(std::collections::BTreeMap<String, JsonValue>, String)> {
    let normalized = quote_lenient_gson_keys(attrs)?;
    match fireemu_core_types::json::parse(&normalized) {
        Ok(JsonValue::Object(map)) => Some((map, normalized)),
        _ => None,
    }
}

fn quote_lenient_gson_keys(attrs: &str) -> Option<String> {
    enum Container {
        Object { expect_key: bool },
        Array,
    }
    let bytes = attrs.as_bytes();
    let mut out = String::with_capacity(attrs.len() + 16);
    let mut i = 0;
    let mut in_string = false;
    let mut stack: Vec<Container> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                let ch = attrs[i + 1..].chars().next()?;
                out.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            let ch = attrs[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        match b {
            b if b.is_ascii_whitespace() => {
                out.push(b as char);
                i += 1;
            }
            b'{' => {
                stack.push(Container::Object { expect_key: true });
                out.push('{');
                i += 1;
            }
            b'}' => {
                matches!(stack.pop()?, Container::Object { .. }).then_some(())?;
                out.push('}');
                i += 1;
            }
            b'[' => {
                stack.push(Container::Array);
                out.push('[');
                i += 1;
            }
            b']' => {
                matches!(stack.pop()?, Container::Array).then_some(())?;
                out.push(']');
                i += 1;
            }
            b',' => {
                if let Some(Container::Object { expect_key }) = stack.last_mut() {
                    if *expect_key {
                        return None;
                    }
                    *expect_key = true;
                }
                out.push(',');
                i += 1;
            }
            b'"' => {
                in_string = true;
                if let Some(Container::Object { expect_key }) = stack.last_mut() {
                    *expect_key = false;
                }
                out.push('"');
                i += 1;
            }
            _ if matches!(stack.last(), Some(Container::Object { expect_key: true }))
                && (b.is_ascii_alphabetic() || matches!(b, b'_' | b'$')) =>
            {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$'))
                {
                    i += 1;
                }
                out.push('"');
                out.push_str(&attrs[start..i]);
                out.push('"');
                if let Some(Container::Object { expect_key }) = stack.last_mut() {
                    *expect_key = false;
                }
            }
            _ => {
                let ch = attrs[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Some(out)
}

fn gson_line_col(attrs: &str, byte_offset: usize, extra_col: usize) -> (usize, usize) {
    let prefix = &attrs[..byte_offset.min(attrs.len())];
    let line = prefix.matches('\n').count() + 1;
    let line_start = prefix.rfind('\n').map_or(0, |index| index + 1);
    let col_units: usize = prefix[line_start..].chars().map(char::len_utf16).sum();
    (line, col_units + extra_col)
}

fn scan_object_key(attrs: &str, cursor: &mut usize) -> Option<String> {
    let bytes = attrs.as_bytes();
    if bytes.get(*cursor) == Some(&b'"') {
        let mut end = *cursor + 1;
        let mut escaped = false;
        while end < bytes.len() {
            let b = bytes[end];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                break;
            }
            end += 1;
        }
        if end >= bytes.len() {
            return None;
        }
        let parsed = serde_json::from_str::<String>(&attrs[*cursor..=end]).ok()?;
        *cursor = end + 1;
        Some(parsed)
    } else if bytes
        .get(*cursor)
        .is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'$'))
    {
        let start = *cursor;
        *cursor += 1;
        while bytes
            .get(*cursor)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
        {
            *cursor += 1;
        }
        Some(attrs[start..*cursor].to_owned())
    } else {
        None
    }
}

fn scan_json_string(attrs: &str, cursor: &mut usize) -> bool {
    let bytes = attrs.as_bytes();
    if bytes.get(*cursor) != Some(&b'"') {
        return false;
    }
    let mut i = *cursor + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                *cursor = i + 1;
                return true;
            }
            b'\\' => {
                i += 1;
                let Some(&esc) = bytes.get(i) else {
                    return false;
                };
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
                    b'u' => {
                        if i + 4 >= bytes.len()
                            || !bytes[i + 1..=i + 4].iter().all(u8::is_ascii_hexdigit)
                        {
                            return false;
                        }
                        i += 5;
                    }
                    _ => return false,
                }
            }
            0x00..=0x1f => return false,
            _ => {
                let Some(ch) = attrs[i..].chars().next() else {
                    return false;
                };
                i += ch.len_utf8();
            }
        }
    }
    false
}

/// Scans an RFC 8259 JSON number lexeme without converting it to a numeric type, so values
/// outside IEEE 754 `f64` range (e.g. `1e400`) still advance past the token for syntax
/// diagnostics.
fn scan_json_number(bytes: &[u8], cursor: &mut usize) -> bool {
    let mut i = *cursor;
    if bytes.get(i) == Some(&b'-') {
        i += 1;
    }
    match bytes.get(i) {
        Some(&b'0') => i += 1,
        Some(b'1'..=b'9') => {
            i += 1;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return false,
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return false;
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return false;
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    // Reject malformed continuations such as `01`, `1.2.3`, or `1e2e3`.
    if matches!(bytes.get(i), Some(b'0'..=b'9' | b'.' | b'e' | b'E')) {
        return false;
    }
    *cursor = i;
    true
}

fn skip_json_ws(bytes: &[u8], cursor: &mut usize) {
    while matches!(bytes.get(*cursor), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        *cursor += 1;
    }
}

fn scan_json_value(attrs: &str, cursor: &mut usize, depth: usize) -> bool {
    const MAX_DEPTH: usize = 128;
    if depth > MAX_DEPTH {
        return false;
    }
    let bytes = attrs.as_bytes();
    skip_json_ws(bytes, cursor);
    match bytes.get(*cursor) {
        Some(&b'"') => scan_json_string(attrs, cursor),
        Some(b'-' | b'0'..=b'9') => scan_json_number(bytes, cursor),
        Some(&b't') if attrs[*cursor..].starts_with("true") => {
            if bytes
                .get(*cursor + 4)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return false;
            }
            *cursor += 4;
            true
        }
        Some(&b'f') if attrs[*cursor..].starts_with("false") => {
            if bytes
                .get(*cursor + 5)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return false;
            }
            *cursor += 5;
            true
        }
        Some(&b'n') if attrs[*cursor..].starts_with("null") => {
            if bytes
                .get(*cursor + 4)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return false;
            }
            *cursor += 4;
            true
        }
        Some(&b'[') => {
            *cursor += 1;
            skip_json_ws(bytes, cursor);
            if bytes.get(*cursor) == Some(&b']') {
                *cursor += 1;
                return true;
            }
            loop {
                if !scan_json_value(attrs, cursor, depth + 1) {
                    return false;
                }
                skip_json_ws(bytes, cursor);
                match bytes.get(*cursor) {
                    Some(&b',') => *cursor += 1,
                    Some(&b']') => {
                        *cursor += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        Some(&b'{') => {
            *cursor += 1;
            skip_json_ws(bytes, cursor);
            if bytes.get(*cursor) == Some(&b'}') {
                *cursor += 1;
                return true;
            }
            loop {
                skip_json_ws(bytes, cursor);
                if !scan_json_string(attrs, cursor) {
                    return false;
                }
                skip_json_ws(bytes, cursor);
                if bytes.get(*cursor) != Some(&b':') {
                    return false;
                }
                *cursor += 1;
                if !scan_json_value(attrs, cursor, depth + 1) {
                    return false;
                }
                skip_json_ws(bytes, cursor);
                match bytes.get(*cursor) {
                    Some(&b',') => *cursor += 1,
                    Some(&b'}') => {
                        *cursor += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        _ => false,
    }
}

fn malformed_custom_attributes_message(attrs: &str) -> String {
    const TROUBLESHOOTING_URL: &str =
        "https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json";
    const FALLBACK: &str = "INVALID_CLAIMS : customAttributes must be a JSON object";

    if attrs
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return FALLBACK.to_owned();
    }

    // 1. Trailing tokens after a valid JSON value (e.g. `{"a":1} trailing`, `1e400 x`).
    {
        let mut offset = 0;
        if scan_json_value(attrs, &mut offset, 0) {
            let rest = &attrs[offset..];
            if let Some(rel) = rest.find(|c: char| !c.is_ascii_whitespace()) {
                let (line, column) = gson_line_col(attrs, offset + rel, 2);
                return format!(
                    "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Use JsonReader.setStrictness(Strictness.LENIENT) to accept malformed JSON at line {line} column {column} path $\nSee {TROUBLESHOOTING_URL}"
                );
            }
        }
    }

    // 2. Top-level object diagnostics (missing colon or truncated object after a key/value).
    let bytes = attrs.as_bytes();
    let mut cursor = 0;
    while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'{') {
        return FALLBACK.to_owned();
    }
    cursor += 1;
    while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
        cursor += 1;
    }
    let Some(key) = scan_object_key(attrs, &mut cursor) else {
        return FALLBACK.to_owned();
    };
    if key.chars().any(char::is_control) {
        return FALLBACK.to_owned();
    }
    while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
        cursor += 1;
    }

    // Missing ':' after key (e.g. `{not json`, `{"a" 1}`, `{"あ" 1}`, `{"<script>" 1}`).
    if bytes.get(cursor).is_some_and(|&b| b != b':') {
        let (line, column) = gson_line_col(attrs, cursor, 2);
        return format!(
            "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line {line} column {column} path $.{key}\nSee {TROUBLESHOOTING_URL}"
        );
    }

    // Truncated object after `key: value` (e.g. `{"a":1`, `{"a":1e400`).
    if bytes.get(cursor) == Some(&b':') {
        cursor += 1;
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        let mut after_val = cursor;
        if scan_json_value(attrs, &mut after_val, 0)
            && attrs[after_val..]
                .bytes()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            let (line, column) = gson_line_col(attrs, attrs.len(), 1);
            return format!(
                "INVALID_CLAIMS : java.io.EOFException: End of input at line {line} column {column} path $.{key}"
            );
        }
    }

    FALLBACK.to_owned()
}
