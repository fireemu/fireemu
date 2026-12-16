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

// Private adapters copied from fireemu 4e31c2c7f.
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

    // 1. Trailing tokens after a valid JSON value (e.g. `{"a":1} trailing`).
    {
        let mut de = serde_json::Deserializer::from_str(attrs).into_iter::<Value>();
        if let Some(Ok(_)) = de.next() {
            let offset = de.byte_offset();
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

    // Truncated object after `key: value` (e.g. `{"a":1`).
    if bytes.get(cursor) == Some(&b':') {
        cursor += 1;
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        let mut de = serde_json::Deserializer::from_str(&attrs[cursor..]).into_iter::<Value>();
        if let Some(Ok(_)) = de.next() {
            let after_val = cursor + de.byte_offset();
            if attrs[after_val..].trim().is_empty() {
                let (line, column) = gson_line_col(attrs, attrs.len(), 1);
                return format!(
                    "INVALID_CLAIMS : java.io.EOFException: End of input at line {line} column {column} path $.{key}"
                );
            }
        }
    }

    FALLBACK.to_owned()
}
