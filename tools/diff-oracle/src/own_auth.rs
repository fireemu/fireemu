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
    if let Ok(v @ JsonValue::Object(_)) = core_parse(input) {
        return json!({"value": value(v)});
    }
    if let Ok(v) = serde_json::from_str::<Value>(input) {
        return json!({"error":"nonobject", "value":v, "message":format!("Not a JSON Object: {v}")});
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

// Private reference function. The comparison checks this copy against the checkout.
fn malformed_custom_attributes_message(attrs: &str) -> String {
    const MAX_DIAGNOSTIC_SCAN_BYTES: usize = 1_024;
    const MAX_PATH_KEY_BYTES: usize = 64;
    const TROUBLESHOOTING_URL: &str =
        "https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json";

    // The saved production case is a lenient, unquoted object name followed by a value
    // without the required colon (for example, `{not json`). Recognize that syntax shape
    // without echoing caller input or attempting to duplicate Gson's general JSON parser.
    let bytes = attrs.as_bytes();
    if bytes.len() > MAX_DIAGNOSTIC_SCAN_BYTES {
        return "INVALID_CLAIMS : customAttributes must be a JSON object".to_owned();
    }

    let mut cursor = 0;
    while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'{') {
        return "INVALID_CLAIMS : customAttributes must be a JSON object".to_owned();
    }
    cursor += 1;
    while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
        cursor += 1;
    }

    let key_start = cursor;
    if !bytes
        .get(cursor)
        .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$'))
    {
        return "INVALID_CLAIMS : customAttributes must be a JSON object".to_owned();
    }
    cursor += 1;
    while bytes
        .get(cursor)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
    {
        cursor += 1;
    }
    let key_end = cursor;
    if key_end - key_start > MAX_PATH_KEY_BYTES
        || !bytes.get(cursor).is_some_and(u8::is_ascii_whitespace)
    {
        return "INVALID_CLAIMS : customAttributes must be a JSON object".to_owned();
    }
    while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
        cursor += 1;
    }
    if !bytes
        .get(cursor)
        .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$'))
    {
        return "INVALID_CLAIMS : customAttributes must be a JSON object".to_owned();
    }

    // Gson's lenient reader consumes the first byte of the unexpected value before it
    // reports the expected delimiter. Keep its line and column positions for this ASCII
    // syntax shape; all other malformed input retains the bounded generic refusal.
    let consumed = &attrs[..=cursor];
    let line = consumed.matches('\n').count() + 1;
    let line_start = consumed.rfind('\n').map_or(0, |index| index + 1);
    let column = cursor - line_start + 2;
    let key = &attrs[key_start..key_end];
    format!(
        "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line {line} column {column} path $.{key}\nSee {TROUBLESHOOTING_URL}"
    )
}
