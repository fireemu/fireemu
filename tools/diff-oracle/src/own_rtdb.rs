//! RTDB syntax errors carry no source position. KeyAt records character positions on successful reads.
use fireemu_adapter_database::json_parse;
use fireemu_core_database::{key::validate_key, Json, Number};
use serde_json::{json, Value};

fn hex(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

// A flat preorder sequence avoids imposing serde_json's depth limit on the RTDB tree.
fn tokens(node: &Json, out: &mut Vec<Value>) {
    match node {
        Json::Null => out.push(Value::Null),
        Json::Bool(v) => out.push(json!(v)),
        Json::Number(Number::Int(n)) => out.push(json!(["i", n])),
        Json::Number(Number::Double(d)) => out.push(json!(["d", format!("{:016x}", d.to_bits())])),
        Json::String(s) => out.push(json!(["s", hex(s)])),
        Json::Array(items) => {
            out.push(json!(["a", items.len()]));
            for child in items {
                tokens(child, out);
            }
        }
        Json::Object(map) => {
            out.push(json!(["o", map.len()]));
            for (key, child) in map {
                out.push(json!(hex(key)));
                tokens(child, out);
            }
        }
    }
}

// The adapter keeps these REST templates private. Read the literals from the same dependency at compile time.
fn literal(after: &str) -> &'static str {
    const SOURCE: &str =
        include_str!("../../../../firebase-emulator/crates/fireemu-adapter-database/src/rest.rs");
    SOURCE
        .split_once(after)
        .expect("RTDB diagnostic declaration")
        .1
        .trim_start()
        .strip_prefix('"')
        .expect("RTDB literal")
        .split_once('"')
        .expect("end of RTDB literal")
        .0
}

fn profile(result: Result<(Json, Vec<json_parse::KeyAt>, bool), json_parse::ParseError>) -> Value {
    let Ok((tree, keys, replaced)) = result else {
        return json!({"error":"ParseError", "message":literal("const PARSE_ERROR: &str ="),
                      "patch":literal("const PATCH_ERROR: &str =")});
    };
    let mut value = Vec::new();
    tokens(&tree, &mut value);
    let mut positions = Vec::new();
    let mut refusal = Value::Null;
    for at in keys {
        positions.push(json!([hex(&at.key), at.line, at.column, at.depth]));
        if refusal.is_null()
            && !matches!(at.key.as_str(), ".priority" | ".value" | ".sv")
            && validate_key(&at.key).is_err()
        {
            let message = literal("Some((line, column)) => Refusal::bad(format!(")
                .replace("{line}", &at.line.to_string())
                .replace("{column}", &at.column.to_string());
            refusal = json!([at.line, at.column, message]);
        }
    }
    json!({"replaced":replaced,"value":value, "keys":positions, "refusal":refusal})
}

pub fn parse(input: &str) -> Value {
    let strict = json_parse::parse_with_keys(input).map(|(tree, keys)| (tree, keys, false));
    let replacing = json_parse::parse_with_keys_replacing(input, '?');
    let frame = json_parse::parse_frame_with_keys(input);
    // These readers expose only the value. Do not infer replacement from a literal question mark.
    let official = json_parse::parse_official_members(input, '?', 0);
    let union = json_parse::parse_member_union(input, '?');
    let untracked = |result: Result<Json, json_parse::ParseError>| match result {
        Ok(tree) => {
            let mut value = Vec::new();
            tokens(&tree, &mut value);
            json!({"value": value})
        }
        Err(err) => profile(Err(err)),
    };
    Value::Array(vec![
        profile(strict),
        profile(replacing),
        profile(frame),
        untracked(official),
        untracked(union),
    ])
}
