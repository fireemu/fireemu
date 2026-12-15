//! Keep duplicate object members observable at every depth.
use fireemu_adapter_functions::ordered_json::{parse as ordered_parse, Ordered};
use serde_json::{json, Value};

fn tree(value: &Ordered) -> Value {
    match value {
        Ordered::Object(members) => json!([
            "object",
            members
                .iter()
                .map(|(key, value)| json!([key, tree(value)]))
                .collect::<Vec<_>>()
        ]),
        Ordered::Array(items) => json!(["array", items.iter().map(tree).collect::<Vec<_>>()]),
        scalar => scalar.to_value(),
    }
}

pub fn parse(input: &str) -> Value {
    match ordered_parse(input.as_bytes()) {
        Ok(value) => json!({"value":tree(&value)}),
        Err(message) => {
            let (error, line, column) = message
                .rsplit_once(" at line ")
                .and_then(|(why, pos)| {
                    let (line, col) = pos.split_once(" column ")?;
                    Some((why, line.parse::<usize>().ok()?, col.parse::<usize>().ok()?))
                })
                .unwrap_or((&message, 0, 0));
            json!({"error":error,"line":line,"column":column,"message":message})
        }
    }
}
