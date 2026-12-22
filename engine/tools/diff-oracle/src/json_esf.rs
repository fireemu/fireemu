use fireemu_adapter_grpc::rest::json_syntax as esf;
use serde_json::{json, Value};
use std::io::{self, BufRead};

fn collect(value: &Value, pointer: &str, order: &esf::KeyOrder, out: &mut Value) {
    match value {
        Value::Object(map) => {
            if let Some(keys) = order.keys(pointer) {
                out[pointer] = json!(keys);
            }
            for (key, child) in map {
                collect(
                    child,
                    &format!("{pointer}/{}", esf::pointer_segment(key)),
                    order,
                    out,
                );
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                collect(child, &format!("{pointer}/{i}"), order, out);
            }
        }
        _ => {}
    }
}

pub fn run() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split(':');
        let mode = parts.next().unwrap();
        let len: usize = parts.next().unwrap().parse().unwrap();
        let body = super::from_hex_bytes(parts.next().unwrap());
        assert_eq!(body.len(), len);
        let result = match mode {
            "plain" => esf::parse(&body).map(|v| json!([v, null])),
            "batch" => esf::parse_with_batch_field_order(&body).map(|(v, keys)| json!([v, keys])),
            "keys" | "official" => {
                let parsed = if mode == "keys" {
                    esf::parse_with_key_order(&body)
                } else {
                    esf::parse_official_with_key_order(&body)
                };
                parsed.map(|(v, order)| {
                    let mut pointers = json!({});
                    collect(&v, "", &order, &mut pointers);
                    json!([v, [pointers, order.objects().collect::<Vec<_>>()]])
                })
            }
            _ => panic!("unknown ESF profile"),
        };
        let (tag, data) = match result {
            Ok(value) => ("ok", value.to_string()),
            Err(err) => ("err", err.render(&body)),
        };
        println!("{tag}:{}:{}", data.len(), super::to_hex(data.as_bytes()));
    }
}
