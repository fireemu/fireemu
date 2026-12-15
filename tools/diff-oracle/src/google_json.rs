use fireemu_adapter_grpc::rest::{error_response, json as codec, transcode};
use serde_json::{json, Value};
use std::io::{self, BufRead};

pub fn run() {
    for line in io::stdin().lock().lines() {
        let case: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let body = &case["body"];
        let root = codec::FieldPath::root("writes");
        let path = root.index(0);
        let result = match case["method"].as_str().unwrap() {
            "write" => json!(codec::write_from_json(body, &path).err().map(|e| e.0)),
            "document" => json!(codec::document_from_json(body, &path.field("update"))
                .err()
                .map(|e| e.0)),
            "value" => json!(codec::value_from_json_in(body, &path).err().map(|e| e.0)),
            "bytes" => json!(
                codec::base64_decode_field("transaction", body.as_str().unwrap())
                    .err()
                    .map(|e| e.0)
            ),
            method => {
                let status = if method == "documentKeys" {
                    transcode::check_document_keys(body, "document").err()
                } else {
                    transcode::check_body(method, body).err()
                };
                match status {
                    Some(s) => {
                        let response = error_response(&s);
                        json!({"grpc": s.code() as i32, "message":s.message(), "http":response.status, "body":response.body})
                    }
                    None => Value::Null,
                }
            }
        };
        println!("{result}");
    }
}
