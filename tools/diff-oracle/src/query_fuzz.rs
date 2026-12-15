use super::{Aggregation, DocumentPath, FirestoreState, FsWrite, LogicalInstant, WriteOp};
use fireemu_adapter_grpc::{decode, rest::json};
use fireemu_adapter_support::lexical;
use fireemu_core_database::{json::Json, path::Path, rules::Requester};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::io::BufRead;

#[allow(dead_code)]
#[path = "../../../../firebase-emulator/crates/fireemu-adapter-http/src/remote_config_conditions.rs"]
pub(crate) mod remote_config_conditions;
#[allow(dead_code)]
#[path = "../../../../firebase-emulator/crates/fireemu-adapter-database/src/rules_file.rs"]
mod rules_file;

enum PayloadError {
    Malformed,
}
include!(concat!(env!("OUT_DIR"), "/client.rs"));

pub fn run() {
    let mut store = FirestoreState::new();
    let parent = decode::parse_parent("projects/p1/databases/(default)/documents").unwrap();
    for line in std::io::stdin().lock().lines() {
        let row: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let text = row[1].as_str().unwrap_or_default();
        let result = match row[0].as_str().unwrap() {
            "seed" => {
                let writes: Vec<_> = row[1]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|doc| FsWrite {
                        op: WriteOp::Set {
                            path: DocumentPath::from_resource_name(doc["name"].as_str().unwrap())
                                .unwrap(),
                            fields: doc["fields"]
                                .as_object()
                                .unwrap()
                                .iter()
                                .map(|(key, val)| {
                                    (
                                        key.clone(),
                                        decode::decode_value(&json::value_from_json(val).unwrap())
                                            .unwrap(),
                                    )
                                })
                                .collect(),
                            update_mask: None,
                        },
                        precondition: None,
                        transforms: vec![],
                    })
                    .collect();
                store
                    .commit(&writes, None, LogicalInstant::from_unix_seconds(1788004860))
                    .unwrap();
                json!(true)
            }
            "query" => {
                let raw = json::structured_query_from_json(&row[1]).unwrap();
                let query = decode::decode_structured_query_in(&parent, &raw, false).unwrap();
                let docs = store.run_query(&query, None).unwrap();
                let counts = store
                    .run_aggregation(&query, &[Aggregation::Count { up_to: None }], None)
                    .unwrap();
                let super::Value::Integer(count) = counts[0] else {
                    panic!()
                };
                json!([
                    docs.iter()
                        .map(|d| d.path.resource_name())
                        .collect::<Vec<_>>(),
                    count
                ])
            }
            "read" => {
                let rules = rules_file::compile(text).unwrap();
                json!(rules.can_read(
                    None,
                    &Path::root(),
                    None,
                    &Requester {
                        auth: &Json::Null,
                        now: row[2].as_i64().unwrap()
                    }
                ))
            }
            "upper" => json!(text.to_uppercase()),
            "lower" => json!(text.to_lowercase()),
            "index" => json!(lexical::tokenize_index(text)),
            "search" => json!(lexical::tokenize_query(text)),
            "json5" => json!(native_json5(text).is_ok()),
            "condition" => json!(condition_holds(
                text,
                row[2].as_object().unwrap(),
                row[3].as_str().unwrap()
            )),
            _ => panic!("unknown query probe"),
        };
        println!("{result}");
    }
}
