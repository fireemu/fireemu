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
            "wide" | "strict" => {
                use fireemu_adapter_grpc::gateway::{Gateway, Rejection};
                use fireemu_core_firestore::index::{IndexValidationPolicy, PlanningContext};
                use fireemu_core_types::edition::{FirestoreApiMode, FirestoreEdition};
                let strict = row[0] == "strict";
                let gateway = Gateway {
                    ctx: PlanningContext {
                        edition: FirestoreEdition::Standard,
                        api_mode: FirestoreApiMode::Native,
                        policy: if strict {
                            IndexValidationPolicy::Production
                        } else {
                            IndexValidationPolicy::Emulator
                        },
                    },
                    indexes: Default::default(),
                    enforce_limits: strict,
                };
                let status = |error: Rejection| match error.to_status().code() as i32 {
                    3 => json!("INVALID_ARGUMENT"),
                    9 => json!("FAILED_PRECONDITION"),
                    other => panic!("{other:?}"),
                };
                let raw = json::structured_query_from_json(&row[1]).unwrap();
                let decoded = decode::decode_structured_query_in(&parent, &raw, strict)
                    .map_err(Rejection::Decode);
                let query = decoded
                    .as_ref()
                    .map_err(Clone::clone)
                    .and_then(|q| gateway.validate_query(q));
                if strict {
                    query.map_or_else(status, |_| json!("OK"))
                } else {
                    let field = super::FieldPath::from_segments(["v"]).unwrap();
                    let ops = [
                        Aggregation::Count { up_to: None },
                        Aggregation::Sum(field.clone()),
                        Aggregation::Avg(field),
                    ];
                    let names = query.map_or_else(status, |q| {
                        let docs = store.run_query(&q.query, None).unwrap();
                        json!(docs
                            .iter()
                            .map(|d| d.path.resource_name())
                            .collect::<Vec<_>>())
                    });
                    let agg = decoded.and_then(|q| gateway.validate_aggregation_query(&q, &ops));
                    let fields = agg.map_or_else(status, |q| {
                        let values = match store.run_aggregation(&q.query, &ops, None) {
                            Ok(v) => v,
                            Err(
                                fireemu_core_firestore::store::FirestoreError::InvalidArgument(_),
                            ) => return json!("INVALID_ARGUMENT"),
                            Err(e) => panic!("{e:?}"),
                        };
                        json!(values
                            .iter()
                            .map(|v| json::value_to_json(&super::encode_pb_value(v)))
                            .collect::<Vec<_>>())
                    });
                    json!([names, fields])
                }
            }
            "rules" | "rules_jar" => {
                use fireemu_core_database::{
                    query::{OrderBy, QueryParams},
                    Limits, Node,
                };
                let rules = rules_file::compile(text)
                    .unwrap()
                    .with_jar_dialect(row[0] == "rules_jar");
                let args = row[2].as_array().unwrap();
                let parsed = |i: usize| {
                    fireemu_adapter_database::json_parse::parse_with_keys(&args[i].to_string())
                        .unwrap()
                        .0
                };
                let tree =
                    |i| Node::from_json(&parsed(i), &Path::root(), &Limits::default()).unwrap();
                let who = Requester {
                    auth: &parsed(0),
                    now: args[3].as_i64().unwrap(),
                };
                let path = Path::from_keys(["users", "alice"]);
                let indexes = rules.index_on(&path);
                let limit = args[4].as_u64().unwrap() as u32;
                let query = QueryParams::ordered_by(OrderBy::Child(Path::from_keys(["score"])))
                    .limit_to_first(limit);
                let allowed = if row[3] == "read" {
                    rules.can_read(tree(1).as_ref(), &path, (limit > 0).then_some(&query), &who)
                } else {
                    rules.can_write(tree(1).as_ref(), tree(2).as_ref(), &[path], &who)
                };
                json!([allowed, indexes])
            }
            "payload" => match native_json5(text) {
                Ok(value) => json!([true, value]),
                Err(_) => json!([false]),
            },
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
