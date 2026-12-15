//! Integration tests for Firestore pipeline union child limits.

use std::sync::{Arc, Mutex};

use fireemu_adapter_grpc::gateway::Gateway;
use fireemu_adapter_grpc::local::LocalBackend;
use fireemu_adapter_grpc::rest::json_syntax::KeyOrder;
use fireemu_adapter_grpc::rest::{RestRequest, RestState};
use fireemu_core_firestore::index::{IndexSet, IndexValidationPolicy, PlanningContext};
use fireemu_core_session::clock::VirtualClock;
use fireemu_core_types::edition::{FirestoreApiMode, FirestoreEdition};
use fireemu_core_types::time::LogicalInstant;
use serde_json::{json, Value};

const DOCS: &str = "projects/demo-app/databases/(default)/documents";

fn state() -> RestState {
    let clock = Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::from_nanos(
        1_700_000_000_000_000_000,
    ))));
    let gateway = Gateway {
        enforce_limits: false,
        ctx: PlanningContext {
            edition: FirestoreEdition::Enterprise,
            api_mode: FirestoreApiMode::Native,
            policy: IndexValidationPolicy::Emulator,
        },
        indexes: IndexSet::default(),
    };
    RestState {
        local: Arc::new(LocalBackend::new(gateway.clone(), clock, 7)),
        gateway: Arc::new(gateway),
        rules: None,
        app_check: None,
        control_token: None,
    }
}

fn call(s: &RestState, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let r = s.handle(&RestRequest {
        method: method.to_owned(),
        path: format!("/v1/{path}"),
        query: String::new(),
        authorization: Some("Bearer owner".to_owned()),
        origin: None,
        remote_peer: false,
        browser_metadata: false,
        app_check: Vec::new(),
        body: body.clone(),
        batch_field_order: Vec::new(),
        key_order: KeyOrder::default(),
    });
    (r.status, r.body)
}

#[test]
fn union_limits_apply_to_each_child_in_stage_order() {
    let s = state();
    for (name, n) in [("a/x", 9), ("b/x", 1), ("b/y", 2), ("b/z", 3)] {
        assert_eq!(
            call(
                &s,
                "PATCH",
                &format!("{DOCS}/{name}"),
                &json!({"fields":{"n":{"integerValue":n.to_string()}}})
            )
            .0,
            200
        );
    }
    let collection =
        |name: &str| json!({"name":"collection","args":[{"referenceValue":format!("/{name}")}]});
    let union =
        |stages: Vec<Value>| json!({"name":"union","args":[{"pipelineValue":{"stages":stages}}]});
    let limit = |n: u32| json!({"name":"limit","args":[{"integerValue":n.to_string()}]});
    let sort = json!({"name":"sort","args":[{"mapValue":{"fields":{"direction":{"stringValue":"ascending"},"expression":{"fieldReferenceValue":"n"}}}}]});
    let filter = json!({"name":"where","args":[{"functionValue":{"name":"equal","args":[{"fieldReferenceValue":"n"},{"integerValue":"2"}]}}]});
    let run = |stages: Vec<Value>| {
        let (status, body) = call(
            &s,
            "POST",
            &format!("{DOCS}:executePipeline"),
            &json!({"structuredPipeline":{"pipeline":{"stages":stages}}}),
        );
        assert_eq!(status, 200, "{body}");
        body.as_array()
            .unwrap()
            .iter()
            .flat_map(|r| r["results"].as_array().into_iter().flatten())
            .map(|r| {
                r["fields"]["n"]["integerValue"]
                    .as_str()
                    .unwrap()
                    .parse::<i64>()
                    .unwrap()
            })
            .collect::<Vec<_>>()
    };
    let b = run(vec![collection("b")]);
    assert_eq!(b.len(), 3);
    let mut expected = vec![9, b[0], b[1]];
    expected.extend([2, 2]);
    assert_eq!(
        run(vec![
            collection("a"),
            union(vec![collection("b"), limit(2)]),
            union(vec![collection("b"), limit(0)]),
            union(vec![collection("b"), filter, limit(1)]),
            union(vec![
                collection("b"),
                sort,
                json!({"name":"select","args":[{"mapValue":{"fields":{"n":{"fieldReferenceValue":"n"}}}}]}),
                json!({"name":"offset","args":[{"integerValue":"1"}]}),
                limit(1)
            ])
        ]),
        expected
    );
    assert_eq!(
        run(vec![
            collection("a"),
            union(vec![
                collection("a"),
                union(vec![collection("b")]),
                limit(1)
            ])
        ]),
        vec![9, 9]
    );
}
