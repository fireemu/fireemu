//! A named database that nothing declared in `firebase.json` (one created at run time) has no
//! Security Rules until some are set for it, and under `strict` its client requests are refused
//! as production refuses them: a database is governed only by its own `cloud.firestore` release,
//! never by the `(default)` database's (`conformance/fs-rules-production.json`, program
//! `fs-rules/named-database/releases`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use fireemu_adapter_grpc::decode::Parent;
use fireemu_adapter_grpc::gateway::Gateway;
use fireemu_adapter_grpc::local::LocalBackend;
use fireemu_adapter_grpc::rules::{LatestReader, Principal, RulesEnforcer, RulesLoadError};
use fireemu_core_auth::mfa::TotpPolicy;
use fireemu_core_auth::store::AuthStore;
use fireemu_core_firestore::index::{IndexSet, IndexValidationPolicy, PlanningContext};
use fireemu_core_firestore::path::DocumentPath;
use fireemu_core_rules::ast::LoneSurrogates;
use fireemu_core_rules::runtime::{LoadedRules, RulesetSlot};
use fireemu_core_session::clock::VirtualClock;
use fireemu_core_types::determinism::SplitMix64;
use fireemu_core_types::edition::{FirestoreApiMode, FirestoreEdition};
use fireemu_core_types::ids::{DatabaseId, ProjectId};
use fireemu_core_types::time::LogicalInstant;

const OPEN: &str = "service cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read, write: if true; } } }";
const CLOSED: &str = "service cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read, write: if false; } } }";

struct World {
    enforcer: RulesEnforcer,
    reader: LatestReader,
    project: ProjectId,
}

fn world(refuse_without_ruleset: bool, declared: &[(&str, &str)]) -> World {
    world_in(refuse_without_ruleset, declared, None)
}

fn world_in(
    refuse_without_ruleset: bool,
    declared: &[(&str, &str)],
    literals: Option<LoneSurrogates>,
) -> World {
    let gateway = Gateway {
        enforce_limits: true,
        ctx: PlanningContext {
            edition: FirestoreEdition::Standard,
            api_mode: FirestoreApiMode::Native,
            policy: IndexValidationPolicy::Production,
        },
        indexes: IndexSet::default(),
    };
    let clock = Arc::new(Mutex::new(VirtualClock::new(
        LogicalInstant::from_unix_seconds(1_788_004_860),
    )));
    let backend = Arc::new(LocalBackend::new(gateway, clock.clone(), 7));
    let auth = Arc::new(Mutex::new(AuthStore::new(
        "demo-app",
        SplitMix64::new(3),
        TotpPolicy::default(),
    )));
    let slots = declared
        .iter()
        .map(|(database, source)| {
            (
                (*database).to_owned(),
                Arc::new(RulesetSlot::new(LoadedRules::from_source(source).unwrap())),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let primary = RulesetSlot::new(LoadedRules::from_source(OPEN).unwrap());
    let primary = match literals {
        Some(literals) => primary.with_lone_surrogates(literals),
        None => primary,
    };
    let enforcer = RulesEnforcer::new(Arc::new(primary), auth, clock)
        .with_database_rules(slots)
        .with_refusal_without_ruleset(refuse_without_ruleset);
    let project = ProjectId::try_new("demo-app").unwrap();
    let reader = LatestReader {
        backend,
        parent: Parent {
            project: project.clone(),
            database: DatabaseId::default_database(),
            document: None,
        },
    };
    World {
        enforcer,
        reader,
        project,
    }
}

impl World {
    fn anonymous_get(&self, database: &str) -> bool {
        let database = DatabaseId::try_new(database).unwrap();
        let path = DocumentPath::parse(&self.project, &database, "items/a").unwrap();
        self.enforcer
            .authorize_get(&Principal::Anonymous, &path, None, &self.reader)
            .is_ok()
    }

    fn owner_get(&self, database: &str) -> bool {
        let database = DatabaseId::try_new(database).unwrap();
        let path = DocumentPath::parse(&self.project, &database, "items/a").unwrap();
        self.enforcer
            .authorize_get(&Principal::Owner, &path, None, &self.reader)
            .is_ok()
    }
}

#[test]
fn strict_refuses_a_database_that_has_no_rules_of_its_own() {
    let world = world(true, &[]);
    assert!(world.anonymous_get("(default)"));
    assert!(
        !world.anonymous_get("other"),
        "the (default) rules do not govern another database"
    );
    assert!(
        world.owner_get("other"),
        "the owner credential is not governed by rules"
    );
}

#[test]
fn a_database_declared_with_its_own_rules_keeps_them() {
    let world = world(true, &[("staging", CLOSED), ("open-db", OPEN)]);
    assert!(!world.anonymous_get("staging"));
    assert!(world.anonymous_get("open-db"));
    assert!(world.anonymous_get("(default)"));
}

#[test]
fn the_emulator_profile_keeps_the_default_rules_for_every_database() {
    let world = world(false, &[]);
    assert!(world.anonymous_get("other"));
}

#[test]
fn rules_set_for_a_database_apply_to_it_alone() {
    let world = world(true, &[]);
    world
        .enforcer
        .replace_database_source("other", OPEN)
        .unwrap();
    assert!(world.anonymous_get("other"));
    assert!(
        !world.anonymous_get("third"),
        "another database still has none"
    );
    world
        .enforcer
        .replace_database_source("other", CLOSED)
        .unwrap();
    assert!(!world.anonymous_get("other"));
    assert!(world.anonymous_get("(default)"), "(default) is untouched");
}

#[test]
fn rules_set_for_a_declared_database_replace_its_own() {
    let world = world(true, &[("staging", CLOSED)]);
    world
        .enforcer
        .replace_database_source("staging", OPEN)
        .unwrap();
    assert!(world.anonymous_get("staging"));
}

#[test]
fn rules_set_for_the_default_database_replace_the_default_rules() {
    let world = world(true, &[]);
    world
        .enforcer
        .replace_database_source("(default)", CLOSED)
        .unwrap();
    assert!(!world.anonymous_get("(default)"));
}

#[test]
fn a_source_that_does_not_compile_leaves_the_previous_rules_in_force() {
    let world = world(true, &[]);
    world
        .enforcer
        .replace_database_source("other", OPEN)
        .unwrap();
    let error = world
        .enforcer
        .replace_database_source("other", "service cloud.firestore {")
        .unwrap_err();
    assert!(matches!(error, RulesLoadError::Compile(_)));
    assert!(world.anonymous_get("other"));
    // A failed first load does not give the database rules either.
    let error = world
        .enforcer
        .replace_database_source("fresh", "not rules")
        .unwrap_err();
    assert!(matches!(error, RulesLoadError::Compile(_)));
    assert!(!world.anonymous_get("fresh"));
}

#[test]
fn a_deleted_database_gives_up_the_rules_set_for_it() {
    let world = world(true, &[]);
    world
        .enforcer
        .replace_database_source("other", OPEN)
        .unwrap();
    world.enforcer.forget_database_rules("other");
    assert!(!world.anonymous_get("other"));
    // Forgetting never touches the default rules or a declared database.
    world.enforcer.forget_database_rules("(default)");
    assert!(world.anonymous_get("(default)"));
}

/// `string-escape#esc-high`: production denies `"é🔥x"[1] == "\ud83d"`, the official emulator
/// allows it. A database created at run time takes the meaning of the profile of the primary
/// ruleset, not a default.
const LONE_ESCAPE: &str = r#"service cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read: if "é🔥x"[1] == "\ud83d"; } } }"#;

#[test]
fn a_runtime_database_takes_the_lone_surrogate_meaning_of_the_profile() {
    for (literals, allowed) in [
        (LoneSurrogates::Official, true),
        (LoneSurrogates::Production, false),
    ] {
        let world = world_in(false, &[], Some(literals));
        world
            .enforcer
            .replace_database_source("other", LONE_ESCAPE)
            .unwrap();
        assert_eq!(world.anonymous_get("other"), allowed, "{literals:?}");
        world
            .enforcer
            .replace_database_source("(default)", LONE_ESCAPE)
            .unwrap();
        assert_eq!(world.anonymous_get("(default)"), allowed, "{literals:?}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn named_database_only_rules_enforces_owner_only_surfaces_in_rest_and_grpc() {
    use fireemu_adapter_grpc::rest::{json_syntax::KeyOrder, RestRequest, RestState};
    use fireemu_adapter_grpc::service::GatewayService;
    use fireemu_proto_firestore::google::firestore::v1::{
        self as pb, firestore_server::Firestore as _,
    };
    use serde_json::json;
    use tonic::Request;

    for (strict, default_allowed_for_anon) in [(false, true), (true, false)] {
        let gateway = Gateway {
            enforce_limits: strict,
            ctx: PlanningContext {
                edition: FirestoreEdition::Enterprise,
                api_mode: FirestoreApiMode::Native,
                policy: if strict {
                    IndexValidationPolicy::Production
                } else {
                    IndexValidationPolicy::Emulator
                },
            },
            indexes: IndexSet::default(),
        };
        let clock = Arc::new(Mutex::new(VirtualClock::new(
            LogicalInstant::from_unix_seconds(1_788_004_860),
        )));
        let backend = Arc::new(
            LocalBackend::new(gateway.clone(), clock.clone(), 7)
                .with_declared_databases(["named-one".to_owned()]),
        );
        let auth = Arc::new(Mutex::new(AuthStore::new(
            "demo-app",
            SplitMix64::new(3),
            TotpPolicy::default(),
        )));
        // `(default)` has no rules; only `named-one` has deny rules.
        let named = Arc::new(RulesetSlot::new(LoadedRules::from_source(CLOSED).unwrap()));
        let primary = Arc::new(named.empty_like());
        let enforcer = Arc::new(
            RulesEnforcer::new(primary, auth, clock)
                .with_database_rules(BTreeMap::from([("named-one".to_owned(), named)]))
                .with_refusal_without_ruleset(strict),
        );

        assert_eq!(
            enforcer
                .require_owner(&Principal::Anonymous, "named-one", "ListCollectionIds")
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert!(enforcer
            .require_owner(&Principal::Owner, "named-one", "ListCollectionIds")
            .is_ok());
        assert_eq!(
            enforcer
                .require_owner(&Principal::Anonymous, "(default)", "ListCollectionIds")
                .is_ok(),
            default_allowed_for_anon
        );

        let rest = RestState {
            local: backend.clone(),
            gateway: Arc::new(gateway.clone()),
            rules: Some(enforcer.clone()),
            control_token: None,
            app_check: None,
        };
        let rest_call = |db: &str, suffix: &str, body: serde_json::Value, owner: bool| {
            rest.handle(&RestRequest {
                method: "POST".to_owned(),
                path: format!("/v1/projects/demo-app/databases/{db}/documents{suffix}"),
                query: String::new(),
                authorization: owner.then(|| "Bearer owner".to_owned()),
                origin: None,
                remote_peer: false,
                browser_metadata: false,
                app_check: Vec::new(),
                body,
                batch_field_order: Vec::new(),
                key_order: KeyOrder::default(),
            })
            .status
        };
        // Seed both databases so owner calls return 200.
        for db in ["(default)", "named-one"] {
            assert_eq!(
                rest.handle(&RestRequest {
                    method: "PATCH".to_owned(),
                    path: format!("/v1/projects/demo-app/databases/{db}/documents/items/a"),
                    query: String::new(),
                    authorization: Some("Bearer owner".to_owned()),
                    origin: None,
                    remote_peer: false,
                    browser_metadata: false,
                    app_check: Vec::new(),
                    body: json!({"fields": {"k": {"stringValue": "v"}}}),
                    batch_field_order: Vec::new(),
                    key_order: KeyOrder::default(),
                })
                .status,
                200,
                "seed {db} strict={strict}"
            );
        }
        let rest_cases = [
            (":listCollectionIds", json!({})),
            (
                ":partitionQuery",
                json!({"structuredQuery": {"from": [{"collectionId": "items", "allDescendants": true}]}, "partitionCount": 2}),
            ),
            (":batchWrite", json!({"writes": []})),
            (
                ":executePipeline",
                json!({"structuredPipeline": {"pipeline": {"stages": [{"name": "collection", "args": [{"referenceValue": "/items"}]}]}}}),
            ),
        ];
        for (suffix, body) in &rest_cases {
            assert_eq!(
                rest_call("named-one", suffix, body.clone(), false),
                403,
                "REST anon named-one {suffix} strict={strict}"
            );
            assert_eq!(
                rest_call("named-one", suffix, body.clone(), true),
                200,
                "REST owner named-one {suffix} strict={strict}"
            );
            let expected_default = if default_allowed_for_anon { 200 } else { 403 };
            assert_eq!(
                rest_call("(default)", suffix, body.clone(), false),
                expected_default,
                "REST anon (default) {suffix} strict={strict}"
            );
        }

        let service = GatewayService::local(gateway, backend).with_rules(enforcer);
        let named_db = "projects/demo-app/databases/named-one";
        let named_docs = format!("{named_db}/documents");
        assert_eq!(
            service
                .list_collection_ids(Request::new(pb::ListCollectionIdsRequest {
                    parent: named_docs.clone(),
                    ..Default::default()
                }))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            service
                .partition_query(Request::new(pb::PartitionQueryRequest {
                    parent: named_docs.clone(),
                    partition_count: 2,
                    query_type: Some(pb::partition_query_request::QueryType::StructuredQuery(
                        pb::StructuredQuery {
                            from: vec![pb::structured_query::CollectionSelector {
                                collection_id: "items".to_owned(),
                                all_descendants: true,
                            }],
                            ..Default::default()
                        }
                    )),
                    ..Default::default()
                }))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            service
                .batch_write(Request::new(pb::BatchWriteRequest {
                    database: named_db.to_owned(),
                    ..Default::default()
                }))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            service
                .execute_pipeline(Request::new(pb::ExecutePipelineRequest {
                    database: named_db.to_owned(),
                    ..Default::default()
                }))
                .await
                .err()
                .expect("expected permission denied")
                .code(),
            tonic::Code::PermissionDenied
        );
        let mut owner_req = Request::new(pb::ListCollectionIdsRequest {
            parent: named_docs,
            ..Default::default()
        });
        owner_req
            .metadata_mut()
            .insert("authorization", "Bearer owner".parse().unwrap());
        assert!(service.list_collection_ids(owner_req).await.is_ok());

        let default_list = service
            .list_collection_ids(Request::new(pb::ListCollectionIdsRequest {
                parent: "projects/demo-app/databases/(default)/documents".to_owned(),
                ..Default::default()
            }))
            .await;
        assert_eq!(default_list.is_ok(), default_allowed_for_anon);
    }
}
