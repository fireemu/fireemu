//! Control API: rules hot reload, session reset hooks, origin guard.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use fireemu_adapter_http::control::{
    handle, handle_with, ControlState, PublishEventError, RemoteConfigPublication, ResourceHook,
    SnapshotHook, SnapshotPart, TransitionFailure, MAX_SNAPSHOTS_PER_SESSION,
};
use fireemu_adapter_http::identity_toolkit::RequestHeaders;
use fireemu_core_rules::runtime::RulesetSlot;
use fireemu_core_session::barrier::AdmissionBarrier;
use fireemu_core_session::clock::VirtualClock;
use fireemu_core_session::tenancy::Scope;
use fireemu_core_types::edition::FirestoreEdition;
use fireemu_core_types::resources::{Gauge, RetentionRoot, RootBudget, ServiceResources, Unit};
use fireemu_core_types::time::LogicalInstant;
use serde_json::{json, Value};

fn state(counter: Arc<AtomicUsize>) -> ControlState {
    ControlState {
        clock: Arc::new(Mutex::new(VirtualClock::new(
            LogicalInstant::from_unix_seconds(1_788_004_860),
        ))),
        require_demo_prefix: true,
        edition: FirestoreEdition::Standard,
        capabilities: json!({"schemaVersion": 1}).into(),
        rules: Arc::new(RulesetSlot::default()),
        database_rules: std::collections::BTreeMap::new(),
        runtime_database_rules: Arc::new(std::sync::RwLock::new(std::collections::BTreeMap::new())),
        storage_rules: Arc::new(fireemu_adapter_http::storage::StorageRulesRegistry::default()),
        reset_hooks: vec![Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })],
        functions: None,
        broker: None,
        control_token: "test-token".to_owned(),
        app_check: None,
        firestore_listen_expiry: None,
        firestore_missing_indexes: None,
        rules_replay: None,
        require_control_token: false,
        remote_config: fireemu_adapter_http::remote_config::RemoteConfigSettings::default(),
        calendar_zones: None,
        barrier: None,
        snapshot_hooks: Vec::new(),
        snapshots: Mutex::new(std::collections::BTreeMap::new()),
        faults: Some(Arc::new(fireemu_core_session::fault::FaultRegistry::new())),
        text_indexes: Arc::new(Mutex::new(
            fireemu_core_firestore::text_index::TextIndexCatalog::default(),
        )),
        default_project: "demo-app".to_owned(),
        tenancy: Arc::new(RwLock::new(fireemu_core_session::tenancy::Tenancy::new(
            "demo-app",
        ))),
        sessions: Mutex::new(std::collections::BTreeMap::from([(
            "default".to_owned(),
            "demo-app".to_owned(),
        )])),
        project_hooks: None,
        resource_hooks: Vec::new(),
    }
}

#[test]
fn checked_clock_set_rejection_is_reported_even_when_rewinds_are_allowed() {
    let state = state(Arc::new(AtomicUsize::new(0)));
    let before = {
        let mut clock = state.clock.lock().unwrap();
        let now = clock.now_for_test();
        clock.restrict_range(now, now).unwrap();
        clock.snapshot()
    };
    let response = handle(
        &state,
        "POST",
        "/v1/sessions/default/clock:set",
        &json!({"instant":"2027-01-01T00:00:00Z","allowBackwards":true}),
    );
    assert_eq!(response.status, 400, "{}", response.body);
    assert_eq!(state.clock.lock().unwrap().snapshot(), before);
}

#[test]
fn rules_can_be_loaded_replaced_and_dropped_at_runtime() {
    let s = state(Arc::new(AtomicUsize::new(0)));
    let r = handle(&s, "GET", "/v1/rules", &json!({}));
    assert_eq!(r.body["loaded"], false);
    let bad = handle(
        &s,
        "PUT",
        "/v1/rules",
        &json!({"source": "service cloud.firestore { match"}),
    );
    assert_eq!(bad.status, 400);
    let good = handle(
        &s,
        "PUT",
        "/v1/rules",
        &json!({"source": "rules_version = '2';\nservice cloud.firestore { match /databases/{d}/documents { match /{doc=**} { allow read: if true; } } }"}),
    );
    assert_eq!(good.status, 200, "{}", good.body);
    assert!(s.rules.snapshot().unwrap().is_loaded());
    assert_eq!(
        handle(&s, "GET", "/v1/rules", &json!({})).body["loaded"],
        true
    );
    assert_eq!(handle(&s, "DELETE", "/v1/rules", &json!({})).status, 200);
    assert!(!s.rules.snapshot().unwrap().is_loaded());
}

#[test]
fn session_reset_runs_every_hook_and_foreign_origins_are_refused() {
    let counter = Arc::new(AtomicUsize::new(0));
    let s = state(counter.clone());
    let r = handle(&s, "POST", "/v1/sessions/default/reset", &json!({}));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    let foreign = RequestHeaders {
        origin: Some("https://evil.example".to_owned()),
        ..RequestHeaders::default()
    };
    assert_eq!(
        handle_with(
            &s,
            "POST",
            "/v1/sessions/default/reset",
            &foreign,
            &json!({})
        )
        .status,
        403
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    let local = RequestHeaders {
        origin: Some("http://127.0.0.1:5173".to_owned()),
        ..RequestHeaders::default()
    };
    assert_eq!(
        handle_with(&s, "GET", "/health/live", &local, &json!({})).status,
        200
    );
}

#[test]
fn browser_requests_need_the_control_token_on_privileged_routes() {
    let counter = Arc::new(AtomicUsize::new(0));
    let s = state(counter.clone());
    let page = RequestHeaders {
        origin: Some("http://localhost:5173".to_owned()),
        ..RequestHeaders::default()
    };
    // A page on localhost cannot reset or move the clock without the token.
    let r = handle_with(&s, "POST", "/v1/sessions/default/reset", &page, &json!({}));
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(counter.load(Ordering::SeqCst), 0);
    let r = handle_with(
        &s,
        "POST",
        "/v1/sessions/default/clock:advance",
        &page,
        &json!({"seconds": 1}),
    );
    assert_eq!(r.status, 403);
    // Reads stay open to pages; the token unlocks the rest.
    assert_eq!(
        handle_with(&s, "GET", "/v1/sessions/default", &page, &json!({})).status,
        200
    );
    let with_token = RequestHeaders {
        origin: Some("http://localhost:5173".to_owned()),
        authorization: Some("Bearer test-token".to_owned()),
        ..RequestHeaders::default()
    };
    let r = handle_with(
        &s,
        "POST",
        "/v1/sessions/default/reset",
        &with_token,
        &json!({}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    // Command-line clients on loopback (no Origin) are not asked for it.
    assert_eq!(
        handle(&s, "POST", "/v1/sessions/default/reset", &json!({})).status,
        200
    );
}

/// A hook whose state is a string; restore reports what it was given.
struct Slot(Mutex<String>);

impl fireemu_adapter_http::control::SnapshotHook for Slot {
    fn name(&self) -> &'static str {
        "slot"
    }
    fn capture(&self, _: &Scope) -> Result<SnapshotPart, TransitionFailure> {
        Ok(Arc::new(self.0.lock().unwrap().clone()))
    }
    fn validate(&self, _: &Scope, part: &SnapshotPart) -> Result<(), TransitionFailure> {
        part.downcast_ref::<String>()
            .map(|_| ())
            .ok_or_else(|| TransitionFailure::new("slot", "not a string"))
    }
    fn restore(&self, _: &Scope, part: &SnapshotPart) -> Result<(), TransitionFailure> {
        let value = part
            .downcast_ref::<String>()
            .ok_or_else(|| TransitionFailure::new("slot", "not a string"))?;
        self.0.lock().unwrap().clone_from(value);
        Ok(())
    }
}

#[test]
fn snapshots_capture_every_part_and_restore_them_atomically() {
    let slot = Arc::new(Slot(Mutex::new("one".to_owned())));
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.snapshot_hooks = vec![slot.clone()];
    let bad = handle(&s, "POST", "/v1/sessions/default/snapshots", &json!({}));
    assert_eq!(bad.status, 400);
    let bad = handle(
        &s,
        "POST",
        "/v1/sessions/default/snapshots",
        &json!({"name": "no spaces here"}),
    );
    assert_eq!(bad.status, 400);
    let r = handle(
        &s,
        "POST",
        "/v1/sessions/default/snapshots",
        &json!({"name": "base"}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["parts"], json!(["slot"]));
    assert_eq!(r.body["replaced"], false);
    *slot.0.lock().unwrap() = "two".to_owned();
    let list = handle(&s, "GET", "/v1/sessions/default/snapshots", &json!({}));
    assert_eq!(list.body["snapshots"][0]["name"], "base");
    let r = handle(
        &s,
        "POST",
        "/v1/sessions/default/snapshots/base:restore",
        &json!({}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(*slot.0.lock().unwrap(), "one");
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots/nothing:restore",
            &json!({})
        )
        .status,
        404
    );
    // Overwriting keeps one entry; deleting removes it.
    *slot.0.lock().unwrap() = "three".to_owned();
    let r = handle(
        &s,
        "POST",
        "/v1/sessions/default/snapshots",
        &json!({"name": "base"}),
    );
    assert_eq!(r.body["replaced"], true);
    assert_eq!(
        handle(
            &s,
            "DELETE",
            "/v1/sessions/default/snapshots/base",
            &json!({})
        )
        .status,
        200
    );
    assert_eq!(
        handle(
            &s,
            "DELETE",
            "/v1/sessions/default/snapshots/base",
            &json!({})
        )
        .status,
        404
    );
    assert!(
        handle(&s, "GET", "/v1/sessions/default/snapshots", &json!({})).body["snapshots"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

/// A hook whose captured part is a byte weight: `retained_bytes` returns whatever the store
/// held at capture time, so a test can steer a session's estimated retained bytes.
struct Weighed(Mutex<u64>);

impl SnapshotHook for Weighed {
    fn name(&self) -> &'static str {
        "weighed"
    }
    fn capture(&self, _: &Scope) -> Result<SnapshotPart, TransitionFailure> {
        Ok(Arc::new(*self.0.lock().unwrap()))
    }
    fn validate(&self, _: &Scope, part: &SnapshotPart) -> Result<(), TransitionFailure> {
        part.downcast_ref::<u64>()
            .map(|_| ())
            .ok_or_else(|| TransitionFailure::new("weighed", "not a u64"))
    }
    fn restore(&self, _: &Scope, _: &SnapshotPart) -> Result<(), TransitionFailure> {
        Ok(())
    }
    fn retained_bytes(&self, part: &SnapshotPart) -> u64 {
        part.downcast_ref::<u64>().copied().unwrap_or(0)
    }
}

/// `SNAP-MEM-01`: the per-session byte budget refuses a new name whose parts would exceed it
/// and changes nothing, while a capture that fits reports its bytes; replacing a retained name
/// accounts for the bytes it releases, and the reported bytes drop when a snapshot is deleted.
#[test]
fn the_snapshot_byte_budget_accounts_for_replacements_and_tracks_deletions() {
    use fireemu_adapter_http::control::MAX_SNAPSHOT_BYTES_PER_SESSION as LIMIT;

    let weighed = Arc::new(Weighed(Mutex::new(0)));
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.snapshot_hooks = vec![weighed.clone()];

    let capture = |s: &ControlState, name: &str| {
        handle(
            s,
            "POST",
            "/v1/sessions/default/snapshots",
            &json!({ "name": name }),
        )
    };

    // A capture that fits reports its bytes and the session total.
    *weighed.0.lock().unwrap() = 1_000;
    let r = capture(&s, "small");
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["bytes"], 1_000);
    assert_eq!(r.body["retainedBytes"], 1_000);
    assert_eq!(r.body["byteLimit"], LIMIT);

    let listing = handle(&s, "GET", "/v1/sessions/default/snapshots", &json!({}));
    assert_eq!(listing.body["retainedBytes"], 1_000);
    assert_eq!(listing.body["remainingBytes"], LIMIT - 1_000);
    assert_eq!(listing.body["snapshots"][0]["bytes"], 1_000);

    // A new name whose parts would blow the budget is refused and changes nothing.
    *weighed.0.lock().unwrap() = LIMIT + 1;
    let r = capture(&s, "huge");
    assert_eq!(r.status, 429, "{}", r.body);
    let listing = handle(&s, "GET", "/v1/sessions/default/snapshots", &json!({}));
    assert_eq!(
        listing.body["retained"], 1,
        "the refused capture retained nothing"
    );
    assert_eq!(
        listing.body["retainedBytes"], 1_000,
        "the session is unchanged"
    );

    // Replacing a name cannot bypass the byte budget and leaves the old snapshot intact.
    let r = capture(&s, "small");
    assert_eq!(r.status, 429, "{}", r.body);
    let listing = handle(&s, "GET", "/v1/sessions/default/snapshots", &json!({}));
    assert_eq!(listing.body["retainedBytes"], 1_000);

    // The old snapshot's allocation is subtracted before a fitting replacement is checked.
    *weighed.0.lock().unwrap() = LIMIT;
    let r = capture(&s, "small");
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["replaced"], true);
    assert_eq!(r.body["bytes"], LIMIT);
    // The replacement fills the budget, so a fresh name is refused.
    *weighed.0.lock().unwrap() = 1;
    assert_eq!(capture(&s, "another").status, 429);

    // Deleting the snapshot releases its bytes: the reported total drops back to zero.
    let del = handle(
        &s,
        "DELETE",
        "/v1/sessions/default/snapshots/small",
        &json!({}),
    );
    assert_eq!(del.status, 200, "{}", del.body);
    assert_eq!(del.body["retainedBytes"], 0);
    let listing = handle(&s, "GET", "/v1/sessions/default/snapshots", &json!({}));
    assert_eq!(listing.body["retainedBytes"], 0);
    assert_eq!(listing.body["remainingBytes"], LIMIT);
}

#[test]
fn fault_plans_are_validated_installed_reported_and_removed() {
    let s = state(Arc::new(AtomicUsize::new(0)));
    for bad in [
        json!({}),
        json!({"rules": [{"match": {"operation": "firestore.nothing"}, "action": {"type": "timeout"}}]}),
        json!({"rules": [{"match": {"operation": "firestore.commit", "nth": 0}, "action": {"type": "timeout"}}]}),
        json!({"rules": [{"match": {"operation": "firestore.commit"}, "action": {"type": "returnError"}}]}),
        json!({"rules": [{"match": {"operation": "functions.invoke"}, "action": {"type": "explode"}}]}),
        json!({"rules": [{"match": {"operation": "functions.deliver"}, "action": {"type": "duplicate", "count": 1000}}]}),
    ] {
        let r = handle(&s, "PUT", "/v1/sessions/default/faultPlan", &bad);
        assert_eq!(r.status, 400, "{bad}");
    }
    let plan = json!({"seed": 7, "rules": [
        {"match": {"operation": "firestore.commit", "nth": 3}, "action": {"type": "returnError", "code": "ABORTED"}},
        {"match": {"operation": "functions.invoke", "function": "flaky"}, "action": {"type": "crashRunner"}},
        {"match": {"operation": "functions.deliver", "eventType": "google.cloud.storage.object.v1.finalized"}, "action": {"type": "duplicate", "count": 2}}
    ]});
    let r = handle(&s, "PUT", "/v1/sessions/default/faultPlan", &plan);
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["rules"], 3);
    // Something fires: the adapters would call decide; here through the shared state.
    s.faults
        .as_ref()
        .unwrap()
        .for_project("demo-app")
        .lock()
        .unwrap()
        .decide("firestore.commit", None, None);
    let r = handle(&s, "GET", "/v1/sessions/default/faultPlan", &json!({}));
    assert_eq!(r.body["plan"]["seed"], 7);
    assert_eq!(r.body["plan"]["rules"][0]["match"]["nth"], 3);
    assert_eq!(r.body["plan"]["rules"][2]["action"]["count"], 2);
    assert_eq!(r.body["counters"]["firestore.commit"], 1);
    assert!(r.body["fired"].as_array().unwrap().is_empty());
    let r = handle(&s, "DELETE", "/v1/sessions/default/faultPlan", &json!({}));
    assert_eq!(r.status, 200);
    let r = handle(&s, "GET", "/v1/sessions/default/faultPlan", &json!({}));
    assert!(r.body["plan"].is_null());
}

type FunctionCalls = Vec<(String, Vec<Value>)>;

#[derive(Default)]
struct FakeFunctions {
    calls: Arc<Mutex<FunctionCalls>>,
    refusal: Mutex<Option<PublishEventError>>,
    cancelled: Arc<AtomicUsize>,
    reset_barrier: Option<Arc<AdmissionBarrier>>,
    reset_refused: Mutex<Option<bool>>,
    /// Whether a reset was refused while the publication was enqueued.
    publish_refused: Arc<Mutex<Option<bool>>>,
}

struct FakeRemoteConfigPublication {
    calls: Arc<Mutex<FunctionCalls>>,
    cancelled: Arc<AtomicUsize>,
    version: Option<Value>,
    reset_barrier: Option<Arc<AdmissionBarrier>>,
    publish_refused: Arc<Mutex<Option<bool>>>,
}

impl RemoteConfigPublication for FakeRemoteConfigPublication {
    fn publish(mut self: Box<Self>) {
        if let Some(barrier) = &self.reset_barrier {
            *self.publish_refused.lock().unwrap() = Some(barrier.try_exclusive().is_none());
        }
        self.calls.lock().unwrap().push((
            "remoteConfigVersion".into(),
            vec![self.version.take().unwrap()],
        ));
    }
}

impl Drop for FakeRemoteConfigPublication {
    fn drop(&mut self) {
        if self.version.is_some() {
            self.cancelled.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl fireemu_adapter_http::control::FunctionsHook for FakeFunctions {
    fn reserve_remote_config_version(
        &self,
        version: &Value,
    ) -> Result<Box<dyn RemoteConfigPublication>, PublishEventError> {
        let publication = Box::new(FakeRemoteConfigPublication {
            calls: self.calls.clone(),
            cancelled: self.cancelled.clone(),
            version: Some(version.clone()),
            reset_barrier: self.reset_barrier.clone(),
            publish_refused: self.publish_refused.clone(),
        });
        if let Some(barrier) = &self.reset_barrier {
            *self.reset_refused.lock().unwrap() = Some(barrier.try_exclusive().is_none());
        }
        if let Some(error) = *self.refusal.lock().unwrap() {
            // Simulate rejecting admission after obtaining a provisional publication.
            return Err(error);
        }
        Ok(publication)
    }

    fn publish_remote_config(
        &self,
        body: &Value,
    ) -> Result<usize, fireemu_adapter_http::control::PublishEventError> {
        match body["failure"].as_str() {
            Some("invalid") => Err(PublishEventError::Invalid),
            Some("capacity") => Err(PublishEventError::Capacity),
            Some("unavailable") => Err(PublishEventError::Unavailable),
            _ => {
                self.calls
                    .lock()
                    .unwrap()
                    .push(("remoteConfig".into(), vec![body.clone()]));
                Ok(2)
            }
        }
    }

    fn on_clock_changed(&self) {}
    fn run_schedule(
        &self,
        function: &str,
    ) -> Result<(), fireemu_adapter_http::control::RunScheduleError> {
        use fireemu_adapter_http::control::RunScheduleError;
        match function {
            "full" => Err(RunScheduleError::Capacity(
                "the functions event queue is at capacity".to_owned(),
            )),
            "busy" => Err(RunScheduleError::Refused(
                "a run is already queued".to_owned(),
            )),
            "nosuch" => Err(RunScheduleError::Refused(
                "unknown function \"nosuch\"".to_owned(),
            )),
            _ => Ok(()),
        }
    }
    fn is_task_queue(&self, function: &str) -> bool {
        function == "queue"
    }
    fn run_tasks_now(&self, _function: &str, task: Option<&str>) -> usize {
        // Two tasks wait: `a` and `b`.
        match task {
            None => 2,
            Some("a" | "b") => 1,
            Some(_) => 0,
        }
    }
    fn is_idle(&self) -> bool {
        true
    }
    fn idle_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::new(tokio::sync::Notify::new())
    }
    fn status(&self) -> Value {
        json!({})
    }
    fn publish(
        &self,
        topic: &str,
        messages: &[Value],
    ) -> Result<Vec<String>, fireemu_adapter_http::control::PublishMessagesError> {
        self.calls
            .lock()
            .unwrap()
            .push((topic.to_owned(), messages.to_vec()));
        Ok(messages.iter().map(|_| "m".to_owned()).collect())
    }
    fn project(&self) -> String {
        "demo-app".to_owned()
    }
}

#[test]
fn pubsub_publish_routes_check_the_project_and_the_message_shape() {
    let published = Arc::new(FakeFunctions::default());
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.functions = Some(published.clone());
    let ok =
        json!({"messages": [{"data": "aGVsbG8=", "attributes": {"k": "v"}, "orderingKey": "k1"}]});
    assert_eq!(
        handle(&s, "POST", "/v1/projects/demo-app/topics/jobs:publish", &ok).status,
        200
    );
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/projects/other-app/topics/jobs:publish",
            &ok
        )
        .status,
        404
    );
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions/default/pubsub/topics/jobs:publish",
            &ok
        )
        .status,
        200
    );
    for bad in [
        json!({"messages": [{"data": "not base64!"}]}),
        json!({"messages": [{"data": "aGVsbG8=", "orderingKey": 5}]}),
        json!({"messages": [{"data": "aGVsbG8=", "attributes": {"k": 1}}]}),
        json!({"messages": "x"}),
    ] {
        assert_eq!(
            handle(
                &s,
                "POST",
                "/v1/projects/demo-app/topics/jobs:publish",
                &bad
            )
            .status,
            400,
            "{bad}"
        );
    }
    // A `json` value is encoded for the function.
    let r = handle(
        &s,
        "POST",
        "/v1/projects/demo-app/topics/jobs:publish",
        &json!({"messages": [{"json": {"a": 1}}]}),
    );
    assert_eq!(r.status, 200);
    let calls = published.calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2].1[0]["data"], "eyJhIjoxfQ==");
}

struct TextBuildSource(Arc<Mutex<Vec<fireemu_core_firestore::store::Document>>>);

impl fireemu_adapter_http::control::ProjectHooks for TextBuildSource {
    fn create(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn reset_scope(&self, _: &Scope) -> Result<(), TransitionFailure> {
        Ok(())
    }
    fn remove(&self, _: &str) -> Result<(), TransitionFailure> {
        Ok(())
    }
    fn text_index_documents(
        &self,
        _: &str,
        _: &str,
    ) -> Result<Vec<fireemu_core_firestore::store::Document>, String> {
        Ok(self.0.lock().unwrap().clone())
    }
}

fn text_build_document(id: &str, title: &str) -> fireemu_core_firestore::store::Document {
    fireemu_core_firestore::store::Document {
        path: fireemu_core_firestore::path::DocumentPath::parse(
            &fireemu_core_types::ids::ProjectId::try_new("demo-app").unwrap(),
            &fireemu_core_types::ids::DatabaseId::try_new("(default)").unwrap(),
            &format!("products/{id}"),
        )
        .unwrap(),
        fields: std::collections::BTreeMap::from([(
            "title".to_owned(),
            fireemu_core_firestore::value::Value::String(title.to_owned()),
        )]),
        create_time: LogicalInstant::from_unix_seconds(1),
        update_time: LogicalInstant::from_unix_seconds(1),
        version: fireemu_core_firestore::store::CommitVersion::from_value(1),
    }
}

#[test]
fn text_index_backfill_uses_real_bounded_batches_and_reconciles_latest_source() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.edition = FirestoreEdition::Enterprise;
    let documents = Arc::new(Mutex::new(vec![
        text_build_document("a", "old"),
        text_build_document("b", "removed"),
    ]));
    s.project_hooks = Some(Arc::new(TextBuildSource(documents.clone())));
    let base = "/v1/sessions/default/firestore/text-indexes";
    let definition = json!({"index": {
        "name": "projects/demo-app/databases/(default)/collectionGroups/products/indexes/backfill",
        "queryScope": "COLLECTION", "apiScope": "ANY_API",
        "fields": [{"fieldPath": "title", "searchConfig": {"textSpec": {"indexSpecs": [{"indexType": "TOKENIZED", "matchType": "MATCH_GLOBALLY"}]}}}],
        "searchIndexOptions": {"textLanguage": "en", "textLanguageOverrideFieldPath": ""}
    }, "xFirebaseTestd": {"state": "CREATING", "buildPolicy": "synchronous"}});
    assert_eq!(handle(&s, "POST", base, &definition).status, 200);
    let step = handle(
        &s,
        "POST",
        &format!("{base}/backfill:advanceBackfill"),
        &json!({"batchSize":1}),
    );
    assert_eq!(step.status, 200, "{}", step.body);
    assert_eq!(step.body["state"], "CREATING");
    assert_eq!(step.body["build"]["processedDocuments"], 1);
    assert_eq!(step.body["build"]["totalDocuments"], 2);
    assert_eq!(step.body["build"]["indexedDocuments"], 1);
    *documents.lock().unwrap() = vec![
        text_build_document("a", "updated"),
        text_build_document("c", "inserted"),
    ];
    let complete = handle(
        &s,
        "POST",
        &format!("{base}/backfill:completeBackfill"),
        &json!({}),
    );
    assert_eq!(complete.status, 200, "{}", complete.body);
    assert_eq!(complete.body["state"], "READY");
    assert_eq!(complete.body["build"]["indexedDocuments"], 2);
    let frozen = complete.body.clone();
    assert_eq!(
        handle(
            &s,
            "POST",
            &format!("{base}/backfill:completeBackfill"),
            &json!({})
        )
        .status,
        409
    );
    assert_eq!(
        handle(&s, "GET", &format!("{base}/backfill"), &json!({})).body,
        frozen
    );
}

#[test]
fn text_index_failure_repair_and_stale_generation_are_atomic() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.edition = FirestoreEdition::Enterprise;
    let base = "/v1/sessions/default/firestore/text-indexes";
    let definition = json!({"index": {
        "name": "projects/demo-app/databases/(default)/collectionGroups/products/indexes/lifecycle",
        "queryScope": "COLLECTION", "apiScope": "ANY_API",
        "fields": [{"fieldPath": "title", "searchConfig": {"textSpec": {"indexSpecs": [{"indexType": "TOKENIZED", "matchType": "MATCH_GLOBALLY"}]}}}],
        "searchIndexOptions": {"textLanguage": "en"}
    }});
    let created = handle(&s, "POST", base, &definition);
    assert_eq!(created.status, 200, "{}", created.body);
    for selector in [
        json!({"project": "demo-other"}),
        json!({"database": "named"}),
    ] {
        let before = s.text_indexes.lock().unwrap().clone();
        let refused = handle(
            &s,
            "POST",
            &format!("{base}/lifecycle:failBuild"),
            &selector,
        );
        assert_eq!(refused.status, 404, "{}", refused.body);
        assert_eq!(*s.text_indexes.lock().unwrap(), before);
    }
    let failed = handle(
        &s,
        "POST",
        &format!("{base}/lifecycle:failBuild"),
        &json!({"reason": "injected failure"}),
    );
    assert_eq!(failed.status, 200, "{}", failed.body);
    assert_eq!(failed.body["state"], "NEEDS_REPAIR");
    assert_eq!(failed.body["build"]["failure"], "injected failure");
    let generation = failed.body["build"]["generation"].as_u64().unwrap();
    let repaired = handle(
        &s,
        "POST",
        &format!("{base}/lifecycle:repair"),
        &json!({"generation": generation}),
    );
    assert_eq!(repaired.status, 200, "{}", repaired.body);
    assert_eq!(repaired.body["state"], "CREATING");
    assert!(repaired.body["build"]["generation"].as_u64().unwrap() > generation);
    let before = handle(&s, "GET", &format!("{base}/lifecycle"), &json!({}));
    for body in [
        json!({"generation": generation}),
        json!({"batchSize": 0}),
        json!({"unknown": 1}),
    ] {
        let refused = handle(
            &s,
            "POST",
            &format!("{base}/lifecycle:advanceBackfill"),
            &body,
        );
        assert!(matches!(refused.status, 400 | 409), "{}", refused.body);
        assert_eq!(
            handle(&s, "GET", &format!("{base}/lifecycle"), &json!({})).body,
            before.body
        );
    }
}

#[test]
fn text_index_definitions_are_loaded_listed_and_lifecycle_actions_are_explicit() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    let entry = |id: &str, field: &str, language: &str| {
        json!({
            "index": {
                "name": format!("projects/demo-app/databases/(default)/collectionGroups/products/indexes/{id}"),
                "queryScope": "COLLECTION",
                "apiScope": "ANY_API",
                "fields": [{"fieldPath": field, "searchConfig": {"textSpec": {"indexSpecs": [{"indexType": "TOKENIZED", "matchType": "MATCH_GLOBALLY"}]}}}],
                "searchIndexOptions": {"textLanguage": language, "textLanguageOverrideFieldPath": "language"}
            },
            "xFirebaseTestd": {"state": "READY", "buildPolicy": "validation-only"}
        })
    };
    let base = "/v1/sessions/default/firestore/text-indexes";
    // Standard edition: refused.
    let r = handle(
        &s,
        "POST",
        &format!("{base}:load"),
        &json!({"indexes": [entry("t1", "title", "ja")]}),
    );
    assert_eq!(r.status, 400, "{}", r.body);
    s.edition = FirestoreEdition::Enterprise;
    // A bad entry rejects the whole file; nothing is kept.
    let r = handle(
        &s,
        "POST",
        &format!("{base}:load"),
        &json!({"indexes": [entry("t1", "title", "ja"), entry("t2", "title", "japanese")]}),
    );
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("indexes[1]"));
    assert!(handle(&s, "GET", base, &json!({})).body["indexes"]
        .as_array()
        .unwrap()
        .is_empty());
    let r = handle(
        &s,
        "POST",
        &format!("{base}:load"),
        &json!({"indexes": [entry("t1", "title", "ja"), entry("t2", "body", "en-US")]}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["total"], 2);
    // One more through POST; a duplicate id and a duplicate shape.
    let r = handle(&s, "POST", base, &entry("t1", "other", "ja"));
    assert_eq!(r.status, 400);
    let r = handle(&s, "POST", base, &entry("t3", "title", "ja"));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.body["warnings"],
        json!(["FS_TEXT_DUPLICATE_INDEX_DEFINITION"])
    );
    // Unsupported options are refused rather than ignored; unknown local keys too.
    let mut unique = entry("t4", "title", "ja");
    unique["index"]["unique"] = json!(true);
    assert_eq!(handle(&s, "POST", base, &unique).status, 400);
    let mut local = entry("t5", "title", "ja");
    local["xFirebaseTestd"]["shards"] = json!(3);
    assert_eq!(handle(&s, "POST", base, &local).status, 400);
    let one = handle(&s, "GET", &format!("{base}/t2"), &json!({}));
    assert_eq!(one.status, 200);
    assert_eq!(one.body["textLanguage"], "en-US");
    assert_eq!(one.body["languageOverride"]["field"], "language");
    assert_eq!(one.body["fidelity"], "fireemu-lexical-v1");
    assert_eq!(one.body["state"], "READY");
    for action in ["advanceBackfill", "completeBackfill", "repair"] {
        let r = handle(&s, "POST", &format!("{base}/t2:{action}"), &json!({}));
        assert_eq!(r.status, 409, "{action}: {}", r.body);
    }
    for action in ["failBuild", "repair"] {
        assert_eq!(
            handle(&s, "POST", &format!("{base}/t2:{action}"), &json!({})).status,
            200
        );
    }
    // An embedder without Firestore cannot pretend that real backfill work ran.
    for action in ["advanceBackfill", "completeBackfill"] {
        assert_eq!(
            handle(&s, "POST", &format!("{base}/t2:{action}"), &json!({})).status,
            501
        );
    }
    assert_eq!(
        handle(&s, "GET", &format!("{base}/t2"), &json!({})).body["state"],
        "CREATING"
    );
    assert_eq!(
        handle(&s, "DELETE", &format!("{base}/t2"), &json!({})).status,
        200
    );
    assert_eq!(
        handle(&s, "GET", &format!("{base}/t2"), &json!({})).status,
        404
    );
    assert_eq!(
        handle(&s, "GET", base, &json!({})).body["indexes"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

/// A part only the default session carries.
struct SharedSlot;

impl SnapshotHook for SharedSlot {
    fn name(&self) -> &'static str {
        "shared"
    }
    fn shared(&self) -> bool {
        true
    }
    fn capture(&self, _: &Scope) -> Result<SnapshotPart, TransitionFailure> {
        Ok(Arc::new(()))
    }
    fn validate(&self, _: &Scope, _: &SnapshotPart) -> Result<(), TransitionFailure> {
        Ok(())
    }
    fn restore(&self, _: &Scope, _: &SnapshotPart) -> Result<(), TransitionFailure> {
        Ok(())
    }
}

/// Records what the control routes asked of the project hooks; `fails` makes the next
/// `reset_scope` or `remove` report the named store instead of doing the work.
struct ProjectLog(Mutex<Vec<String>>, Mutex<Option<&'static str>>);

impl ProjectLog {
    fn new() -> Self {
        Self(Mutex::new(Vec::new()), Mutex::new(None))
    }

    /// Every store transition asked of it, in order.
    fn entries(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    /// Makes every later lifecycle call report `part` and change nothing.
    fn fail_on(&self, part: &'static str) {
        *self.1.lock().unwrap() = Some(part);
    }

    /// Lets the lifecycle calls work again.
    fn recover(&self) {
        *self.1.lock().unwrap() = None;
    }

    fn failure(&self) -> Result<(), TransitionFailure> {
        match *self.1.lock().unwrap() {
            Some(part) => Err(TransitionFailure::new(part, "the store is poisoned")),
            None => Ok(()),
        }
    }
}

impl fireemu_adapter_http::control::ProjectHooks for ProjectLog {
    fn create(&self, project: &str) -> Result<(), String> {
        self.0.lock().unwrap().push(format!("create {project}"));
        Ok(())
    }
    fn reset_scope(&self, scope: &Scope) -> Result<(), TransitionFailure> {
        // A store that refuses the wipe is reported before anything is wiped, so the log
        // records nothing.
        self.failure()?;
        let what = scope.project().map_or("default".to_owned(), str::to_owned);
        self.0.lock().unwrap().push(format!("reset {what}"));
        Ok(())
    }
    fn remove(&self, project: &str) -> Result<(), TransitionFailure> {
        self.failure()?;
        self.0.lock().unwrap().push(format!("remove {project}"));
        Ok(())
    }
    fn clock_advanced(&self, _now: LogicalInstant) {
        self.0.lock().unwrap().push("clock advanced".to_owned());
    }
}

#[test]
fn advancing_the_clock_notifies_store_maintenance_once() {
    let log = Arc::new(ProjectLog::new());
    let mut state = state(Arc::new(AtomicUsize::new(0)));
    state.project_hooks = Some(log.clone());

    let response = handle(
        &state,
        "POST",
        "/v1/sessions/default/clock:advance",
        &json!({"seconds": 1}),
    );

    assert_eq!(response.status, 200, "{}", response.body);
    assert_eq!(log.entries(), ["clock advanced"]);
}

#[test]
fn clock_maintenance_excludes_new_data_requests_until_it_finishes() {
    use std::sync::mpsc;
    use std::time::Duration;

    struct BlockingClockHook {
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl fireemu_adapter_http::control::ProjectHooks for BlockingClockHook {
        fn create(&self, _project: &str) -> Result<(), String> {
            Ok(())
        }
        fn reset_scope(&self, _scope: &Scope) -> Result<(), TransitionFailure> {
            Ok(())
        }
        fn remove(&self, _project: &str) -> Result<(), TransitionFailure> {
            Ok(())
        }
        fn clock_advanced(&self, _now: LogicalInstant) {
            self.entered.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
        }
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mut control = state(Arc::new(AtomicUsize::new(0)));
    let barrier = Arc::new(fireemu_core_session::barrier::AdmissionBarrier::new());
    control.barrier = Some(barrier.clone());
    control.project_hooks = Some(Arc::new(BlockingClockHook {
        entered: entered_tx,
        release: Mutex::new(release_rx),
    }));
    let control = Arc::new(control);
    let moving = {
        let control = control.clone();
        std::thread::spawn(move || {
            handle(
                &control,
                "POST",
                "/v1/sessions/default/clock:advance",
                &json!({"seconds": 1}),
            )
        })
    };
    entered_rx.recv().unwrap();

    let (admitted_tx, admitted_rx) = mpsc::channel();
    let waiting = std::thread::spawn(move || {
        let _admitted = barrier.admit();
        admitted_tx.send(()).unwrap();
    });
    assert!(matches!(
        admitted_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));

    release_tx.send(()).unwrap();
    assert_eq!(moving.join().unwrap().status, 200);
    admitted_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    waiting.join().unwrap();
}

#[test]
fn moving_the_clock_does_not_start_a_new_reset_epoch() {
    // A request that started before the move keeps its credentials and intent: only a reset
    // invalidates them, so a writer waiting for a lock across a clock advance is not refused.
    let mut control = state(Arc::new(AtomicUsize::new(0)));
    let barrier = Arc::new(fireemu_core_session::barrier::AdmissionBarrier::new());
    control.barrier = Some(barrier.clone());
    let before = barrier.epoch();
    for (action, body) in [
        ("clock:advance", json!({"seconds": 1})),
        (
            "clock:advanceTo",
            json!({"instant": "2031-01-01T00:00:00Z"}),
        ),
    ] {
        let response = handle(
            &control,
            "POST",
            &format!("/v1/sessions/default/{action}"),
            &body,
        );
        assert_eq!(response.status, 200, "{action}: {}", response.body);
    }
    assert_eq!(barrier.epoch(), before);
    assert!(barrier.admit_since(before).is_ok());
}

#[test]
fn sessions_are_created_listed_reset_and_deleted_per_project() {
    let log = Arc::new(ProjectLog::new());
    let counter = Arc::new(AtomicUsize::new(0));
    let mut s = state(counter.clone());
    s.project_hooks = Some(log.clone());
    // Validation: project shape, demo- prefix, duplicates.
    for bad in [
        json!({}),
        json!({"project": "Bad_Project"}),
        json!({"project": "other-app"}),
    ] {
        assert_eq!(
            handle(&s, "POST", "/v1/sessions", &bad).status,
            400,
            "{bad}"
        );
    }
    let r = handle(&s, "POST", "/v1/sessions", &json!({"project": "demo-b"}));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["name"], "demo-b");
    assert_eq!(
        handle(&s, "POST", "/v1/sessions", &json!({"project": "demo-b"})).status,
        409
    );
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions",
            &json!({"name": "second", "project": "demo-b"})
        )
        .status,
        409
    );
    let list = handle(&s, "GET", "/v1/sessions", &json!({}));
    assert_eq!(
        list.body["sessions"],
        json!([{"name": "default", "project": "demo-app", "buckets": []}, {"name": "demo-b", "project": "demo-b", "buckets": []}])
    );
    let info = handle(&s, "GET", "/v1/sessions/demo-b", &json!({}));
    assert_eq!(info.status, 200, "{}", info.body);
    assert_eq!(
        handle(&s, "GET", "/v1/sessions/nothing", &json!({})).status,
        404
    );
    // Reset of the extra session wipes only its project; the default reset runs the hooks.
    let r = handle(&s, "POST", "/v1/sessions/demo-b/reset", &json!({}));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["scope"], "project");
    assert_eq!(counter.load(Ordering::SeqCst), 0);
    assert_eq!(
        handle(&s, "POST", "/v1/sessions/default/reset", &json!({})).status,
        200
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(
        handle(&s, "DELETE", "/v1/sessions/default", &json!({})).status,
        400
    );
    assert_eq!(
        handle(&s, "DELETE", "/v1/sessions/demo-b", &json!({})).status,
        200
    );
    assert_eq!(
        handle(&s, "GET", "/v1/sessions/demo-b", &json!({})).status,
        404
    );
    assert_eq!(
        log.entries(),
        vec![
            "create demo-b",
            "reset demo-b",
            "reset demo-b",
            "reset default",
            "remove demo-b"
        ]
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn sessions_scope_resets_snapshots_fault_plans_and_text_indexes_per_project() {
    let log = Arc::new(ProjectLog::new());
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.project_hooks = Some(log.clone());
    s.edition = FirestoreEdition::Enterprise;
    let slot = Arc::new(Slot(Mutex::new("owned".to_owned())));
    s.snapshot_hooks = vec![slot.clone(), Arc::new(SharedSlot)];
    // Buckets and API keys are registered with the session; conflicts are refused.
    let r = handle(
        &s,
        "POST",
        "/v1/sessions",
        &json!({"project": "demo-b", "buckets": ["shared-b"], "apiKeys": ["key-b"]}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["buckets"], json!(["shared-b"]));
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions",
            &json!({"project": "demo-c", "buckets": ["shared-b"]})
        )
        .status,
        409
    );
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions",
            &json!({"project": "demo-c", "apiKeys": ["key-b"]})
        )
        .status,
        409
    );
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions",
            &json!({"project": "demo-c", "buckets": ["Bad Bucket"]})
        )
        .status,
        400
    );
    assert!(s.tenancy.read().unwrap().is_registered("demo-b"));
    // Creation wipes what the default session held under the project; the default reset
    // wipes everything except the registered projects.
    assert_eq!(
        handle(&s, "POST", "/v1/sessions/default/reset", &json!({})).status,
        200
    );
    assert_eq!(
        handle(&s, "POST", "/v1/sessions/demo-b/reset", &json!({})).status,
        200
    );
    assert_eq!(
        log.entries().as_slice(),
        [
            "create demo-b",
            "reset demo-b",
            "reset default",
            "reset demo-b"
        ]
    );
    // Fault plans: one state per session; B's counters are not A's.
    let plan = json!({"rules": [{"match": {"operation": "firestore.commit", "nth": 1}, "action": {"type": "timeout"}}]});
    assert_eq!(
        handle(&s, "PUT", "/v1/sessions/demo-b/faultPlan", &plan).status,
        200
    );
    let registry = s.faults.as_ref().unwrap();
    assert!(registry
        .for_project("demo-app")
        .lock()
        .unwrap()
        .decide("firestore.commit", None, None)
        .is_empty());
    assert_eq!(
        registry
            .for_project("demo-b")
            .lock()
            .unwrap()
            .decide("firestore.commit", None, None)
            .len(),
        1
    );
    let r = handle(&s, "GET", "/v1/sessions/default/faultPlan", &json!({}));
    assert!(r.body["plan"].is_null(), "{}", r.body);
    let r = handle(&s, "GET", "/v1/sessions/demo-b/faultPlan", &json!({}));
    assert_eq!(r.body["fired"][0]["operation"], "firestore.commit");
    // A rule naming only an event type is a delivery rule; an action that does not apply
    // to its operation is refused.
    let r = handle(
        &s,
        "PUT",
        "/v1/sessions/default/faultPlan",
        &json!({"rules": [{"match": {"eventType": "google.cloud.firestore.document.v1.created"}, "action": {"type": "duplicate", "count": 1}}]}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let r = handle(&s, "GET", "/v1/sessions/default/faultPlan", &json!({}));
    assert_eq!(
        r.body["plan"]["rules"][0]["match"]["operation"],
        "functions.deliver"
    );
    let r = handle(
        &s,
        "PUT",
        "/v1/sessions/default/faultPlan",
        &json!({"rules": [{"match": {"operation": "firestore.read"}, "action": {"type": "crashRunner"}}]}),
    );
    assert_eq!(r.status, 400, "{}", r.body);
    // Snapshots belong to their session; a project session skips the shared parts.
    let r = handle(
        &s,
        "POST",
        "/v1/sessions/demo-b/snapshots",
        &json!({"name": "b1"}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["parts"], json!(["slot"]));
    assert_eq!(
        handle(&s, "GET", "/v1/sessions/default/snapshots", &json!({})).body["snapshots"],
        json!([])
    );
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots/b1:restore",
            &json!({})
        )
        .status,
        404
    );
    let r = handle(
        &s,
        "POST",
        "/v1/sessions/default/snapshots",
        &json!({"name": "a1"}),
    );
    assert_eq!(r.body["parts"], json!(["slot", "shared"]));
    // Text indexes: a session defines only its own projects' and lists only those.
    let base = "/v1/sessions/demo-b/firestore/text-indexes";
    let def = |project: &str| {
        json!({"index": {
            "name": format!("projects/{project}/databases/(default)/collectionGroups/posts/indexes/t1"),
            "fields": [{"fieldPath": "body", "searchConfig": {"textSpec": {"indexSpecs": [{"indexType": "TOKENIZED"}]}}}]
        }})
    };
    assert_eq!(handle(&s, "POST", base, &def("demo-app")).status, 400);
    let r = handle(&s, "POST", base, &def("demo-b"));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        handle(
            &s,
            "GET",
            "/v1/sessions/default/firestore/text-indexes",
            &json!({})
        )
        .body["indexes"],
        json!([])
    );
    let listed = handle(&s, "GET", base, &json!({}));
    assert_eq!(listed.body["indexes"][0]["project"], "demo-b");
    // Strict validation: output-only and misspelled fields are refused.
    let mut with_state = def("demo-b");
    with_state["index"]["state"] = json!("NEEDS_REPAIR");
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions/default/firestore/text-indexes",
            &with_state
        )
        .status,
        400
    );
    let mut misspelled = def("demo-app");
    misspelled["index"]["searchIndexOptions"] = json!({"textLangauge": "ja"});
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions/default/firestore/text-indexes",
            &misspelled
        )
        .status,
        400
    );
    // Deleting the session drops its snapshots, fault plan, text indexes and tenancy.
    assert_eq!(
        handle(&s, "DELETE", "/v1/sessions/demo-b", &json!({})).status,
        200
    );
    assert!(!s.tenancy.read().unwrap().is_registered("demo-b"));
    assert!(s.text_indexes.lock().unwrap().is_empty());
    // Its fault state is gone: demo-b falls back to the default session's.
    assert!(Arc::ptr_eq(
        &registry.for_project("demo-b"),
        &registry.default_state()
    ));
}

#[test]
fn functions_routes_belong_to_the_default_session() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.project_hooks = Some(Arc::new(ProjectLog::new()));
    assert_eq!(
        handle(&s, "POST", "/v1/sessions", &json!({"project": "demo-b"})).status,
        200
    );
    for (method, path) in [
        ("GET", "/v1/sessions/demo-b/functions"),
        ("POST", "/v1/sessions/demo-b/functions/tick:run"),
        ("POST", "/v1/sessions/demo-b/pubsub/topics/jobs:publish"),
    ] {
        let r = handle(&s, method, path, &json!({"messages": [{"data": ""}]}));
        assert_eq!(r.status, 400, "{path}: {}", r.body);
        assert!(r.body["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("FAILED_PRECONDITION"));
    }
}

/// Which phase of a session-state transition a hook refuses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Refuse {
    /// Nothing: the hook works.
    Nothing,
    /// The capture (also the pre-image a restore takes).
    Capture,
    /// The validation that runs before any hook applies.
    Validate,
    /// The apply itself.
    Apply,
}

/// A hook whose state is a string, that refuses one phase deterministically, and that
/// records every value it applied. Several of them stand in for the adapters at the
/// multi-adapter seam of a snapshot restore.
struct Injected {
    name: &'static str,
    value: Mutex<String>,
    refuse: Mutex<Refuse>,
    applied: Arc<Mutex<Vec<String>>>,
}

impl Injected {
    fn new(name: &'static str, value: &str, applied: &Arc<Mutex<Vec<String>>>) -> Arc<Self> {
        Arc::new(Self {
            name,
            value: Mutex::new(value.to_owned()),
            refuse: Mutex::new(Refuse::Nothing),
            applied: applied.clone(),
        })
    }

    fn value(&self) -> String {
        self.value.lock().unwrap().clone()
    }

    fn set(&self, value: &str) {
        value.clone_into(&mut self.value.lock().unwrap());
    }

    fn refuse(&self, what: Refuse) {
        *self.refuse.lock().unwrap() = what;
    }

    fn refuses(&self, what: Refuse) -> Result<(), TransitionFailure> {
        if *self.refuse.lock().unwrap() == what {
            return Err(TransitionFailure::new(self.name, "the store refused"));
        }
        Ok(())
    }
}

impl SnapshotHook for Injected {
    fn name(&self) -> &'static str {
        self.name
    }
    fn capture(&self, _: &Scope) -> Result<SnapshotPart, TransitionFailure> {
        self.refuses(Refuse::Capture)?;
        Ok(Arc::new(self.value()))
    }
    fn validate(&self, _: &Scope, part: &SnapshotPart) -> Result<(), TransitionFailure> {
        part.downcast_ref::<String>()
            .ok_or_else(|| TransitionFailure::new(self.name, "not a string"))?;
        self.refuses(Refuse::Validate)
    }
    fn restore(&self, _: &Scope, part: &SnapshotPart) -> Result<(), TransitionFailure> {
        self.refuses(Refuse::Apply)?;
        let value = part
            .downcast_ref::<String>()
            .ok_or_else(|| TransitionFailure::new(self.name, "not a string"))?;
        self.applied
            .lock()
            .unwrap()
            .push(format!("{}={value}", self.name));
        self.set(value);
        Ok(())
    }
    fn rollback(&self, _: &Scope, part: &SnapshotPart) -> Result<(), TransitionFailure> {
        let value = part
            .downcast_ref::<String>()
            .ok_or_else(|| TransitionFailure::new(self.name, "not a string"))?;
        self.applied
            .lock()
            .unwrap()
            .push(format!("rollback:{}={value}", self.name));
        self.set(value);
        Ok(())
    }
}

/// A control state whose snapshot hooks can be made to refuse a phase, the hooks
/// themselves, and the log of every value they applied.
type InjectedState = (ControlState, Vec<Arc<Injected>>, Arc<Mutex<Vec<String>>>);

/// Three hooks standing in for three adapters, seeded with their first values.
fn injected_state() -> InjectedState {
    let applied = Arc::new(Mutex::new(Vec::new()));
    let hooks: Vec<Arc<Injected>> = ["first", "second", "third"]
        .iter()
        .enumerate()
        .map(|(i, name)| Injected::new(name, &format!("{name}-{i}"), &applied))
        .collect();
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.snapshot_hooks = hooks
        .iter()
        .map(|h| h.clone() as Arc<dyn SnapshotHook>)
        .collect();
    (s, hooks, applied)
}

/// SESSION-ATOMIC-01: a store that cannot be copied refuses the whole capture, at every
/// position, and the snapshot the session already retains is untouched.
#[test]
fn a_capture_that_fails_at_any_position_retains_no_snapshot() {
    for position in 0..3 {
        let (s, hooks, _) = injected_state();
        let base = handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots",
            &json!({"name": "base"}),
        );
        assert_eq!(base.status, 200, "{}", base.body);
        for h in &hooks {
            h.set("moved");
        }
        hooks[position].refuse(Refuse::Capture);
        let r = handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots",
            &json!({"name": "later"}),
        );
        assert_eq!(r.status, 500, "position {position}: {}", r.body);
        let message = r.body["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(hooks[position].name) && message.contains("was not taken"),
            "position {position}: {message}"
        );
        // Only the snapshot taken before the failure is retained, and it still holds the
        // values it captured.
        let list = handle(&s, "GET", "/v1/sessions/default/snapshots", &json!({}));
        assert_eq!(list.body["retained"], 1, "position {position}");
        assert_eq!(list.body["snapshots"][0]["name"], "base");
        hooks[position].refuse(Refuse::Nothing);
        let r = handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots/base:restore",
            &json!({}),
        );
        assert_eq!(r.status, 200, "{}", r.body);
        for (i, h) in hooks.iter().enumerate() {
            assert_eq!(h.value(), format!("{}-{i}", h.name), "position {position}");
        }
    }
}

/// SESSION-ATOMIC-02: every hook is validated before any hook applies, so a part that the
/// last adapter rejects leaves the first ones alone.
#[test]
fn restore_validation_completes_before_any_hook_applies() {
    for position in 0..3 {
        let (s, hooks, applied) = injected_state();
        assert_eq!(
            handle(
                &s,
                "POST",
                "/v1/sessions/default/snapshots",
                &json!({"name": "base"})
            )
            .status,
            200
        );
        for h in &hooks {
            h.set("moved");
        }
        applied.lock().unwrap().clear();
        hooks[position].refuse(Refuse::Validate);
        let r = handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots/base:restore",
            &json!({}),
        );
        assert_eq!(r.status, 500, "position {position}: {}", r.body);
        let message = r.body["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(hooks[position].name) && message.contains("nothing was restored"),
            "position {position}: {message}"
        );
        assert!(
            applied.lock().unwrap().is_empty(),
            "position {position}: a hook applied before validation finished"
        );
        for h in &hooks {
            assert_eq!(h.value(), "moved", "position {position}");
        }
    }
}

/// SESSION-ATOMIC-02 / SESSION-ATOMIC-05: a hook that refuses the apply rolls the hooks
/// before it back to the pre-image, at every position, so no request sees a session that
/// is half of one snapshot and half of another.
#[test]
fn a_restore_that_fails_at_any_position_rolls_the_earlier_hooks_back() {
    for position in 0..3 {
        let (s, hooks, applied) = injected_state();
        assert_eq!(
            handle(
                &s,
                "POST",
                "/v1/sessions/default/snapshots",
                &json!({"name": "base"})
            )
            .status,
            200
        );
        for (i, h) in hooks.iter().enumerate() {
            h.set(&format!("live-{i}"));
        }
        applied.lock().unwrap().clear();
        hooks[position].refuse(Refuse::Apply);
        let r = handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots/base:restore",
            &json!({}),
        );
        assert_eq!(r.status, 500, "position {position}: {}", r.body);
        let message = r.body["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(hooks[position].name) && message.contains("rolled back"),
            "position {position}: {message}"
        );
        // Every hook holds the value it had when the restore started, whether it was
        // applied and rolled back or never reached.
        for (i, h) in hooks.iter().enumerate() {
            assert_eq!(h.value(), format!("live-{i}"), "position {position}");
        }
        // The hooks before the failure were applied and then put back; the ones after it
        // were never touched.
        let log = applied.lock().unwrap().clone();
        assert_eq!(log.len(), position * 2, "position {position}: {log:?}");
        assert_eq!(
            log.iter()
                .filter(|entry| entry.starts_with("rollback:"))
                .count(),
            position,
            "position {position}: compensating rollback uses the distinct hook contract"
        );
        // The snapshot survives the failed restore and can still be applied.
        hooks[position].refuse(Refuse::Nothing);
        let r = handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots/base:restore",
            &json!({}),
        );
        assert_eq!(r.status, 200, "position {position}: {}", r.body);
        for (i, h) in hooks.iter().enumerate() {
            assert_eq!(h.value(), format!("{}-{i}", h.name), "position {position}");
        }
    }
}

/// SESSION-ATOMIC-03 / SESSION-ATOMIC-05: a Storage or Auth store that refuses the wipe is
/// reported, and the session keeps its registration, its snapshots and its data.
#[test]
fn session_reset_and_deletion_report_the_store_that_refused() {
    let log = Arc::new(ProjectLog::new());
    let counter = Arc::new(AtomicUsize::new(0));
    let mut s = state(counter.clone());
    s.project_hooks = Some(log.clone());
    s.snapshot_hooks = vec![Arc::new(Slot(Mutex::new("kept".to_owned())))];
    assert_eq!(
        handle(&s, "POST", "/v1/sessions", &json!({"project": "demo-b"})).status,
        200
    );
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions/demo-b/snapshots",
            &json!({"name": "b1"})
        )
        .status,
        200
    );
    let before = log.entries();
    log.fail_on("storage");
    // A reset that a store refuses is a failure, not a success with a note.
    for session in ["default", "demo-b"] {
        let r = handle(
            &s,
            "POST",
            &format!("/v1/sessions/{session}/reset"),
            &json!({}),
        );
        assert_eq!(r.status, 500, "{session}: {}", r.body);
        let message = r.body["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("storage") && message.contains("no store was wiped"),
            "{session}: {message}"
        );
    }
    // The default session's shared hooks belong to the same transition: a refused wipe
    // does not run them.
    assert_eq!(counter.load(Ordering::SeqCst), 0);
    // The deletion is refused too, and the session is still there with its snapshot.
    let r = handle(&s, "DELETE", "/v1/sessions/demo-b", &json!({}));
    assert_eq!(r.status, 500, "{}", r.body);
    assert!(r.body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("the session is unchanged"));
    assert_eq!(log.entries(), before);
    assert_eq!(
        handle(&s, "GET", "/v1/sessions/demo-b", &json!({})).status,
        200
    );
    assert!(s.tenancy.read().unwrap().is_registered("demo-b"));
    assert_eq!(
        handle(&s, "GET", "/v1/sessions/demo-b/snapshots", &json!({})).body["retained"],
        1
    );
    // A creation whose wipe is refused registers nothing.
    let r = handle(&s, "POST", "/v1/sessions", &json!({"project": "demo-c"}));
    assert_eq!(r.status, 500, "{}", r.body);
    assert!(!s.tenancy.read().unwrap().is_registered("demo-c"));
    assert_eq!(
        handle(&s, "GET", "/v1/sessions/demo-c", &json!({})).status,
        404
    );
    // Once the store takes part again the session deletes normally.
    log.recover();
    let r = handle(&s, "DELETE", "/v1/sessions/demo-b", &json!({}));
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(!s.tenancy.read().unwrap().is_registered("demo-b"));
    assert_eq!(
        handle(&s, "GET", "/v1/sessions/default/snapshots", &json!({})).body["retained"],
        0
    );
}

/// A captured part that counts its own drops.
struct Tracked(Arc<AtomicUsize>);

impl Drop for Tracked {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A hook whose parts count their drops, so a test can prove that replacing or deleting a
/// snapshot releases what it retained.
struct Counted(Arc<AtomicUsize>);

impl SnapshotHook for Counted {
    fn name(&self) -> &'static str {
        "counted"
    }
    fn capture(&self, _: &Scope) -> Result<SnapshotPart, TransitionFailure> {
        Ok(Arc::new(Tracked(self.0.clone())))
    }
    fn validate(&self, _: &Scope, part: &SnapshotPart) -> Result<(), TransitionFailure> {
        part.downcast_ref::<Tracked>()
            .map(|_| ())
            .ok_or_else(|| TransitionFailure::new("counted", "not a tracked part"))
    }
    fn restore(&self, _: &Scope, _: &SnapshotPart) -> Result<(), TransitionFailure> {
        Ok(())
    }
}

/// SNAP-MEM-01 / SNAP-MEM-04: unique names are bounded per session, the refusal is stable
/// and leaves the retained set alone, and a name the session already holds is still
/// admitted.
#[test]
fn snapshot_names_are_bounded_per_session() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.snapshot_hooks = vec![Arc::new(Slot(Mutex::new("value".to_owned())))];
    for i in 0..MAX_SNAPSHOTS_PER_SESSION {
        let r = handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots",
            &json!({"name": format!("s{i}")}),
        );
        assert_eq!(r.status, 200, "{i}: {}", r.body);
        assert_eq!(r.body["retained"], i + 1);
        assert_eq!(r.body["limit"], MAX_SNAPSHOTS_PER_SESSION);
    }
    // The budget is a stable refusal, not an out-of-memory: the same request is refused
    // the same way twice and changes nothing.
    for _ in 0..2 {
        let r = handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots",
            &json!({"name": "one-too-many"}),
        );
        assert_eq!(r.status, 429, "{}", r.body);
        assert!(r.body["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("RESOURCE_EXHAUSTED"));
    }
    let list = handle(&s, "GET", "/v1/sessions/default/snapshots", &json!({}));
    assert_eq!(list.body["retained"], MAX_SNAPSHOTS_PER_SESSION);
    assert_eq!(list.body["remaining"], 0);
    assert_eq!(
        list.body["snapshots"].as_array().unwrap().len(),
        MAX_SNAPSHOTS_PER_SESSION
    );
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots/one-too-many:restore",
            &json!({})
        )
        .status,
        404
    );
    // A name the session already holds is a replacement, not an admission.
    let r = handle(
        &s,
        "POST",
        "/v1/sessions/default/snapshots",
        &json!({"name": "s0"}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["replaced"], true);
    assert_eq!(r.body["retained"], MAX_SNAPSHOTS_PER_SESSION);
    // Deleting one makes room again.
    let r = handle(
        &s,
        "DELETE",
        "/v1/sessions/default/snapshots/s0",
        &json!({}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["retained"], MAX_SNAPSHOTS_PER_SESSION - 1);
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots",
            &json!({"name": "one-too-many"})
        )
        .status,
        200
    );
}

/// SNAP-MEM-02: replacing a name releases what it held, and so do deleting it and deleting
/// the session that took it.
#[test]
fn replacing_and_deleting_a_snapshot_release_what_it_retained() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.snapshot_hooks = vec![Arc::new(Counted(dropped.clone()))];
    let capture = |name: &str| {
        handle(
            &s,
            "POST",
            "/v1/sessions/default/snapshots",
            &json!({"name": name}),
        )
    };
    assert_eq!(capture("base").status, 200);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    // Capturing over the name drops the part the previous capture held.
    assert_eq!(capture("base").body["replaced"], true);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert_eq!(capture("other").status, 200);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert_eq!(
        handle(
            &s,
            "DELETE",
            "/v1/sessions/default/snapshots/base",
            &json!({})
        )
        .status,
        200
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
    // Deleting the session that took a snapshot drops what it retained.
    s.project_hooks = Some(Arc::new(ProjectLog::new()));
    assert_eq!(
        handle(&s, "POST", "/v1/sessions", &json!({"project": "demo-b"})).status,
        200
    );
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions/demo-b/snapshots",
            &json!({"name": "b1"})
        )
        .status,
        200
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
    assert_eq!(
        handle(&s, "DELETE", "/v1/sessions/demo-b", &json!({})).status,
        200
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 3);
}

#[test]
fn the_rules_request_trace_lists_decided_requests_newest_first_with_their_expressions() {
    use fireemu_core_rules::coverage::RequestTrace;
    use fireemu_core_rules::eval::{evaluate_request_traced, Method, RequestContext, RulesService};
    use fireemu_core_rules::parse::parse_ruleset;

    let s = state(Arc::new(AtomicUsize::new(0)));
    let source = "// 日😀\r\n rules_version = '2';\nservice cloud.firestore { match /databases/{d}/documents { match /notes/{id} { allow get: if id != 'secret'; } } }";
    assert_eq!(
        handle(&s, "PUT", "/v1/rules", &json!({"source": source})).status,
        200
    );

    // Empty until something is decided, and only GET is served.
    let empty = handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    assert_eq!(empty.status, 200, "{}", empty.body);
    assert_eq!(empty.body["requests"], json!([]));
    assert_eq!(empty.body["loaded"], true);
    assert_eq!(empty.body["source"], source);
    assert_eq!(
        empty.body["generation"],
        s.rules.snapshot().unwrap().generation().to_string()
    );
    assert_eq!(
        handle(
            &s,
            "POST",
            "/v1/sessions/default/rules/requests",
            &json!({})
        )
        .status,
        400
    );

    // Decide two requests through the evaluator and record them where the Firestore
    // adapter records them: the diagnostics that travel with the loaded ruleset.
    let ruleset = parse_ruleset(source).unwrap();
    for (id, allowed) in [("a", true), ("secret", false)] {
        let ctx = RequestContext {
            service: RulesService::Firestore,
            method: Method::Get,
            path: format!("/databases/(default)/documents/notes/{id}"),
            auth: None,
            resource: None,
            request_resource: None,
            time_unix_nanos: 1_788_004_860_i128 * 1_000_000_000,
            abstract_path: false,
            request_query: None,
        };
        let (_, coverage) = evaluate_request_traced(&ruleset, &ctx, None);
        let expressions = coverage.trace_entries();
        let rules = s.rules.snapshot().unwrap();
        rules
            .diagnostics
            .lock()
            .unwrap()
            .push(&coverage, |sequence| RequestTrace {
                project: None,
                sequence,
                database: None,
                method: "get",
                path: format!("notes/{id}"),
                allowed,
                reason: if allowed {
                    String::new()
                } else {
                    "denied".to_owned()
                },
                uid: None,
                expressions,
            });
    }

    let r = handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    assert_eq!(r.status, 200, "{}", r.body);
    let requests = r.body["requests"].as_array().cloned().unwrap_or_default();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["path"], "notes/secret", "newest first");
    assert_eq!(requests[0]["allowed"], false);
    assert_eq!(requests[0]["sequence"], 2);
    assert_eq!(requests[1]["path"], "notes/a");
    assert_eq!(requests[1]["allowed"], true);
    assert_eq!(requests[0]["service"], "firestore");
    assert_eq!(requests[0]["uid"], Value::Null);

    // Every expression of the decided request is there, keyed by its source position.
    let expressions = requests[0]["expressions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(!expressions.is_empty());
    let condition_at = source.find("id != 'secret'").unwrap();
    let condition = expressions
        .iter()
        .find(|e| {
            e["currentOffset"] == json!(condition_at)
                && e["endOffset"] == json!(condition_at + "id != 'secret'".len())
        })
        .expect("the allow condition is traced");
    assert_eq!(
        condition["values"],
        json!([{"value": {"kind": "bool", "bool": false}, "count": 1}])
    );

    // Loading another ruleset drops the trace with the source it described.
    assert_eq!(
        handle(&s, "PUT", "/v1/rules", &json!({"source": source})).status,
        200
    );
    let after = handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    assert_eq!(after.body["requests"], json!([]));
}

#[test]
fn rules_request_trace_keeps_omitted_counts_and_truncation_markers() {
    use fireemu_core_rules::ast::Span;
    use fireemu_core_rules::coverage::{
        Coverage, ExprValue, RequestTrace, UndefinedCause, COVERAGE_STRING_BYTES_PER_VALUE,
    };

    let s = state(Arc::new(AtomicUsize::new(0)));
    let active = s.rules.snapshot().unwrap();
    let mut coverage = Coverage::default();
    for index in 0..65 {
        coverage.record(
            Span {
                line: 1,
                column: 1,
                offset: 10,
            },
            11,
            ExprValue::String(format!("value-{index}")),
        );
    }
    for index in 0..64 {
        coverage.record(
            Span {
                line: 1,
                column: 20,
                offset: 20,
            },
            21,
            ExprValue::String(format!("kept-{index}")),
        );
    }
    let prefix = "x".repeat(COVERAGE_STRING_BYTES_PER_VALUE);
    coverage.record(
        Span {
            line: 1,
            column: 30,
            offset: 30,
        },
        31,
        ExprValue::String(format!("{prefix}cut")),
    );
    coverage.record(
        Span {
            line: 1,
            column: 40,
            offset: 40,
        },
        41,
        ExprValue::Undefined(UndefinedCause {
            span: Span {
                line: 1,
                column: 40,
                offset: 40,
            },
            end: 41,
            message: format!("{prefix}cause"),
        }),
    );
    let mut diagnostics = active.diagnostics.lock().unwrap();
    diagnostics.enable_request_traces();
    diagnostics.push(&coverage, |sequence| RequestTrace {
        project: None,
        sequence,
        database: None,
        method: "get",
        path: "notes/synthetic".to_owned(),
        allowed: true,
        reason: String::new(),
        uid: None,
        expressions: coverage.trace_entries(),
    });
    drop(diagnostics);

    let response = handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    assert_eq!(response.status, 200, "{}", response.body);
    let expressions = response.body["requests"][0]["expressions"]
        .as_array()
        .unwrap();
    let at = |offset| {
        expressions
            .iter()
            .find(|e| e["currentOffset"] == json!(offset))
            .unwrap()
    };

    assert_eq!(at(10)["values"].as_array().unwrap().len(), 64);
    assert_eq!(at(10)["valuesOmitted"], 1);
    assert_eq!(at(10)["valuesCountMayBeLower"], true);
    assert_eq!(at(20)["values"].as_array().unwrap().len(), 64);
    assert!(at(20).get("valuesOmitted").is_none());
    assert_eq!(at(30)["values"][0]["value"]["truncated"], true);
    assert_eq!(at(40)["values"][0]["value"]["truncated"], true);
}

#[test]
#[allow(clippy::too_many_lines)]
fn rules_request_trace_matches_all_seeded_pict_combinations() {
    use fireemu_core_rules::ast::Span;
    use fireemu_core_rules::coverage::{
        Coverage, ExprValue, RequestTrace, UndefinedCause, COVERAGE_STRING_BYTES_PER_VALUE,
        COVERAGE_VALUES_PER_EXPRESSION,
    };

    let cases = [
        (false, "ordinary", true),
        (true, "ordinary", true),
        (true, "truncated-string", true),
        (true, "truncated-undefined", true),
        (true, "ordinary", false),
        (true, "truncated-undefined", false),
        (false, "truncated-undefined", false),
        (false, "truncated-string", false),
    ];
    let s = state(Arc::new(AtomicUsize::new(0)));
    let active = s.rules.snapshot().unwrap();
    let mut diagnostics = active.diagnostics.lock().unwrap();
    diagnostics.enable_request_traces();

    for (index, &(omitted, representation, allowed)) in cases.iter().enumerate() {
        let span = Span {
            line: 1,
            column: 2,
            offset: 10 + index * 10,
        };
        let mut coverage = Coverage::default();
        let target = match representation {
            "ordinary" => ExprValue::String("ordinary".to_owned()),
            "truncated-string" => ExprValue::String(format!(
                "{}cut",
                "x".repeat(COVERAGE_STRING_BYTES_PER_VALUE)
            )),
            "truncated-undefined" => ExprValue::Undefined(UndefinedCause {
                span,
                end: span.offset + 1,
                message: format!("{}cause", "x".repeat(COVERAGE_STRING_BYTES_PER_VALUE)),
            }),
            _ => unreachable!("covered by the PICT model"),
        };
        coverage.record(span, span.offset + 1, target);
        if omitted {
            for value in 0..COVERAGE_VALUES_PER_EXPRESSION {
                coverage.record(
                    span,
                    span.offset + 1,
                    ExprValue::String(format!("other-{index}-{value}")),
                );
            }
        }
        let path = format!("notes/pict-{index}");
        diagnostics.push(&coverage, |sequence| RequestTrace {
            project: None,
            sequence,
            database: None,
            method: "get",
            path,
            allowed,
            reason: if allowed {
                String::new()
            } else {
                "denied".to_owned()
            },
            uid: None,
            expressions: coverage.trace_entries(),
        });
    }
    drop(diagnostics);

    let response = handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    assert_eq!(response.status, 200, "{}", response.body);
    let requests = response.body["requests"].as_array().unwrap();
    assert_eq!(requests.len(), cases.len());
    for (index, &(omitted, representation, allowed)) in cases.iter().enumerate() {
        let path = format!("notes/pict-{index}");
        let request = requests
            .iter()
            .find(|request| request["path"] == path)
            .unwrap();
        assert_eq!(request["allowed"], allowed, "{path}");
        assert_eq!(
            request["reason"],
            if allowed { "" } else { "denied" },
            "{path}"
        );
        let expression = &request["expressions"][0];
        assert_eq!(expression.get("valuesOmitted").is_some(), omitted, "{path}");
        assert_eq!(
            expression.get("valuesCountMayBeLower").is_some(),
            omitted,
            "{path}"
        );
        if omitted {
            assert_eq!(expression["valuesOmitted"], 1, "{path}");
            assert_eq!(expression["valuesCountMayBeLower"], true, "{path}");
        }
        assert_eq!(
            expression["values"][0]["value"].get("truncated").is_some(),
            representation != "ordinary",
            "{path}"
        );
    }

    let small = requests
        .iter()
        .find(|request| request["path"] == "notes/pict-0")
        .unwrap();
    let recorded_at = small["recordedAt"]
        .as_str()
        .expect("recordedAt string on small trace");
    assert!(
        recorded_at.ends_with('Z') && recorded_at.contains('T'),
        "unexpected recordedAt: {recorded_at:?}"
    );
    assert_eq!(
        small,
        &json!({
            "sequence": 1,
            "service": "firestore",
            "database": "(default)",
            "recordedAt": recorded_at,
            "method": "get",
            "path": "notes/pict-0",
            "allowed": true,
            "reason": "",
            "uid": null,
            "expressions": [{
                "line": 1,
                "column": 2,
                "currentOffset": 10,
                "endOffset": 11,
                "values": [{"value": {"kind": "string", "string": "ordinary"}, "count": 1}],
            }],
        }),
        "the complete small trace remains byte-shape compatible"
    );
    assert_eq!(
        small.to_string(),
        format!(
            r#"{{"allowed":true,"database":"(default)","expressions":[{{"column":2,"currentOffset":10,"endOffset":11,"line":1,"values":[{{"count":1,"value":{{"kind":"string","string":"ordinary"}}}}]}}],"method":"get","path":"notes/pict-0","reason":"","recordedAt":"{recorded_at}","sequence":1,"service":"firestore","uid":null}}"#
        ),
        "the serialized small trace remains byte-identical"
    );
}

/// FAULTH-1 on the route: the fired history is a bounded ring, so `GET faultPlan` says how
/// many records fell out of it rather than silently serving a shorter history.
#[test]
fn the_fault_plan_route_reports_the_records_the_ring_dropped() {
    use fireemu_core_session::fault::MAX_FIRED_RECORDS;

    let s = state(Arc::new(AtomicUsize::new(0)));
    let plan = json!({"rules": [{"match": {"operation": "firestore.commit"}, "action": {"type": "transactionConflict"}}]});
    assert_eq!(
        handle(&s, "PUT", "/v1/sessions/default/faultPlan", &plan).status,
        200
    );
    let r = handle(&s, "GET", "/v1/sessions/default/faultPlan", &json!({}));
    assert_eq!(r.body["droppedFired"], json!(0), "{}", r.body);

    let registry = s.faults.as_ref().unwrap();
    let faults = registry.for_project("demo-app");
    let overflow = 5;
    for _ in 0..MAX_FIRED_RECORDS + overflow {
        assert_eq!(
            faults
                .lock()
                .unwrap()
                .decide("firestore.commit", None, None)
                .len(),
            1
        );
    }

    let r = handle(&s, "GET", "/v1/sessions/default/faultPlan", &json!({}));
    assert_eq!(
        r.body["fired"].as_array().map(Vec::len),
        Some(MAX_FIRED_RECORDS),
        "{}",
        r.body["droppedFired"]
    );
    assert_eq!(r.body["droppedFired"], json!(overflow), "{}", r.body);
    assert_eq!(
        r.body["counters"]["firestore.commit"],
        json!(MAX_FIRED_RECORDS + overflow),
        "every occurrence is still counted"
    );

    // Reinstalling the plan starts the history and the dropped count over.
    assert_eq!(
        handle(&s, "PUT", "/v1/sessions/default/faultPlan", &plan).status,
        200
    );
    let r = handle(&s, "GET", "/v1/sessions/default/faultPlan", &json!({}));
    assert_eq!(r.body["fired"], json!([]));
    assert_eq!(r.body["droppedFired"], json!(0));
}

/// RRT-1 / RRT-2: the request trace publishes evaluated expression values for every session
/// the daemon serves, so it is privileged exactly like the resource report, is never cached,
/// and is only served on the default session that owns the shared ruleset.
#[test]
fn the_rules_request_trace_is_privileged_for_pages_and_belongs_to_the_default_session() {
    let s = state(Arc::new(AtomicUsize::new(0)));
    let page = RequestHeaders {
        origin: Some("http://localhost:5173".to_owned()),
        ..RequestHeaders::default()
    };
    let authorized = RequestHeaders {
        origin: Some("http://localhost:5173".to_owned()),
        authorization: Some("Bearer test-token".to_owned()),
        ..RequestHeaders::default()
    };

    // A loopback page reads nothing without the control token, whatever the query string.
    for path in [
        "/v1/sessions/default/rules/requests",
        "/v1/sessions/default/rules/requests?",
        "/v1/sessions/default/rules/requests?limit=1",
    ] {
        let r = handle_with(&s, "GET", path, &page, &json!({}));
        assert_eq!(r.status, 403, "{path}: {}", r.body);
        assert!(
            r.body["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("CONTROL_TOKEN_REQUIRED"),
            "{path}: {}",
            r.body
        );
        let r = handle_with(&s, "GET", path, &authorized, &json!({}));
        assert_eq!(r.status, 200, "{path}: {}", r.body);
    }

    // The trace is a diagnostic snapshot of live state and is never cached.
    assert!(fireemu_adapter_http::control::is_no_store_path(
        "/v1/sessions/default/rules/requests"
    ));
    assert!(fireemu_adapter_http::control::is_no_store_path(
        "/v1/sessions/default/rules/requests?limit=1"
    ));

    // The ruleset and its diagnostics belong to the default session: another session is
    // refused rather than shown the decisions of every project on the daemon.
    assert_eq!(
        handle(&s, "POST", "/v1/sessions", &json!({"project": "demo-b"})).status,
        200
    );
    let r = handle(&s, "GET", "/v1/sessions/demo-b/rules/requests", &json!({}));
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(
        r.body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("FAILED_PRECONDITION"),
        "{}",
        r.body
    );
}

/// A resource hook that reports one outstanding root per scope and records the scopes it
/// was asked about, so the tests can see that a session is only ever asked about itself.
struct FakeResources {
    scopes: Mutex<Vec<Scope>>,
    roots: usize,
    fail: bool,
}

impl FakeResources {
    fn new(roots: usize, fail: bool) -> Arc<Self> {
        Arc::new(Self {
            scopes: Mutex::new(Vec::new()),
            roots,
            fail,
        })
    }
}

impl ResourceHook for FakeResources {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn collect(
        &self,
        scope: &Scope,
        budget: RootBudget,
    ) -> Result<ServiceResources, TransitionFailure> {
        self.scopes.lock().unwrap().push(scope.clone());
        if self.fail {
            return Err(TransitionFailure::new("fake", "the fake store is poisoned"));
        }
        let owner = scope.project().unwrap_or("default").to_owned();
        let mut roots = vec![RetentionRoot {
            kind: "transaction".to_owned(),
            id: format!("tx-{owner}"),
            count: 1,
            bytes: 128,
            outstanding: true,
        }];
        roots.extend((0..self.roots).map(|i| RetentionRoot {
            kind: "history".to_owned(),
            id: format!("h-{i}"),
            count: 1,
            bytes: 8,
            outstanding: false,
        }));
        Ok(ServiceResources {
            service: "fake".to_owned(),
            gauges: vec![
                Gauge::logical("history.total_bytes", Unit::Bytes, 1024, Some(4096))
                    .with_reclaimable(256),
            ],
            refusals: vec![fireemu_core_types::resources::Refusal {
                reason: "capacity".to_owned(),
                count: 2,
            }],
            roots: budget.bound(roots),
        })
    }
}

#[test]
fn resource_diagnostics_are_privileged_session_scoped_and_bounded() {
    let hook = FakeResources::new(2, false);
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.resource_hooks = vec![hook.clone()];

    // The report names retention roots, so a page needs the token even to read it.
    let page = RequestHeaders {
        origin: Some("http://localhost:5173".to_owned()),
        ..RequestHeaders::default()
    };
    let r = handle_with(
        &s,
        "GET",
        "/v1/sessions/default/resources",
        &page,
        &json!({}),
    );
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(
        hook.scopes.lock().unwrap().is_empty(),
        "a refused request collects nothing"
    );
    let with_token = RequestHeaders {
        origin: Some("http://localhost:5173".to_owned()),
        authorization: Some("Bearer test-token".to_owned()),
        ..RequestHeaders::default()
    };
    let r = handle_with(
        &s,
        "GET",
        "/v1/sessions/default/resources",
        &with_token,
        &json!({}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["schemaVersion"], 1);
    assert_eq!(r.body["session"], "default");
    assert_eq!(r.body["project"], "demo-app");
    assert_eq!(r.body["complete"], true);
    assert!(
        r.body["headers"].is_null(),
        "the response carries no request data"
    );
    let services = r.body["services"].as_array().unwrap();
    let snapshots = services
        .iter()
        .find(|s| s["service"] == "snapshots")
        .unwrap();
    assert_eq!(snapshots["gauges"][0]["id"], "snapshots.retained");
    assert_eq!(snapshots["gauges"][0]["limit"], MAX_SNAPSHOTS_PER_SESSION);
    let fake = services.iter().find(|s| s["service"] == "fake").unwrap();
    assert_eq!(
        fake["gauges"][0],
        json!({"id": "history.total_bytes", "measure": "logical", "unit": "bytes", "current": 1024, "limit": 4096, "reclaimable": 256})
    );
    assert_eq!(
        fake["refusals"],
        json!([{"reason": "capacity", "count": 2}])
    );
    assert_eq!(fake["roots"]["total"], 3);
    assert_eq!(fake["roots"]["truncated"], false);
    assert_eq!(fake["roots"]["items"][0]["id"], "tx-default");
    assert_eq!(fake["roots"]["items"][0]["outstanding"], true);
    assert!(matches!(
        hook.scopes.lock().unwrap().as_slice(),
        [Scope::AllExcept(_)]
    ));

    // Another session is asked about its own project only, and sees only its own roots.
    let r = handle(
        &s,
        "POST",
        "/v1/sessions",
        &json!({"name": "other", "project": "demo-other"}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let r = handle(&s, "GET", "/v1/sessions/other/resources", &json!({}));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["project"], "demo-other");
    let fake = r.body["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["service"] == "fake")
        .unwrap()
        .clone();
    let ids: Vec<&str> = fake["roots"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"tx-demo-other"));
    assert!(!ids.contains(&"tx-default"), "{ids:?}");
    assert_eq!(
        hook.scopes.lock().unwrap().last(),
        Some(&Scope::Project("demo-other".to_owned()))
    );
    assert_eq!(
        handle(&s, "GET", "/v1/sessions/nope/resources", &json!({})).status,
        404
    );
}

#[test]
fn resource_diagnostics_are_bounded_and_name_a_failing_service() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    // A large root set is truncated to the budget, outstanding roots first, and says so.
    let big = FakeResources::new(500, false);
    s.resource_hooks = vec![big];
    let r = handle(&s, "GET", "/v1/sessions/default/resources", &json!({}));
    let fake = r.body["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["service"] == "fake")
        .unwrap()
        .clone();
    assert_eq!(fake["roots"]["total"], 501);
    assert_eq!(fake["roots"]["truncated"], true);
    assert_eq!(
        fake["roots"]["items"].as_array().unwrap().len(),
        RootBudget::DEFAULT.max_roots
    );
    assert_eq!(fake["roots"]["items"][0]["id"], "tx-default");

    // A hook that cannot report is named, and the report says it is incomplete.
    s.resource_hooks = vec![FakeResources::new(0, true)];
    let r = handle(&s, "GET", "/v1/sessions/default/resources", &json!({}));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["complete"], false);
    assert_eq!(
        r.body["errors"],
        json!([{"service": "fake", "message": "the fake store is poisoned"}])
    );
}

#[test]
fn quiescence_assertions_need_exact_allowances_and_refuse_incomplete_reports() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.resource_hooks = vec![FakeResources::new(1, false)];
    let path = "/v1/sessions/default/resources:assertQuiescent";

    let r = handle(&s, "POST", path, &json!({}));
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(r.body["quiescent"], false);
    assert_eq!(
        r.body["leaks"],
        json!([{"service": "fake", "kind": "transaction", "id": "tx-default", "count": 1, "bytes": 128}])
    );
    assert_eq!(r.body["staleAllowances"], json!([]));

    let allow = json!({"service": "fake", "kind": "transaction", "id": "tx-default", "reason": "the test holds it"});
    let r = handle(&s, "POST", path, &json!({"allow": [allow]}));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["quiescent"], true);

    // A prefix, another kind or another service allows nothing and is reported stale.
    for stale in [
        json!({"service": "fake", "kind": "transaction", "id": "tx-", "reason": "prefix"}),
        json!({"service": "fake", "kind": "listener", "id": "tx-default", "reason": "kind"}),
        json!({"service": "snapshots", "kind": "transaction", "id": "tx-default", "reason": "service"}),
    ] {
        let r = handle(&s, "POST", path, &json!({"allow": [stale.clone()]}));
        assert_eq!(r.status, 409, "{}", r.body);
        assert_eq!(r.body["leaks"].as_array().unwrap().len(), 1);
        assert_eq!(r.body["staleAllowances"], json!([stale]));
    }

    // Allowances are validated at the boundary.
    for bad in [
        json!({"allow": "everything"}),
        json!({"allow": [{"service": "fake", "kind": "transaction"}]}),
        json!({"allow": [{"service": "fake", "kind": "transaction", "id": "", "reason": "x"}]}),
        json!({"allow": [{"service": "fake", "kind": "transaction", "id": "tx-default", "reason": "bad\u{0}byte"}]}),
        json!({"allow": [{"service": "fake", "kind": "transaction", "id": "x".repeat(300), "reason": "long"}]}),
        json!({"allow": (0..65).map(|i| json!({"service": "fake", "kind": "k", "id": format!("{i}"), "reason": "many"})).collect::<Vec<_>>()}),
    ] {
        let r = handle(&s, "POST", path, &bad);
        assert_eq!(r.status, 400, "{bad} => {}", r.body);
    }

    // The assertion is privileged for pages like every other mutation-grade route.
    let page = RequestHeaders {
        origin: Some("http://localhost:5173".to_owned()),
        ..RequestHeaders::default()
    };
    assert_eq!(handle_with(&s, "POST", path, &page, &json!({})).status, 403);

    // A truncated or failed report cannot prove quiescence.
    s.resource_hooks = vec![FakeResources::new(500, false)];
    let r = handle(&s, "POST", path, &json!({"allow": [allow.clone()]}));
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(r.body["truncatedServices"], json!(["fake"]));
    s.resource_hooks = vec![FakeResources::new(0, true)];
    let r = handle(&s, "POST", path, &json!({}));
    assert_eq!(r.status, 500, "{}", r.body);
}

#[test]
fn the_resources_guard_holds_with_query_strings_and_the_report_is_never_cached() {
    let hook = FakeResources::new(1, false);
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.resource_hooks = vec![hook.clone()];
    let page = RequestHeaders {
        origin: Some("http://localhost:5173".to_owned()),
        ..RequestHeaders::default()
    };
    for path in [
        "/v1/sessions/default/resources?",
        "/v1/sessions/default/resources?x=1",
        "/v1/sessions/default/resources?%2F",
    ] {
        let r = handle_with(&s, "GET", path, &page, &json!({}));
        assert_eq!(r.status, 403, "{path}: {}", r.body);
    }
    let r = handle_with(
        &s,
        "POST",
        "/v1/sessions/default/resources:assertQuiescent?",
        &page,
        &json!({}),
    );
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(
        hook.scopes.lock().unwrap().is_empty(),
        "a refused request collects nothing"
    );
    assert!(fireemu_adapter_http::control::is_no_store_path(
        "/v1/sessions/default/resources"
    ));
    assert!(fireemu_adapter_http::control::is_no_store_path(
        "/v1/sessions/default/resources?x=1"
    ));
    assert!(!fireemu_adapter_http::control::is_no_store_path(
        "/v1/sessions/default/snapshots"
    ));

    // Allowances reject Unicode bidi and zero-width formatting characters as well as C0.
    for bad in ["reason\u{202E}", "id\u{200B}", "\u{2066}kind"] {
        let r = handle(
            &s,
            "POST",
            "/v1/sessions/default/resources:assertQuiescent",
            &json!({"allow": [{"service": "fake", "kind": "transaction", "id": "tx-default", "reason": bad}]}),
        );
        assert_eq!(r.status, 400, "{bad:?} => {}", r.body);
    }
}

/// RSTPS-2: the default session's shared parts are reset behind the locks the services they
/// belong to are held by, so a hook that cannot finish reports the refusal. It used to panic
/// through `expect`, which poisoned those locks and turned every later request against the
/// service into a panic of its own.
#[test]
fn a_reset_hook_that_cannot_finish_refuses_the_reset_instead_of_panicking() {
    let counter = Arc::new(AtomicUsize::new(0));
    let mut s = state(counter.clone());
    let ran = Arc::new(AtomicUsize::new(0));
    let ran_in_hook = Arc::clone(&ran);
    s.reset_hooks = vec![
        Arc::new(move || {
            ran_in_hook.fetch_add(1, Ordering::SeqCst);
            Err("could not provision topic projects/demo-app/topics/jobs: the maximum of 10000 topics has been reached".to_owned())
        }),
        Arc::new(|| Ok(())),
    ];

    let r = handle(&s, "POST", "/v1/sessions/default/reset", &json!({}));

    assert_eq!(r.status, 500, "{}", r.body);
    let message = r.body.to_string();
    assert!(message.contains("10000 topics"), "{message}");
    assert!(message.contains("default"), "{message}");
    assert_eq!(ran.load(Ordering::SeqCst), 1);
    // A later reset still works once the refusal's cause is gone: nothing was poisoned.
    s.reset_hooks = vec![Arc::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })];
    let r = handle(&s, "POST", "/v1/sessions/default/reset", &json!({}));
    assert_eq!(r.status, 200, "{}", r.body);
}

const STORAGE_VALID: &str = "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read: if true; } } }";

/// The control route has no counterpart in production or in the official emulator. The
/// analogous official `PUT /internal/setRules` answers 400 for every source that does not
/// compile, and Firebase Rules `rulesets.create` reports the first error of an invalid
/// source; both are client errors, so the extension answers 400 in either profile and keeps
/// the active generation.
#[test]
fn storage_rules_control_answers_400_for_every_invalid_source_and_keeps_the_active_one() {
    let s = state(Arc::new(AtomicUsize::new(0)));
    assert_eq!(
        handle(
            &s,
            "PUT",
            "/v1/storage/rules",
            &json!({"source": STORAGE_VALID})
        )
        .status,
        200
    );
    let invalid_sources = [
        "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow get: if ; } } }",
        "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow get: if f(); } function f() { return f(); } } }",
        "not rules at all",
        "",
    ];
    for source in invalid_sources {
        let response = handle(&s, "PUT", "/v1/storage/rules", &json!({"source": source}));
        assert_eq!(response.status, 400, "{source}: {}", response.body);
        assert!(
            response.body["error"]["message"]
                .as_str()
                .or_else(|| response.body["message"].as_str())
                .is_some_and(|message| message.starts_with("INVALID_ARGUMENT : rules do not parse")),
            "{source}: {}",
            response.body
        );
        let readback = handle(&s, "GET", "/v1/storage/rules", &json!({}));
        assert_eq!(readback.status, 200);
        assert_eq!(readback.body["source"], STORAGE_VALID, "{source}");
    }
}

#[test]
fn storage_rules_control_still_requires_a_string_source() {
    let s = state(Arc::new(AtomicUsize::new(0)));
    assert_eq!(
        handle(&s, "PUT", "/v1/storage/rules", &json!({})).status,
        400
    );
    assert_eq!(
        handle(&s, "PUT", "/v1/storage/rules", &json!({"source": 7})).status,
        400
    );
}

/// A functions hook that counts how often the control API told it the clock moved.
struct ClockCounting(AtomicUsize);

impl ClockCounting {
    fn moves(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl fireemu_adapter_http::control::FunctionsHook for ClockCounting {
    fn on_clock_changed(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn run_schedule(
        &self,
        _function: &str,
    ) -> Result<(), fireemu_adapter_http::control::RunScheduleError> {
        Ok(())
    }
    fn is_idle(&self) -> bool {
        true
    }
    fn idle_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::new(tokio::sync::Notify::new())
    }
    fn status(&self) -> Value {
        json!({})
    }
    fn publish(
        &self,
        _topic: &str,
        _messages: &[Value],
    ) -> Result<Vec<String>, fireemu_adapter_http::control::PublishMessagesError> {
        Err(fireemu_adapter_http::control::PublishMessagesError::Invalid("not used".to_owned()))
    }
    fn project(&self) -> String {
        "demo-app".to_owned()
    }
}

/// A functions hook whose runner was retired by a dropped half write: settling answers what
/// `FunctionsRuntime::sync_clock` answers then (pinned in fireemu-adapter-functions tests/runtime.rs,
/// `a_clock_call_after_a_retired_half_write_fails_until_a_dispatch_recovers_the_runner`).
struct RetiredRunner;

const RETIRED_RUNNER_ERROR: &str =
    r#"runner clock synchronization failed: RunnerGone("runner exited")"#;

impl fireemu_adapter_http::control::FunctionsHook for RetiredRunner {
    fn on_clock_changed(&self) {}
    fn sync_clock(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async { Err(RETIRED_RUNNER_ERROR.to_owned()) })
    }
    fn run_schedule(
        &self,
        _function: &str,
    ) -> Result<(), fireemu_adapter_http::control::RunScheduleError> {
        Ok(())
    }
    fn is_idle(&self) -> bool {
        true
    }
    fn idle_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::new(tokio::sync::Notify::new())
    }
    fn status(&self) -> Value {
        json!({})
    }
    fn publish(
        &self,
        _topic: &str,
        _messages: &[Value],
    ) -> Result<Vec<String>, fireemu_adapter_http::control::PublishMessagesError> {
        Err(fireemu_adapter_http::control::PublishMessagesError::Invalid("not used".to_owned()))
    }
    fn project(&self) -> String {
        "demo-app".to_owned()
    }
}

/// A clock change while the runner is retired answers 503 `CLOCK_NOT_SETTLED` with the runtime's
/// reason, as the CHANGELOG says; the move itself was applied.
#[tokio::test]
async fn a_retired_runner_answers_clock_not_settled() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.functions = Some(Arc::new(RetiredRunner));
    for (action, body) in [
        ("clock:advance", json!({"seconds": 1})),
        ("clock:freeze", json!({})),
    ] {
        let response = fireemu_adapter_http::control::handle_async(
            &s,
            "POST",
            &format!("/v1/sessions/default/{action}"),
            &RequestHeaders::default(),
            &body,
        )
        .await;
        assert_eq!(response.status, 503, "{action}: {}", response.body);
        assert_eq!(
            response.body["error"]["message"],
            json!(format!("CLOCK_NOT_SETTLED : {RETIRED_RUNNER_ERROR}")),
            "{action}: {}",
            response.body
        );
    }
}

/// Every clock route that moves the clock tells the functions runtime once, so schedules come
/// due; a refused move changes nothing and tells nobody. Only `clock:set` can opt in to going
/// backwards, and each opt-in rewind is counted in `backwardsSets`.
#[test]
fn the_clock_routes_notify_functions_on_success_only_and_count_rewinds() {
    let functions = Arc::new(ClockCounting(AtomicUsize::new(0)));
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.functions = Some(functions.clone());
    let post = |action: &str, body: Value| {
        handle(&s, "POST", &format!("/v1/sessions/default/{action}"), &body)
    };
    let clock = |response: &fireemu_adapter_http::identity_toolkit::JsonResponse| {
        response.body["clock"].as_str().unwrap().to_owned()
    };

    let advanced = post("clock:advance", json!({"seconds": 60}));
    assert_eq!(advanced.status, 200, "{}", advanced.body);
    assert_eq!(clock(&advanced), "2026-08-29T12:02:00Z");
    assert_eq!(advanced.body["backwardsSets"], 0);
    assert_eq!(functions.moves(), 1);
    let millis = post("clock:advance", json!({"millis": 500}));
    assert_eq!(
        LogicalInstant::parse_rfc3339(&clock(&millis)).unwrap(),
        LogicalInstant::parse_rfc3339("2026-08-29T12:02:00.5Z").unwrap()
    );
    assert_eq!(functions.moves(), 2);

    let forward = post(
        "clock:advanceTo",
        json!({"instant": "2026-08-29T12:10:00Z"}),
    );
    assert_eq!(forward.status, 200, "{}", forward.body);
    assert_eq!(clock(&forward), "2026-08-29T12:10:00Z");
    assert_eq!(functions.moves(), 3);
    let same = post(
        "clock:advanceTo",
        json!({"instant": "2026-08-29T12:10:00Z"}),
    );
    assert_eq!(
        same.status, 200,
        "an advance to the current instant is accepted"
    );
    assert_eq!(functions.moves(), 4);

    // Refused moves: the clock stays, the counter stays, nobody is told.
    let refusals = [
        post(
            "clock:advanceTo",
            json!({"instant": "2026-08-29T12:00:00Z"}),
        ),
        // advanceTo has no opt-in, so allowBackwards is ignored there.
        post(
            "clock:advanceTo",
            json!({"instant": "2026-08-29T12:00:00Z", "allowBackwards": true}),
        ),
        post("clock:set", json!({"instant": "2026-08-29T12:00:00Z"})),
        // Only a JSON boolean opts in.
        post(
            "clock:set",
            json!({"instant": "2026-08-29T12:00:00Z", "allowBackwards": "true"}),
        ),
        post("clock:advance", json!({"seconds": -1})),
        post("clock:advance", json!({})),
        post("clock:set", json!({})),
        post("clock:advanceTo", json!({"instant": "yesterday"})),
    ];
    for (i, refusal) in refusals.iter().enumerate() {
        assert_eq!(refusal.status, 400, "refusal {i}: {}", refusal.body);
        assert!(refusal.body.to_string().contains("INVALID_ARGUMENT"), "{i}");
    }
    assert_eq!(functions.moves(), 4);
    let unchanged = handle(&s, "GET", "/v1/sessions/default", &json!({}));
    assert_eq!(unchanged.body["clock"]["clock"], "2026-08-29T12:10:00Z");
    assert_eq!(unchanged.body["clock"]["backwardsSets"], 0);

    // An opt-in rewind moves the clock, is counted, and tells the functions runtime.
    let rewound = post(
        "clock:set",
        json!({"instant": "2026-08-29T12:01:00Z", "allowBackwards": true}),
    );
    assert_eq!(rewound.status, 200, "{}", rewound.body);
    assert_eq!(clock(&rewound), "2026-08-29T12:01:00Z");
    assert_eq!(rewound.body["backwardsSets"], 1);
    assert_eq!(functions.moves(), 5);
    // An opt-in set to a later instant is not a rewind.
    let later = post(
        "clock:set",
        json!({"instant": "2026-08-29T12:30:00Z", "allowBackwards": true}),
    );
    assert_eq!(later.body["backwardsSets"], 1);
    assert_eq!(functions.moves(), 6);
    let again = post(
        "clock:set",
        json!({"instant": "2026-08-29T12:20:00Z", "allowBackwards": true}),
    );
    assert_eq!(again.body["backwardsSets"], 2);
    let session = handle(&s, "GET", "/v1/sessions/default", &json!({}));
    assert_eq!(session.body["clock"]["clock"], "2026-08-29T12:20:00Z");
    assert_eq!(session.body["clock"]["backwardsSets"], 2);
    let moves_before = functions.moves();
    // A plain forward set needs no opt-in: it moves the clock, is no rewind, tells the runtime.
    let forward_set = post("clock:set", json!({"instant": "2026-08-29T12:40:00Z"}));
    assert_eq!(forward_set.status, 200, "{}", forward_set.body);
    assert_eq!(clock(&forward_set), "2026-08-29T12:40:00Z");
    assert_eq!(forward_set.body["backwardsSets"], 2);
    assert_eq!(functions.moves(), moves_before + 1);
}

/// An empty function name is not a run request at all, and a name the functions runtime
/// refuses as unknown is a bad request (the manual control is fireemu's own).
#[test]
fn a_manual_run_route_without_a_name_is_not_found() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.functions = Some(Arc::new(FakeFunctions::default()));
    let nameless = handle(
        &s,
        "POST",
        "/v1/sessions/default/functions/:run",
        &json!({}),
    );
    assert_eq!(nameless.status, 404, "{}", nameless.body);
    let unknown = handle(
        &s,
        "POST",
        "/v1/sessions/default/functions/nosuch:run",
        &json!({}),
    );
    assert_eq!(unknown.status, 400, "{}", unknown.body);
    assert!(
        unknown.body.to_string().contains("INVALID_ARGUMENT"),
        "{}",
        unknown.body
    );
}

/// A manual schedule run refused because the event queue is full answers 429
/// `RESOURCE_EXHAUSTED`, as the other local capacity refusals do, and claims nothing was
/// enqueued; a run the function or its overlap policy refuses stays 400 `INVALID_ARGUMENT`.
#[test]
fn a_manual_run_refused_for_capacity_answers_resource_exhausted() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.functions = Some(Arc::new(FakeFunctions::default()));
    let run = |name: &str| {
        handle(
            &s,
            "POST",
            &format!("/v1/sessions/default/functions/{name}:run"),
            &json!({}),
        )
    };
    let full = run("full");
    assert_eq!(full.status, 429, "{}", full.body);
    assert!(
        full.body.to_string().contains("RESOURCE_EXHAUSTED"),
        "{}",
        full.body
    );
    assert!(full.body.get("enqueued").is_none());
    let busy = run("busy");
    assert_eq!(busy.status, 400, "{}", busy.body);
    assert!(
        busy.body.to_string().contains("INVALID_ARGUMENT"),
        "{}",
        busy.body
    );
    let ok = run("tick");
    assert_eq!(ok.status, 200);
    assert_eq!(ok.body["enqueued"], true);
}

/// `:run` on a task-queue function releases waiting Cloud Tasks (all, or the one named by
/// `task`) instead of enqueueing a schedule run; an unknown task id is a 404 and a malformed
/// `task` is a 400. This is how a test or the console runs a task whose `scheduleTime` is hours
/// away without moving the clock.
#[test]
fn run_on_a_task_queue_releases_the_waiting_tasks() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.functions = Some(Arc::new(FakeFunctions::default()));
    let run = |body: Value| {
        handle(
            &s,
            "POST",
            "/v1/sessions/default/functions/queue:run",
            &body,
        )
    };
    let all = run(json!({}));
    assert_eq!(all.status, 200, "{}", all.body);
    assert_eq!(all.body["released"], 2);
    assert_eq!(all.body["function"], "queue");
    assert!(all.body.get("enqueued").is_none());
    let one = run(json!({"task": "a"}));
    assert_eq!(one.status, 200, "{}", one.body);
    assert_eq!(one.body["released"], 1);
    let missing = run(json!({"task": "zzz"}));
    assert_eq!(missing.status, 404, "{}", missing.body);
    for bad in [
        json!({"task": 7}),
        json!({"task": ""}),
        json!({"task": ["a"]}),
    ] {
        let refused = run(bad.clone());
        assert_eq!(refused.status, 400, "{bad}: {}", refused.body);
    }
    // A schedule function still takes the schedule path.
    let tick = handle(
        &s,
        "POST",
        "/v1/sessions/default/functions/tick:run",
        &json!({"task": "a"}),
    );
    assert_eq!(tick.body["enqueued"], true, "{}", tick.body);
}

/// `POST /v1/firestore/listen:expire` fires the Firestore enforcer's signal and answers how many
/// end-user streams it ended; without an enforcer there is nothing to end, which is said.
#[test]
fn listen_expiry_is_fired_by_its_route_and_refused_without_an_enforcer() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    let r = handle(&s, "POST", "/v1/firestore/listen:expire", &json!({}));
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(
        r.body.to_string().contains("FAILED_PRECONDITION"),
        "{}",
        r.body
    );

    let fired = Arc::new(AtomicUsize::new(0));
    let counter = fired.clone();
    s.firestore_listen_expiry = Some(Arc::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        3
    }));
    let r = handle(&s, "POST", "/v1/firestore/listen:expire", &json!({}));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body, json!({"expired": 3}));
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    // Only POST fires it.
    let r = handle(&s, "GET", "/v1/firestore/listen:expire", &json!({}));
    assert_eq!(r.status, 404, "{}", r.body);
    assert_eq!(fired.load(Ordering::SeqCst), 1);
}

/// A page must present the control token to fire it, like every other control mutation.
#[test]
fn a_page_needs_the_control_token_to_expire_listen_streams() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    let fired = Arc::new(AtomicUsize::new(0));
    let counter = fired.clone();
    s.firestore_listen_expiry = Some(Arc::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        0
    }));
    let page = RequestHeaders {
        origin: Some("http://localhost:5173".to_owned()),
        ..RequestHeaders::default()
    };
    let r = handle_with(&s, "POST", "/v1/firestore/listen:expire", &page, &json!({}));
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(fired.load(Ordering::SeqCst), 0);
    let page = RequestHeaders {
        authorization: Some("Bearer test-token".to_owned()),
        ..page
    };
    let r = handle_with(&s, "POST", "/v1/firestore/listen:expire", &page, &json!({}));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(fired.load(Ordering::SeqCst), 1);
}

/// With `network.allowNonLoopbackHosts` a forwarder in the listener's network namespace can
/// deliver another host's client as a loopback peer, so every control request needs the control
/// token, from a process as from a page; the health checks stay open.
#[test]
fn an_exposed_daemon_requires_the_control_token_for_every_control_request() {
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.require_control_token = true;
    let process = RequestHeaders::default();
    for (method, path) in [
        ("GET", "/v1/rules"),
        ("GET", "/v1/sessions"),
        ("POST", "/v1/sessions/default/reset"),
        ("GET", "/v1/capabilities?x=1"),
    ] {
        let r = handle_with(&s, method, path, &process, &json!({}));
        assert_eq!(r.status, 403, "{method} {path}: {}", r.body);
        assert!(
            r.body.to_string().contains("CONTROL_TOKEN_REQUIRED"),
            "{}",
            r.body
        );
        let wrong = RequestHeaders {
            authorization: Some("Bearer not-the-token".to_owned()),
            ..RequestHeaders::default()
        };
        assert_eq!(
            handle_with(&s, method, path, &wrong, &json!({})).status,
            403
        );
    }
    let with_token = RequestHeaders {
        authorization: Some("Bearer test-token".to_owned()),
        ..RequestHeaders::default()
    };
    assert_eq!(
        handle_with(&s, "GET", "/v1/rules", &with_token, &json!({})).status,
        200
    );
    for path in ["/health/live", "/health/ready"] {
        assert_eq!(
            handle_with(&s, "GET", path, &process, &json!({})).status,
            200
        );
    }
    // Not exposed: a process keeps its unauthenticated access, as before.
    s.require_control_token = false;
    assert_eq!(
        handle_with(&s, "GET", "/v1/rules", &process, &json!({})).status,
        200
    );
}

/// A functions hook that knows nothing of task queues takes the schedule path for every name and
/// releases nothing: the trait's defaults.
#[test]
fn the_default_hook_has_no_task_queues_and_releases_nothing() {
    use fireemu_adapter_http::control::FunctionsHook as _;
    let hook = ClockCounting(AtomicUsize::new(0));
    assert!(!hook.is_task_queue("queue"));
    assert_eq!(hook.run_tasks_now("queue", None), 0);
    assert_eq!(hook.run_tasks_now("queue", Some("a")), 0);
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.functions = Some(Arc::new(ClockCounting(AtomicUsize::new(0))));
    let r = handle(
        &s,
        "POST",
        "/v1/sessions/default/functions/queue:run",
        &json!({"task": "a"}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["enqueued"], true, "{}", r.body);
    assert!(r.body.get("released").is_none());
}

#[tokio::test]
async fn await_idle_validates_and_echoes_scope_even_without_functions() {
    let state = state(Arc::new(AtomicUsize::new(0)));
    for scope in [json!("unknown"), json!(true), json!(null)] {
        let response =
            fireemu_adapter_http::control::await_idle(&state, &json!({"scope": scope})).await;
        assert_eq!(response.status, 400);
    }
    for scope in ["all", "runnable"] {
        let response =
            fireemu_adapter_http::control::await_idle(&state, &json!({"scope": scope})).await;
        assert_eq!(response.status, 200);
        assert_eq!(response.body["scope"], scope);
    }
    let response = fireemu_adapter_http::control::await_idle(&state, &json!({})).await;
    assert_eq!(response.body["scope"], "all");
}

struct ScopedFunctions {
    future_only: std::sync::atomic::AtomicBool,
    notify: Arc<tokio::sync::Notify>,
}

impl fireemu_adapter_http::control::FunctionsHook for ScopedFunctions {
    fn on_clock_changed(&self) {}
    fn run_schedule(&self, _: &str) -> Result<(), fireemu_adapter_http::control::RunScheduleError> {
        Ok(())
    }
    fn is_idle(&self) -> bool {
        false
    }
    fn is_idle_with_scope(&self, scope: fireemu_adapter_http::control::IdleScope) -> bool {
        scope == fireemu_adapter_http::control::IdleScope::Runnable
            && self.future_only.load(Ordering::SeqCst)
    }
    fn idle_diagnostics(&self, _: fireemu_adapter_http::control::IdleScope) -> Value {
        json!({"excluded": 1, "failedTotal": 2, "waiting": [{"excluded": true, "reason": "retryBackoff"}]})
    }
    fn idle_notify(&self) -> Arc<tokio::sync::Notify> {
        self.notify.clone()
    }
    fn status(&self) -> Value {
        json!({"tasksInFlight": 1})
    }
    fn publish(
        &self,
        _: &str,
        _: &[Value],
    ) -> Result<Vec<String>, fireemu_adapter_http::control::PublishMessagesError> {
        Ok(vec![])
    }
    fn project(&self) -> String {
        "demo-app".into()
    }
}

#[tokio::test]
async fn await_idle_scope_keeps_default_and_wakes_on_future_retry_transition() {
    let mut state = state(Arc::new(AtomicUsize::new(0)));
    let functions = Arc::new(ScopedFunctions {
        future_only: std::sync::atomic::AtomicBool::new(false),
        notify: Arc::new(tokio::sync::Notify::new()),
    });
    state.functions = Some(functions.clone());
    let response =
        fireemu_adapter_http::control::await_idle(&state, &json!({"timeoutSeconds": 0})).await;
    assert_eq!(response.status, 504);
    assert_eq!(response.body["error"]["status"]["tasks"]["excluded"], 0);
    assert_eq!(response.body["error"]["status"]["tasks"]["future"], 1);
    assert_eq!(
        response.body["error"]["status"]["tasks"]["waiting"][0]["excluded"],
        false
    );
    assert!(response.body.to_string().contains("failedTotal"));
    let advance = async {
        tokio::task::yield_now().await;
        functions.future_only.store(true, Ordering::SeqCst);
        functions.notify.notify_waiters();
    };
    let request = json!({"scope": "runnable", "timeoutSeconds": 1});
    let (response, ()) = tokio::join!(
        fireemu_adapter_http::control::await_idle(&state, &request),
        advance
    );
    assert_eq!(response.status, 200);
    assert_eq!(response.body["scope"], "runnable");
    assert_eq!(response.body["tasks"]["excluded"], 1);
    assert_eq!(response.body["tasks"]["waiting"][0]["excluded"], true);
    let response =
        fireemu_adapter_http::control::await_idle(&state, &json!({"timeoutSeconds": 0})).await;
    assert_eq!(response.status, 504);

    // Compact mode omits full functions status on 200, while preserving it on 504 timeout.
    let compact_ok = fireemu_adapter_http::control::await_idle(
        &state,
        &json!({"scope": "runnable", "compact": true, "timeoutSeconds": 1}),
    )
    .await;
    assert_eq!(compact_ok.status, 200);
    assert!(compact_ok.body.get("status").is_none());
    assert_eq!(compact_ok.body["tasks"]["excluded"], 1);

    let compact_timeout = fireemu_adapter_http::control::await_idle(
        &state,
        &json!({"scope": "all", "compact": true, "timeoutSeconds": 0}),
    )
    .await;
    assert_eq!(compact_timeout.status, 504);
    assert!(
        compact_timeout.body["error"]["status"]
            .get("tasksInFlight")
            .is_some(),
        "compact 504 must retain full functions status: {}",
        compact_timeout.body
    );
}

#[tokio::test]
async fn await_idle_scopes_broker_by_session_and_rejects_unknown_sessions() {
    struct ProjectScopedBroker {
        busy_project: String,
        notify: Arc<tokio::sync::Notify>,
    }
    impl fireemu_adapter_http::control::BrokerIdleHook for ProjectScopedBroker {
        fn is_idle(
            &self,
            scope: &fireemu_core_session::tenancy::Scope,
            include_deferred: bool,
        ) -> bool {
            !(include_deferred && scope.owns_project(&self.busy_project))
        }
        fn state_version(&self) -> u64 {
            1
        }
        fn idle_notify(&self) -> Arc<tokio::sync::Notify> {
            self.notify.clone()
        }
        fn idle_diagnostics(&self, scope: &fireemu_core_session::tenancy::Scope) -> Value {
            if scope.owns_project(&self.busy_project) {
                json!({
                    "inFlight": 0,
                    "ready": 0,
                    "deferred": 1,
                    "nextEligibleRetryAt": "2026-01-01T00:00:05Z",
                    "subscriptions": [{"subscription": format!("projects/{}/subscriptions/s1", self.busy_project), "state": "deferred"}],
                    "truncated": 0,
                })
            } else {
                json!({
                    "inFlight": 0,
                    "ready": 0,
                    "deferred": 0,
                    "nextEligibleRetryAt": Value::Null,
                    "subscriptions": [],
                    "truncated": 0,
                })
            }
        }
    }

    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.tenancy
        .write()
        .unwrap()
        .register("demo-other", &[], &[])
        .unwrap();
    s.sessions
        .lock()
        .unwrap()
        .insert("other".to_owned(), "demo-other".to_owned());
    s.broker = Some(Arc::new(ProjectScopedBroker {
        busy_project: "demo-other".to_owned(),
        notify: Arc::new(tokio::sync::Notify::new()),
    }));

    let missing = fireemu_adapter_http::control::await_idle_for_path(
        &s,
        "/v1/sessions/nonexistent:awaitIdle",
        &json!({"includeBroker": true}),
    )
    .await;
    assert_eq!(missing.status, 404);

    // Default session (demo-project) must not wait on or see demo-other's deferred subscription.
    let default_ok = fireemu_adapter_http::control::await_idle_for_path(
        &s,
        "/v1/sessions/default:awaitIdle",
        &json!({"scope": "all", "includeBroker": true, "timeoutSeconds": 0.05}),
    )
    .await;
    assert_eq!(default_ok.status, 200);
    assert_eq!(default_ok.body["broker"]["deferred"], 0);
    assert_eq!(default_ok.body["broker"]["subscriptions"], json!([]));

    // The other session (demo-other) sees its own deferred subscription and times out in scope=all.
    let other_timeout = fireemu_adapter_http::control::await_idle_for_path(
        &s,
        "/v1/sessions/other:awaitIdle",
        &json!({"scope": "all", "includeBroker": true, "timeoutSeconds": 0.02}),
    )
    .await;
    assert_eq!(other_timeout.status, 504);
    assert_eq!(
        other_timeout.body["error"]["status"]["broker"]["deferred"],
        1
    );
}

#[tokio::test]
async fn await_idle_rechecks_functions_when_broker_transitions_work_into_functions() {
    struct HandoffFunctions {
        busy: std::sync::atomic::AtomicBool,
        notify: Arc<tokio::sync::Notify>,
    }
    impl fireemu_adapter_http::control::FunctionsHook for HandoffFunctions {
        fn on_clock_changed(&self) {}
        fn run_schedule(
            &self,
            _: &str,
        ) -> Result<(), fireemu_adapter_http::control::RunScheduleError> {
            Ok(())
        }
        fn is_idle(&self) -> bool {
            !self.busy.load(Ordering::SeqCst)
        }
        fn idle_notify(&self) -> Arc<tokio::sync::Notify> {
            self.notify.clone()
        }
        fn status(&self) -> Value {
            json!({"busy": self.busy.load(Ordering::SeqCst)})
        }
        fn publish(
            &self,
            _: &str,
            _: &[Value],
        ) -> Result<Vec<String>, fireemu_adapter_http::control::PublishMessagesError> {
            Ok(vec![])
        }
        fn project(&self) -> String {
            "demo-project".into()
        }
    }
    struct HandoffBroker {
        functions: Arc<HandoffFunctions>,
        handed_off: std::sync::atomic::AtomicBool,
        version: AtomicUsize,
        notify: Arc<tokio::sync::Notify>,
    }
    impl fireemu_adapter_http::control::BrokerIdleHook for HandoffBroker {
        fn is_idle(&self, _: &fireemu_core_session::tenancy::Scope, _: bool) -> bool {
            // Simulate a push delivery handing off new work to Functions just before reporting idle.
            if !self.handed_off.swap(true, Ordering::SeqCst) {
                self.functions.busy.store(true, Ordering::SeqCst);
                self.version.fetch_add(1, Ordering::SeqCst);
            }
            true
        }
        fn state_version(&self) -> u64 {
            self.version.load(Ordering::SeqCst) as u64
        }
        fn idle_notify(&self) -> Arc<tokio::sync::Notify> {
            self.notify.clone()
        }
        fn idle_diagnostics(&self, _: &fireemu_core_session::tenancy::Scope) -> Value {
            json!({"inFlight": 0, "ready": 0, "deferred": 0, "nextEligibleRetryAt": Value::Null, "subscriptions": [], "truncated": 0})
        }
    }

    let mut s = state(Arc::new(AtomicUsize::new(0)));
    let functions = Arc::new(HandoffFunctions {
        busy: std::sync::atomic::AtomicBool::new(false),
        notify: Arc::new(tokio::sync::Notify::new()),
    });
    let broker = Arc::new(HandoffBroker {
        functions: functions.clone(),
        handed_off: std::sync::atomic::AtomicBool::new(false),
        version: AtomicUsize::new(0),
        notify: Arc::new(tokio::sync::Notify::new()),
    });
    s.functions = Some(functions.clone());
    s.broker = Some(broker);

    let timeout = fireemu_adapter_http::control::await_idle(
        &s,
        &json!({"scope": "all", "includeBroker": true, "timeoutSeconds": 0.02}),
    )
    .await;
    assert_eq!(
        timeout.status, 504,
        "must not report 200 when broker handed work to functions between checks"
    );
}

#[test]
fn request_trace_metadata_is_bound_to_the_snapshot_across_reload_and_clear() {
    use fireemu_core_rules::coverage::RequestTrace;
    let s = state(Arc::new(AtomicUsize::new(0)));
    let read = || handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    let empty = read();
    assert_eq!(empty.body["source"], serde_json::Value::Null);
    assert!(empty.body["generation"].as_str().is_some());
    let source = "service cloud.firestore { match /databases/{d}/documents { match /{p=**} { allow read: if true; } } }";
    assert_eq!(
        handle(&s, "PUT", "/v1/rules", &json!({"source":source})).status,
        200
    );
    let a = s.rules.snapshot().unwrap();
    let first = read();
    assert_eq!(first.body["source"], source);
    assert_eq!(
        handle(
            &s,
            "PUT",
            "/v1/storage/rules",
            &json!({"source": STORAGE_VALID})
        )
        .status,
        200
    );
    let storage = handle(&s, "GET", "/v1/storage/rules", &json!({})).body;

    assert_eq!(first.body["generation"], a.generation().to_string());
    let trace = |sequence| RequestTrace {
        project: None,
        sequence,
        database: None,
        method: "get",
        path: "notes/a".into(),
        allowed: true,
        reason: String::new(),
        uid: None,
        expressions: Vec::new(),
    };
    a.diagnostics
        .lock()
        .unwrap()
        .push(&fireemu_core_rules::coverage::Coverage::default(), trace);
    assert_eq!(read().body["requests"].as_array().unwrap().len(), 1);
    // Identical bytes still publish a new generation and a fresh diagnostics ring.
    assert_eq!(
        handle(&s, "PUT", "/v1/rules", &json!({"source":source})).status,
        200
    );
    let b = read();
    assert_eq!(b.body["source"], source);
    assert_ne!(b.body["generation"], first.body["generation"]);
    assert_eq!(b.body["requests"], json!([]));
    assert_eq!(
        handle(&s, "GET", "/v1/storage/rules", &json!({})).body,
        storage
    );
    // A session data reset is distinct from publishing or restoring a ruleset.
    assert_eq!(
        handle(&s, "POST", "/v1/sessions/default/reset", &json!({})).status,
        200
    );
    assert_eq!(read().body, b.body);

    // A late evaluation on the retained snapshot cannot populate the new ring.
    a.diagnostics
        .lock()
        .unwrap()
        .push(&fireemu_core_rules::coverage::Coverage::default(), trace);
    assert_eq!(a.diagnostics.lock().unwrap().requests().len(), 2);
    assert_eq!(read().body["requests"], json!([]));
    // Failed compilation must not change either the source or its generation.
    assert_eq!(
        handle(&s, "PUT", "/v1/rules", &json!({"source":"broken"})).status,
        400
    );
    assert_eq!(read().body, b.body);
    assert_eq!(handle(&s, "DELETE", "/v1/rules", &json!({})).status, 200);
    let cleared = read();
    assert_eq!(cleared.body["source"], serde_json::Value::Null);
    assert_eq!(cleared.body["loaded"], false);
    assert_ne!(cleared.body["generation"], b.body["generation"]);
    assert_eq!(cleared.body["requests"], json!([]));
    // Restoring captured loaded rules publishes a new generation, never the old diagnostics.
    let restored_generation = s.rules.replace_loaded((*a.loaded()).clone()).unwrap();
    let restored = read();
    assert_eq!(restored.body["source"], source);
    assert_eq!(restored.body["generation"], restored_generation.to_string());
    assert_ne!(restored.body["generation"], first.body["generation"]);
    assert_ne!(restored.body["generation"], cleared.body["generation"]);
    assert_eq!(restored.body["requests"], json!([]));
}

#[test]
fn diagnostics_intervals_are_privileged_uncached_and_generation_checked() {
    let s = state(Arc::new(AtomicUsize::new(0)));
    let inspect = "/v1/sessions/default/rules/diagnostics";
    let clear = "/v1/sessions/default/rules/diagnostics:clear";
    let authorized = RequestHeaders {
        authorization: Some("Bearer test-token".to_owned()),
        ..RequestHeaders::default()
    };
    for (method, path) in [("GET", inspect), ("POST", clear)] {
        assert_eq!(
            handle_with(&s, method, path, &RequestHeaders::default(), &json!({})).status,
            403
        );
        assert!(fireemu_adapter_http::control::is_no_store_path(path));
        assert!(fireemu_adapter_http::control::is_no_store_path(&format!(
            "{path}?x=1"
        )));
    }
    let initial = handle_with(&s, "GET", inspect, &authorized, &json!({}));
    assert_eq!(initial.status, 200, "{}", initial.body);
    assert_eq!(initial.body["loaded"], false);
    assert_eq!(initial.body["service"], "firestore");
    assert_eq!(initial.body["generation"], "0");
    assert_eq!(initial.body["interval"], "0");
    for payload in [
        json!({}),
        json!({"expectedGeneration": 0, "expectedInterval": "0"}),
        json!({"expectedGeneration": "0", "expectedInterval": "-1"}),
    ] {
        assert_eq!(
            handle_with(&s, "POST", clear, &authorized, &payload).status,
            400
        );
    }
    assert_eq!(
        handle_with(&s, "POST", inspect, &authorized, &json!({})).status,
        400
    );
    assert_eq!(
        handle_with(&s, "GET", clear, &authorized, &json!({})).status,
        400
    );
    let first = handle_with(
        &s,
        "POST",
        clear,
        &authorized,
        &json!({"expectedGeneration":"0", "expectedInterval":"0"}),
    );
    assert_eq!(first.status, 200, "{}", first.body);
    assert_eq!(first.body["interval"], "1");
    assert_eq!(first.body["generation"], "0");
    assert_eq!(first.body["loaded"], false);
    assert_eq!(
        handle_with(
            &s,
            "POST",
            clear,
            &authorized,
            &json!({"expectedGeneration":"0", "expectedInterval":"0"})
        )
        .status,
        409
    );
    s.rules.replace_source("service cloud.firestore { match /databases/{d}/documents { match /{doc=**} { allow read: if true; } } }").unwrap();
    assert_eq!(
        handle_with(
            &s,
            "POST",
            clear,
            &authorized,
            &json!({"expectedGeneration":"0", "expectedInterval":"0"})
        )
        .status,
        409
    );
    let after = handle_with(&s, "GET", inspect, &authorized, &json!({}));
    assert_eq!(after.body["generation"], "1");
    assert_eq!(after.body["interval"], "0");
    assert_eq!(after.body["loaded"], true);
}

#[test]
fn diagnostics_intervals_refuse_non_default_session_without_mutation() {
    let s = state(Arc::new(AtomicUsize::new(0)));
    let authorized = RequestHeaders {
        authorization: Some("Bearer test-token".to_owned()),
        ..RequestHeaders::default()
    };
    assert_eq!(
        handle(&s, "POST", "/v1/sessions", &json!({"project":"demo-b"})).status,
        200
    );
    for (method, action) in [("GET", "diagnostics"), ("POST", "diagnostics:clear")] {
        let response = handle_with(
            &s,
            method,
            &format!("/v1/sessions/demo-b/rules/{action}"),
            &authorized,
            &json!({"expectedGeneration":"0","expectedInterval":"0"}),
        );
        assert_eq!(response.status, 400, "{}", response.body);
        assert!(response.body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("FAILED_PRECONDITION"));
    }
    assert_eq!(s.rules.snapshot().unwrap().generation(), 0);
}

#[test]
fn diagnostics_clear_releases_coverage_and_ring_without_reloading_or_disabling_traces() {
    use fireemu_core_rules::coverage::RequestTrace;
    use fireemu_core_rules::eval::{evaluate_request_traced, Method, RequestContext, RulesService};
    use fireemu_core_rules::parse::parse_ruleset;
    let s = state(Arc::new(AtomicUsize::new(0)));
    let authorized = RequestHeaders {
        authorization: Some("Bearer test-token".to_owned()),
        ..RequestHeaders::default()
    };
    let source = "service cloud.firestore { match /databases/{d}/documents { match /{doc=**} { allow read: if true; } } }";
    s.rules.replace_source(source).unwrap();
    assert_eq!(
        handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({})).status,
        200
    );
    let parsed = parse_ruleset(source).unwrap();
    let ctx = RequestContext {
        service: RulesService::Firestore,
        method: Method::Get,
        path: "/databases/(default)/documents/a/b".to_owned(),
        auth: None,
        resource: None,
        request_resource: None,
        time_unix_nanos: 0,
        abstract_path: false,
        request_query: None,
    };
    let (_, coverage) = evaluate_request_traced(&parsed, &ctx, None);
    let record = || {
        s.rules
            .snapshot()
            .unwrap()
            .diagnostics
            .lock()
            .unwrap()
            .push(&coverage, |sequence| RequestTrace {
                project: None,
                sequence,
                database: None,
                method: "get",
                path: "a/b".to_owned(),
                allowed: true,
                reason: String::new(),
                uid: None,
                expressions: coverage.trace_entries(),
            });
    };
    record();
    let path = "/v1/sessions/default/rules/diagnostics";
    let before = handle_with(&s, "GET", path, &authorized, &json!({}));
    assert_eq!(before.status, 200);
    assert!(before.body["distinctValueCount"].as_u64().unwrap() > 0);
    assert_eq!(before.body["requestTraceCount"], 1);
    let after = handle_with(
        &s,
        "POST",
        &format!("{path}:clear"),
        &authorized,
        &json!({"expectedGeneration":before.body["generation"], "expectedInterval":before.body["interval"]}),
    );
    assert_eq!(after.status, 200, "{}", after.body);
    assert_eq!(after.body["distinctValueCount"], 0);
    assert_eq!(after.body["observationCount"], 0);
    assert_eq!(after.body["requestTraceCount"], 0);
    assert_eq!(after.body["generation"], before.body["generation"]);
    assert_eq!(s.rules.snapshot().unwrap().source.as_deref(), Some(source));
    record();
    let trace = handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    assert_eq!(trace.body["requests"].as_array().unwrap().len(), 1);
    assert_eq!(trace.body["requests"][0]["sequence"], 2);
}

#[test]
fn diagnostics_control_never_clears_the_storage_registry() {
    let s = state(Arc::new(AtomicUsize::new(0)));
    let authorized = RequestHeaders {
        authorization: Some("Bearer test-token".to_owned()),
        ..RequestHeaders::default()
    };
    let source = "service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, write: if true; } } }";
    assert_eq!(
        handle(&s, "PUT", "/v1/storage/rules", &json!({"source":source})).status,
        200
    );
    let before = handle(&s, "GET", "/v1/storage/rules", &json!({})).body;
    assert_eq!(
        handle_with(
            &s,
            "POST",
            "/v1/sessions/default/rules/diagnostics:clear",
            &authorized,
            &json!({"expectedGeneration":"0","expectedInterval":"0"})
        )
        .status,
        200
    );
    assert_eq!(
        handle(&s, "GET", "/v1/storage/rules", &json!({})).body,
        before
    );
    assert_eq!(
        handle_with(
            &s,
            "POST",
            "/v1/sessions/default/storage/rules/diagnostics:clear",
            &authorized,
            &json!({"expectedGeneration":"0","expectedInterval":"1"})
        )
        .status,
        404
    );
    assert_eq!(
        handle(&s, "GET", "/v1/storage/rules", &json!({})).body,
        before
    );
}

#[test]
fn latin_purpose_control_backfill_uses_index_analysis_for_real_source_postings() {
    use fireemu_adapter_support::lexical::tokenize_query;
    use fireemu_core_firestore::text_search::{SearchOptions, SearchQuery};
    let mut s = state(Arc::new(AtomicUsize::new(0)));
    s.edition = FirestoreEdition::Enterprise;
    let docs = Arc::new(Mutex::new(vec![
        text_build_document("copper", "İris"),
        text_build_document("silver", "Crème"),
    ]));
    s.project_hooks = Some(Arc::new(TextBuildSource(docs)));
    let base = "/v1/sessions/default/firestore/text-indexes";
    let definition = json!({"index": {
        "name": "projects/demo-app/databases/(default)/collectionGroups/products/indexes/latin-purpose",
        "queryScope": "COLLECTION", "apiScope": "ANY_API",
        "fields": [{"fieldPath": "title", "searchConfig": {"textSpec": {"indexSpecs": [{"indexType": "TOKENIZED", "matchType": "MATCH_GLOBALLY"}]}}}],
        "searchIndexOptions": {"textLanguage": "en", "textLanguageOverrideFieldPath": ""}
    }, "xFirebaseTestd": {"state": "CREATING", "buildPolicy": "synchronous"}});
    let added = handle(&s, "POST", base, &definition);
    assert_eq!(added.status, 200, "{}", added.body);
    let search = |query: &str| {
        s.text_indexes
            .lock()
            .unwrap()
            .build("demo-app", "(default)", "latin-purpose")
            .unwrap()
            .index()
            .unwrap()
            .search(
                &SearchQuery::parse(query, tokenize_query).unwrap(),
                &SearchOptions::default(),
            )
            .unwrap()
            .into_iter()
            .map(|hit| hit.path.relative())
            .collect::<Vec<_>>()
    };
    let advance = handle(
        &s,
        "POST",
        &format!("{base}/latin-purpose:advanceBackfill"),
        &json!({"batchSize":1}),
    );
    assert_eq!(advance.status, 200, "{}", advance.body);
    assert_eq!(search("iris"), ["products/copper"]);
    assert_eq!(search("İris"), Vec::<String>::new());
    let complete = handle(
        &s,
        "POST",
        &format!("{base}/latin-purpose:completeBackfill"),
        &json!({}),
    );
    assert_eq!(complete.status, 200, "{}", complete.body);
    assert_eq!(search("iris"), ["products/copper"]);
    assert_eq!(search("creme"), ["products/silver"]);
    assert_eq!(search("İris"), Vec::<String>::new());
}

#[test]
fn remote_config_publication_always_requires_the_control_capability() {
    let state = state(Arc::new(AtomicUsize::new(0)));
    for origin in [
        None,
        Some("http://localhost:5173"),
        Some("https://foreign.example"),
    ] {
        for token in [None, Some("Bearer wrong")] {
            let headers = RequestHeaders {
                origin: origin.map(str::to_owned),
                authorization: token.map(str::to_owned),
                ..RequestHeaders::default()
            };
            let response = handle_with(
                &state,
                "POST",
                "/v1/sessions/default/functions/remoteConfig:publish",
                &headers,
                &Value::Null,
            );
            assert_eq!(
                response.status, 403,
                "{origin:?} {token:?}: {}",
                response.body
            );
        }
    }
    let headers = RequestHeaders {
        authorization: Some("Bearer test-token".to_owned()),
        ..RequestHeaders::default()
    };
    assert_eq!(
        handle_with(
            &state,
            "POST",
            "/v1/sessions/default/functions/remoteConfig:publish",
            &headers,
            &Value::Null
        )
        .status,
        404
    );
    let foreign = RequestHeaders {
        origin: Some("https://foreign.example".into()),
        ..headers
    };
    assert_eq!(
        handle_with(
            &state,
            "POST",
            "/v1/sessions/default/functions/remoteConfig:publish",
            &foreign,
            &Value::Null
        )
        .status,
        403
    );
}

#[test]
fn remote_config_control_scopes_calls_and_preserves_refusal_status() {
    let mut state = state(Arc::new(AtomicUsize::new(0)));
    let hook = Arc::new(FakeFunctions::default());
    state.functions = Some(hook.clone());
    state.sessions.lock().unwrap().extend([
        ("other".into(), "demo-other".into()),
        ("alias".into(), "demo-app".into()),
    ]);
    let token = RequestHeaders {
        authorization: Some("Bearer test-token".into()),
        ..RequestHeaders::default()
    };
    let body = json!({"data": {"versionNumber": 7}});
    for (method, session, status) in [
        ("GET", "default", 404),
        ("POST", "missing", 404),
        ("POST", "other", 400),
        ("POST", "alias", 400),
    ] {
        let response = handle_with(
            &state,
            method,
            &format!("/v1/sessions/{session}/functions/remoteConfig:publish"),
            &token,
            &body,
        );
        assert_eq!(response.status, status, "{}", response.body);
        assert!(hook.calls.lock().unwrap().is_empty());
    }
    let path = "/v1/sessions/default/functions/remoteConfig:publish?fixture=1";
    assert_eq!(
        handle_with(&state, "POST", path, &RequestHeaders::default(), &body).status,
        403
    );
    assert!(hook.calls.lock().unwrap().is_empty());
    for (failure, status) in [("invalid", 400), ("capacity", 429), ("unavailable", 503)] {
        assert_eq!(
            handle_with(&state, "POST", path, &token, &json!({"failure": failure})).status,
            status
        );
        assert!(hook.calls.lock().unwrap().is_empty());
    }
    let response = handle_with(&state, "POST", path, &token, &body);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, json!({"deliveries": 2}));
    assert_eq!(
        *hook.calls.lock().unwrap(),
        [("remoteConfig".into(), vec![body])]
    );
}

fn remote_config_wire_auth() -> fireemu_adapter_http::identity_toolkit::AuthState {
    use fireemu_adapter_http::identity_toolkit::AuthState;
    use fireemu_core_auth::{mfa::TotpPolicy, store::AuthStore};
    use fireemu_core_types::determinism::SplitMix64;
    AuthState {
        store: Arc::new(Mutex::new(AuthStore::new(
            "demo-app",
            SplitMix64::new(5),
            TotpPolicy::default(),
        ))),
        clock: Arc::new(Mutex::new(VirtualClock::new(
            LogicalInstant::from_unix_seconds(1_788_004_860),
        ))),
        wall_clock: None,
        totp_extension_enabled: false,
        reveal_totp_codes: true,
        barrier: None,
        events: None,
        notices: None,
        blocking: None,
        operation_gate: Arc::new(Mutex::new(())),
        control_token: None,
        registry: None,
        allow_routed_projects: false,
        stateless_refresh_tokens: true,
        idp_continuations: fireemu_adapter_http::identity_toolkit::IdpContinuationPolicy::Disabled,
        query_limits: fireemu_adapter_http::identity_toolkit::AuthQueryLimits::EmulatorUnbounded,
        client_api_key: fireemu_adapter_http::identity_toolkit::ClientApiKeyPolicy::Optional,
        fake_custom_token_expiry:
            fireemu_adapter_http::identity_toolkit::FakeCustomTokenExpiry::Ignore,
        custom_token_trust: None,
        allow_unsigned_custom_tokens: true,
        caller_times: fireemu_adapter_http::CallerTimes::default(),
        idp_assertions: fireemu_adapter_http::identity_toolkit::IdpAssertionPolicy::Fixture,
        app_check: None,
        app_check_policy: None,
        tenancy: None,
    }
}

#[tokio::test]
async fn remote_config_wire_authentication_precedes_json_parsing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut state = state(Arc::new(AtomicUsize::new(0)));
    let hook = Arc::new(FakeFunctions::default());
    state.functions = Some(hook.clone());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state),
    ));
    let mut responses = Vec::new();
    for authorization in [
        "",
        "Authorization: Bearer wrong\r\n",
        "Authorization: Bearer test-token\r\n",
    ] {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!("POST /v1/sessions/default/functions/remoteConfig:publish HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 1\r\n{authorization}\r\n{{");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut response),
        )
        .await;
        responses.push((result, String::from_utf8(response).unwrap()));
    }
    server.abort();
    let _ = server.await;
    for ((result, response), expected) in responses.into_iter().zip([403, 403, 400]) {
        result.unwrap().unwrap();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected}")),
            "{response}"
        );
    }
    assert!(hook.calls.lock().unwrap().is_empty());
    tokio::net::TcpListener::bind(addr)
        .await
        .expect("the test listener was released");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn admin_publish_delivers_only_committed_client_versions() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const LEGACY: &str = "/v1/projects/demo-app/remoteConfig";
    const CLIENT: &str = "/v1/projects/demo-app/namespaces/firebase/remoteConfig";
    const SERVER: &str = "/v1/projects/demo-app/namespaces/firebase-server/remoteConfig";
    const SERVER_READ: &str = "/v1/projects/demo-app/namespaces/firebase-server/serverRemoteConfig";
    const TIME: &str = "2026-08-29T12:01:00Z";

    for client in [LEGACY, CLIENT] {
        let mut state = state(Arc::new(AtomicUsize::new(0)));
        let hook = Arc::new(FakeFunctions::default());
        state.functions = Some(hook.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
            listener,
            Arc::new(remote_config_wire_auth()),
            Arc::new(state),
        ));
        let request = |method: &str,
                       path: String,
                       body: &str,
                       etag: Option<&str>,
                       authorized: bool| {
            let etag = etag.map_or_else(String::new, |tag| format!("If-Match: {tag}\r\n"));
            let token = if authorized { "test-token" } else { "wrong" };
            // The Remote Config wire response returns ETag only with gzip.
            let gzip = if method == "GET" {
                "Accept-Encoding: gzip\r\n"
            } else {
                ""
            };
            let wire = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{etag}{gzip}\r\n{body}", body.len());
            async move {
                let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                stream.write_all(wire.as_bytes()).await.unwrap();
                let mut response = Vec::new();
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    stream.read_to_end(&mut response),
                )
                .await
                .unwrap()
                .unwrap();
                let end = response
                    .windows(4)
                    .position(|part| part == b"\r\n\r\n")
                    .unwrap();
                let head = std::str::from_utf8(&response[..end]).unwrap();
                let status = head
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .parse::<u16>()
                    .unwrap();
                let etag = head
                    .lines()
                    .find_map(|line| line.strip_prefix("etag: "))
                    .map(str::to_owned);
                let body = if gzip.is_empty() {
                    serde_json::from_slice(&response[end + 4..]).unwrap()
                } else {
                    Value::Null
                };
                (status, etag, body, response.split_off(end + 4))
            }
        };
        let committed = [
            json!({
                "versionNumber": "1", "updateTime": TIME, "updateOrigin": "REST_API",
                "updateType": "FORCED_UPDATE", "description": "d",
            }),
            json!({
                "versionNumber": "2", "updateTime": TIME, "updateOrigin": "REST_API",
                "updateType": "INCREMENTAL_UPDATE",
            }),
            json!({
                "versionNumber": "3", "updateTime": TIME, "updateOrigin": "REST_API",
                "updateType": "ROLLBACK", "description": "Rollback to version 1", "rollbackSource": "1",
            }),
        ].map(|version| ("remoteConfigVersion".to_owned(), vec![version]));

        let commit =
            async |method: &str, path: String, body: &str, tag: Option<&str>, index: usize| {
                let history = format!("{client}:listVersions");
                let before = request("GET", client.into(), "", None, true).await;
                let history_before = request("GET", history.clone(), "", None, true).await;
                let cancelled = hook.cancelled.load(Ordering::SeqCst);
                for (attempt, (failure, status, code, message)) in [
                    (
                        PublishEventError::Capacity,
                        429,
                        "RESOURCE_EXHAUSTED",
                        "the functions event queue is at capacity",
                    ),
                    (
                        PublishEventError::Invalid,
                        503,
                        "UNAVAILABLE",
                        "the functions runtime cannot admit events",
                    ),
                    (
                        PublishEventError::Unavailable,
                        503,
                        "UNAVAILABLE",
                        "the functions runtime cannot admit events",
                    ),
                ]
                .into_iter()
                .enumerate()
                {
                    *hook.refusal.lock().unwrap() = Some(failure);
                    let (actual, _, response, _) =
                        request(method, path.clone(), body, tag, true).await;
                    assert_eq!(actual, status, "{response}");
                    assert_eq!(response["error"]["status"], code);
                    assert_eq!(response["error"]["message"], message);
                    assert_eq!(request("GET", client.into(), "", None, true).await, before);
                    assert_eq!(
                        request("GET", history.clone(), "", None, true).await,
                        history_before
                    );
                    assert_eq!(*hook.calls.lock().unwrap(), committed[..index]);
                    assert_eq!(
                        hook.cancelled.load(Ordering::SeqCst),
                        cancelled + attempt + 1
                    );
                }
                *hook.refusal.lock().unwrap() = None;
                let (status, _, response, _) = request(method, path, body, tag, true).await;
                assert_eq!(status, 200, "{response}");
                assert_eq!(response["version"], committed[index].1[0]);
                assert_eq!(*hook.calls.lock().unwrap(), committed[..=index]);
                assert_eq!(hook.cancelled.load(Ordering::SeqCst), cancelled + 3);
            };

        commit(
            "PUT",
            client.into(),
            r#"{"version":{"description":"d"}}"#,
            Some("*"),
            0,
        )
        .await;
        let (status, etag, _, _) = request("GET", client.into(), "", None, true).await;
        assert_eq!(status, 200);
        assert_eq!(*hook.calls.lock().unwrap(), committed[..1]);
        let etag = etag.unwrap();

        for (method, path, body, tag, authorized, expected) in [
            (
                "PUT",
                format!("{client}?validateOnly=true"),
                "{}",
                Some(etag.as_str()),
                true,
                200,
            ),
            ("PUT", client.into(), "{}", Some("\"stale\""), true, 412),
            ("PUT", client.into(), "{}", None, true, 400),
            (
                "PUT",
                client.into(),
                r#"{"conditions":[{}]}"#,
                Some("*"),
                true,
                400,
            ),
            (
                "POST",
                format!("{client}:rollback"),
                r#"{"versionNumber":"99"}"#,
                None,
                true,
                404,
            ),
            ("PUT", client.into(), "{}", Some("*"), false, 401),
            (
                "PUT",
                client.replace("demo-app", "demo-other"),
                "{}",
                Some("*"),
                true,
                404,
            ),
        ] {
            let (status, _, body, _) = request(method, path.clone(), body, tag, authorized).await;
            assert_eq!(status, expected, "{method} {path}: {body}");
            assert_eq!(
                *hook.calls.lock().unwrap(),
                committed[..1],
                "{method} {path}"
            );
            assert_eq!(hook.cancelled.load(Ordering::SeqCst), 3, "{method} {path}");
        }

        commit("PUT", client.into(), "{}", Some(&etag), 1).await;
        commit(
            "POST",
            format!("{client}:rollback"),
            r#"{"versionNumber":"1"}"#,
            None,
            2,
        )
        .await;

        let (status, _, _, _) = request("GET", SERVER_READ.into(), "", None, true).await;
        assert_eq!(status, 404);
        assert_eq!(*hook.calls.lock().unwrap(), committed);
        let (status, _, body, _) = request("PUT", SERVER.into(), "{}", Some("*"), true).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["version"]["versionNumber"], "1");
        assert_eq!(*hook.calls.lock().unwrap(), committed);
        let (status, etag, _, _) = request("GET", SERVER.into(), "", None, true).await;
        assert_eq!(status, 200);
        assert_eq!(*hook.calls.lock().unwrap(), committed);
        let (status, _, body, _) = request("PUT", SERVER.into(), "{}", etag.as_deref(), true).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["version"]["updateType"], "INCREMENTAL_UPDATE");
        assert_eq!(*hook.calls.lock().unwrap(), committed);
        let (status, _, body, _) = request(
            "POST",
            format!("{SERVER}:rollback"),
            r#"{"versionNumber":"1"}"#,
            None,
            true,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["version"]["updateType"], "ROLLBACK");
        assert_eq!(*hook.calls.lock().unwrap(), committed);

        for path in [LEGACY, CLIENT, SERVER] {
            for suffix in ["", "?versionNumber=1", "?versionNumber=99", ":listVersions"] {
                let (status, _, _, _) =
                    request("GET", format!("{path}{suffix}"), "", None, true).await;
                assert_eq!(status, 200, "{path}{suffix}");
                assert_eq!(*hook.calls.lock().unwrap(), committed, "{path}{suffix}");
            }
        }
        let (status, _, _, _) = request("GET", SERVER_READ.into(), "", None, true).await;
        assert_eq!(status, 200);
        assert_eq!(*hook.calls.lock().unwrap(), committed);
        assert_eq!(hook.cancelled.load(Ordering::SeqCst), 9);
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn admin_publish_waits_for_reset_during_reservation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let barrier = Arc::new(AdmissionBarrier::new());
    let hook = Arc::new(FakeFunctions {
        reset_barrier: Some(barrier.clone()),
        ..FakeFunctions::default()
    });
    let mut state = state(Arc::new(AtomicUsize::new(0)));
    state.barrier = Some(barrier.clone());
    state.functions = Some(hook.clone());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state),
    ));

    for (query, published) in [("?validateOnly=true", false), ("", true)] {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!("PUT /v1/projects/demo-app/remoteConfig{query} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer test-token\r\nIf-Match: *\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();

        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert_eq!(
            *hook.reset_refused.lock().unwrap(),
            published.then_some(true)
        );
        assert_eq!(
            *hook.publish_refused.lock().unwrap(),
            published.then_some(true)
        );
        assert_eq!(hook.calls.lock().unwrap().len(), usize::from(published));
    }
    assert!(barrier.try_exclusive().is_some());
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn admin_publish_waits_for_reset_during_reservation_namespaced() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let barrier = Arc::new(AdmissionBarrier::new());
    let hook = Arc::new(FakeFunctions {
        reset_barrier: Some(barrier.clone()),
        ..FakeFunctions::default()
    });
    let mut state = state(Arc::new(AtomicUsize::new(0)));
    state.barrier = Some(barrier.clone());
    state.functions = Some(hook.clone());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state),
    ));

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!("PUT /v1/projects/demo-app/namespaces/firebase/remoteConfig HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer test-token\r\nIf-Match: *\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();

    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert_eq!(*hook.reset_refused.lock().unwrap(), Some(true));
    assert_eq!(*hook.publish_refused.lock().unwrap(), Some(true));
    assert_eq!(hook.calls.lock().unwrap().len(), 1);
    assert!(barrier.try_exclusive().is_some());
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn admin_rollback_waits_for_reset_during_reservation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let barrier = Arc::new(AdmissionBarrier::new());
    let hook = Arc::new(FakeFunctions {
        reset_barrier: Some(barrier.clone()),
        ..FakeFunctions::default()
    });
    let mut state = state(Arc::new(AtomicUsize::new(0)));
    state.barrier = Some(barrier.clone());
    state.functions = Some(hook.clone());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state),
    ));

    for (method, suffix, etag, body) in [
        ("PUT", "", "If-Match: *\r\n", "{}"),
        ("POST", ":rollback", "", r#"{"versionNumber":"1"}"#),
    ] {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!("{method} /v1/projects/demo-app/remoteConfig{suffix} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer test-token\r\n{etag}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();

        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert_eq!(hook.reset_refused.lock().unwrap().take(), Some(true));
        assert_eq!(hook.publish_refused.lock().unwrap().take(), Some(true));
        let mut calls = hook.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        calls.clear();
    }
    assert!(barrier.try_exclusive().is_some());
    server.abort();
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_publish_observes_concurrent_commits_in_version_order() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const N: usize = 8;
    let mut state = state(Arc::new(AtomicUsize::new(0)));
    let hook = Arc::new(FakeFunctions::default());
    state.functions = Some(hook.clone());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state),
    ));
    let put = move |etag: String| async move {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!("PUT /v1/projects/demo-app/remoteConfig HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer test-token\r\nAccept-Encoding: gzip\r\nIf-Match: {etag}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        let end = response
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap();
        let head = std::str::from_utf8(&response[..end]).unwrap();
        let status = head
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let etag = head
            .lines()
            .find_map(|line| line.strip_prefix("etag: "))
            .map(str::to_owned);
        (status, etag)
    };
    let (status, etag) = put("*".to_owned()).await;
    assert_eq!(status, 200);
    assert_eq!(hook.calls.lock().unwrap().len(), 1);

    let etag = etag.unwrap();
    for (tag, expected_successes) in [(etag, 1), ("*".into(), N)] {
        let previous_calls = hook.calls.lock().unwrap().len();
        let start = Arc::new(tokio::sync::Barrier::new(N));
        let mut tasks = Vec::new();
        for _ in 0..N {
            let tag = tag.clone();
            let start = start.clone();
            tasks.push(tokio::spawn(async move {
                start.wait().await;
                put(tag).await.0
            }));
        }
        let mut successes = 0;
        for task in tasks {
            match task.await.unwrap() {
                200 => successes += 1,
                412 => {}
                status => panic!("unexpected publish status {status}"),
            }
        }
        assert_eq!(successes, expected_successes);
        assert_eq!(
            hook.calls.lock().unwrap().len(),
            previous_calls + expected_successes
        );
    }
    let versions: Vec<_> = hook
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|(_, versions)| {
            versions[0]["versionNumber"]
                .as_str()
                .unwrap()
                .parse::<usize>()
                .unwrap()
        })
        .collect();
    assert_eq!(versions, (1..=N + 2).collect::<Vec<_>>());
    server.abort();
    let _ = server.await;
}

/// A hook whose publish answers a fixed refusal.
struct RefusingPublish(fireemu_adapter_http::control::PublishMessagesError);

impl fireemu_adapter_http::control::FunctionsHook for RefusingPublish {
    fn on_clock_changed(&self) {}
    fn run_schedule(&self, _: &str) -> Result<(), fireemu_adapter_http::control::RunScheduleError> {
        Ok(())
    }
    fn is_idle(&self) -> bool {
        true
    }
    fn idle_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::new(tokio::sync::Notify::new())
    }
    fn status(&self) -> Value {
        json!({})
    }
    fn publish(
        &self,
        _: &str,
        _: &[Value],
    ) -> Result<Vec<String>, fireemu_adapter_http::control::PublishMessagesError> {
        Err(self.0.clone())
    }
    fn project(&self) -> String {
        "demo-app".into()
    }
}

/// A control publish the runtime refuses at capacity is not a success: 429 and no message ids,
/// as the Remote Config publish and a manual schedule run answer (EVDROP-2).
#[test]
fn a_publish_the_queue_cannot_hold_answers_429_without_message_ids() {
    use fireemu_adapter_http::control::PublishMessagesError;
    let body = json!({"messages": [{"data": "YQ=="}]});
    for (error, status, code) in [
        (PublishMessagesError::Capacity, 429, "RESOURCE_EXHAUSTED"),
        (PublishMessagesError::Unavailable, 503, "UNAVAILABLE"),
        (
            PublishMessagesError::Invalid("bad".to_owned()),
            400,
            "INVALID_ARGUMENT",
        ),
    ] {
        let mut s = state(Arc::new(AtomicUsize::new(0)));
        s.functions = Some(Arc::new(RefusingPublish(error.clone())));
        for path in [
            "/v1/projects/demo-app/topics/jobs:publish",
            "/v1/sessions/default/pubsub/topics/jobs:publish",
        ] {
            let response = handle(&s, "POST", path, &body);
            assert_eq!(response.status, status, "{error:?} {path}");
            assert!(
                response.body["error"]["message"]
                    .as_str()
                    .is_some_and(|m| m.starts_with(code)),
                "{error:?}: {}",
                response.body
            );
            assert!(response.body.get("messageIds").is_none(), "{error:?}");
        }
    }
}

/// DNS rebinding: the Auth port serves Identity Toolkit and the control API, both without a
/// credential on loopback, so a request whose `Host` names a public domain is refused before
/// any route runs; loopback, IP literal and container host names are served.
#[tokio::test]
async fn the_auth_and_control_listener_refuses_a_rebound_host() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state(Arc::new(AtomicUsize::new(0)))),
    ));
    let get = |path: &'static str, host: &'static str| async move {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        String::from_utf8(response).unwrap()
    };
    for path in ["/health/live", "/emulator/v1/projects/demo-app/config"] {
        for host in ["evil.example:9099", "fireemu:9099"] {
            let answer = get(path, host).await;
            assert!(
                answer.starts_with("HTTP/1.1 403"),
                "{path} {host}: {answer}"
            );
            assert!(answer.contains("network.allowedHosts"), "{answer}");
        }
        for host in [
            "127.0.0.1:9099",
            "localhost",
            "10.0.2.2:9099",
            "host.docker.internal:9099",
        ] {
            let answer = get(path, host).await;
            assert!(
                answer.starts_with("HTTP/1.1 200"),
                "{path} {host}: {answer}"
            );
        }
    }
    server.abort();
    let _ = server.await;
}

/// A frozen clock with a hand-moved real-time source and a wall clock `wall_ahead` seconds
/// from the clock's start.
fn switchable_state(wall_ahead: i64) -> (ControlState, Arc<Mutex<i128>>) {
    let reading = Arc::new(Mutex::new(0_i128));
    let source = reading.clone();
    let start = LogicalInstant::from_unix_seconds(1_788_004_860);
    let s = state(Arc::new(AtomicUsize::new(0)));
    *s.clock.lock().unwrap() = VirtualClock::new(start)
        .with_time_source(Arc::new(move || *source.lock().unwrap()))
        .with_wall_clock(Arc::new(move |reading| {
            LogicalInstant::from_nanos(
                start.as_nanos() + i128::from(wall_ahead) * 1_000_000_000 + reading,
            )
        }));
    (s, reading)
}

/// `clock:freeze` and `clock:resume` switch the mode at runtime; every clock answer and the
/// session read say which mode the clock is in, and each switch tells the functions runtime.
#[test]
fn the_clock_can_be_frozen_and_resumed_at_runtime() {
    let functions = Arc::new(ClockCounting(AtomicUsize::new(0)));
    let (mut s, reading) = switchable_state(3600);
    s.functions = Some(functions.clone());
    let post = |action: &str, body: Value| {
        handle(&s, "POST", &format!("/v1/sessions/default/{action}"), &body)
    };
    let session = handle(&s, "GET", "/v1/sessions/default", &json!({}));
    assert_eq!(session.body["clock"]["running"], false, "{}", session.body);

    let resumed = post("clock:resume", json!({}));
    assert_eq!(resumed.status, 200, "{}", resumed.body);
    assert_eq!(resumed.body["running"], true);
    assert_eq!(resumed.body["clock"], "2026-08-29T12:01:00Z");
    assert_eq!(functions.moves(), 1);
    *reading.lock().unwrap() += 5_000_000_000;
    let session = handle(&s, "GET", "/v1/sessions/default", &json!({}));
    assert_eq!(session.body["clock"]["running"], true);
    assert_eq!(session.body["clock"]["clock"], "2026-08-29T12:01:05Z");

    let frozen = post("clock:freeze", json!({}));
    assert_eq!(frozen.status, 200, "{}", frozen.body);
    assert_eq!(frozen.body["running"], false);
    assert_eq!(frozen.body["clock"], "2026-08-29T12:01:05Z");
    *reading.lock().unwrap() += 5_000_000_000;
    let advanced = post("clock:advance", json!({"seconds": 1}));
    assert_eq!(advanced.body["clock"], "2026-08-29T12:01:06Z");
    assert_eq!(advanced.body["running"], false, "a move keeps the mode");

    let synced = post("clock:resume", json!({"syncToRealTime": true}));
    assert_eq!(synced.status, 200, "{}", synced.body);
    assert_eq!(synced.body["running"], true);
    assert_eq!(synced.body["clock"], "2026-08-29T13:01:10Z");
    assert_eq!(synced.body["backwardsSets"], 0);
    for body in [
        json!({"syncToRealTime": "yes"}),
        json!({"allowBackwards": 1}),
        json!([]),
        json!(true),
        json!("syncToRealTime"),
    ] {
        let refused = post("clock:resume", body);
        assert_eq!(refused.status, 400, "{}", refused.body);
    }
    assert_eq!(functions.moves(), 4);
}

/// A resume in sync with real time is a set: it refuses to go backwards unless
/// `allowBackwards` says so, and a refused resume leaves the clock frozen.
#[test]
fn a_resume_in_sync_refuses_a_backwards_jump_like_clock_set() {
    let functions = Arc::new(ClockCounting(AtomicUsize::new(0)));
    let (mut s, _reading) = switchable_state(-3600);
    s.functions = Some(functions.clone());
    let post = |body: Value| handle(&s, "POST", "/v1/sessions/default/clock:resume", &body);
    let refused = post(json!({"syncToRealTime": true}));
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert!(
        refused.body.to_string().contains("backwards"),
        "{}",
        refused.body
    );
    assert!(!s.clock.lock().unwrap().is_following());
    assert_eq!(functions.moves(), 0);
    let allowed = post(json!({"syncToRealTime": true, "allowBackwards": true}));
    assert_eq!(allowed.status, 200, "{}", allowed.body);
    assert_eq!(allowed.body["clock"], "2026-08-29T11:01:00Z");
    assert_eq!(allowed.body["backwardsSets"], 1);
    assert_eq!(allowed.body["running"], true);
}

/// A clock with no real-time source (a test world) cannot resume, and a clock with no wall
/// clock cannot sync; both answer `FAILED_PRECONDITION` and change nothing.
#[test]
fn a_clock_without_real_time_cannot_resume() {
    let s = state(Arc::new(AtomicUsize::new(0)));
    for body in [json!({}), json!({"syncToRealTime": true})] {
        let refused = handle(&s, "POST", "/v1/sessions/default/clock:resume", &body);
        assert_eq!(refused.status, 400, "{}", refused.body);
        assert!(
            refused.body.to_string().contains("FAILED_PRECONDITION"),
            "{}",
            refused.body
        );
    }
    let frozen = handle(&s, "POST", "/v1/sessions/default/clock:freeze", &json!({}));
    assert_eq!(frozen.status, 200, "freezing a frozen clock is a no-op");
    assert_eq!(frozen.body["running"], false);
    let wrong = handle(&s, "GET", "/v1/sessions/default/clock:freeze", &json!({}));
    assert_eq!(wrong.status, 404);
}

/// The route takes an object; an empty POST reaches it as `{}` (both HTTP entry points) and is a
/// plain resume, while a literal JSON `null` is refused.
#[test]
fn a_resume_body_must_be_an_object() {
    let (s, _reading) = switchable_state(0);
    let refused = handle(
        &s,
        "POST",
        "/v1/sessions/default/clock:resume",
        &Value::Null,
    );
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert!(!s.clock.lock().unwrap().is_following());
    let resumed = handle(&s, "POST", "/v1/sessions/default/clock:resume", &json!({}));
    assert_eq!(resumed.status, 200, "{}", resumed.body);
    assert_eq!(resumed.body["running"], true);
}

/// A running clock already at the wall time syncs to it although every read of the source
/// moves on: the target, the comparison and the anchor are one reading, so it is neither
/// refused as backwards nor left behind the wall clock.
#[test]
fn a_sync_uses_one_wall_reading() {
    let reads = Arc::new(Mutex::new(0_i128));
    let counter = reads.clone();
    let s = state(Arc::new(AtomicUsize::new(0)));
    let source: fireemu_core_session::clock::TimeSource = Arc::new(move || {
        let mut reads = counter.lock().unwrap();
        *reads += 1_000;
        *reads
    });
    *s.clock.lock().unwrap() = VirtualClock::following_with(LogicalInstant::UNIX_EPOCH, source, 0)
        .with_wall_clock(Arc::new(LogicalInstant::from_nanos));
    for _ in 0..3 {
        let synced = handle(
            &s,
            "POST",
            "/v1/sessions/default/clock:resume",
            &json!({"syncToRealTime": true}),
        );
        assert_eq!(synced.status, 200, "{}", synced.body);
        assert_eq!(synced.body["backwardsSets"], 0);
    }
    let clock = s.clock.lock().unwrap();
    let shown = clock.now_for_test();
    let last = *reads.lock().unwrap();
    assert_eq!(
        shown,
        LogicalInstant::from_nanos(last),
        "no lag behind the wall clock"
    );
}

/// Reads and validate-only requests take no session admission: with a reset holding the
/// barrier exclusively (the state in which a pending reset blocks new admissions), each still
/// answers. The server runs on its own runtime and the client on a plain thread, so a
/// regression that blocks a worker cannot stall the test; the receive timeout only bounds such
/// a regression and synchronises nothing. The reset is released before a failure is reported.
#[test]
fn admin_reads_proceed_while_a_reset_holds_the_barrier() {
    use std::io::{Read, Write};

    let barrier = Arc::new(AdmissionBarrier::new());
    let hook = Arc::new(FakeFunctions::default());
    let mut state = state(Arc::new(AtomicUsize::new(0)));
    state.barrier = Some(barrier.clone());
    state.functions = Some(hook.clone());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = runtime.spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state),
    ));
    let reset = barrier.exclusive();
    let mut failures = Vec::new();
    for (method, path, body, expected) in [
        ("GET", "/v1/projects/demo-app/remoteConfig", "", "200"),
        (
            "GET",
            "/v1/projects/demo-app/remoteConfig?versionNumber=1",
            "",
            "200",
        ),
        (
            "GET",
            "/v1/projects/demo-app/remoteConfig:listVersions",
            "",
            "200",
        ),
        (
            "GET",
            "/v1/projects/demo-app/namespaces/firebase-server/remoteConfig",
            "",
            "200",
        ),
        (
            "GET",
            "/v1/projects/demo-app/namespaces/firebase-server/serverRemoteConfig",
            "",
            "404",
        ),
        (
            "PUT",
            "/v1/projects/demo-app/remoteConfig?validateOnly=true",
            "{}",
            "200",
        ),
        (
            "PUT",
            "/v1/projects/demo-app/namespaces/firebase-server/remoteConfig?validate_only=true",
            "{}",
            "200",
        ),
    ] {
        let (sender, receiver) = std::sync::mpsc::channel();
        let request = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer test-token\r\nIf-Match: *\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut response = String::new();
            let _ = stream.read_to_string(&mut response);
            let _ = sender.send(response);
        });
        match receiver.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(response) if response.starts_with(&format!("HTTP/1.1 {expected} ")) => {}
            Ok(response) => failures.push(format!("{method} {path}: {response}")),
            Err(_) => {
                failures.push(format!("{method} {path} waited for the reset"));
                break;
            }
        }
    }
    drop(reset);
    server.abort();
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(hook.calls.lock().unwrap().is_empty());
}

/// The listener serves the client template's current read under the project number, and a
/// defaults file uncompressed with its own type even when the request accepts gzip
/// (2026-11-21 `client-project-number`, `defaults-*`).
#[tokio::test]
async fn remote_config_listener_serves_the_number_route_and_uncompressed_defaults() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut state = state(Arc::new(AtomicUsize::new(0)));
    state.remote_config.project_number = Some(123_456_789_012);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state),
    ));
    let get = |path: &'static str| async move {
        let wire = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer test-token\r\nAccept-Encoding: gzip\r\n\r\n");
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(wire.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        String::from_utf8_lossy(&response).to_ascii_lowercase()
    };
    let numbered = get("/v1/projects/123456789012/remoteConfig").await;
    assert!(numbered.starts_with("http/1.1 200"), "{numbered}");
    assert!(numbered.contains("content-type: application/json; charset=utf-8"));
    let other = get("/v1/projects/123456789013/remoteConfig").await;
    assert!(other.starts_with("http/1.1 404"), "{other}");
    let defaults = get("/v1/projects/demo-app/remoteConfig:downloadDefaults?format=XML").await;
    assert!(defaults.starts_with("http/1.1 200"), "{defaults}");
    assert!(defaults.contains("content-type: application/xml\r\n"));
    assert!(!defaults.contains("content-encoding"));
    let refused = get("/v1/projects/demo-app/remoteConfig:downloadDefaults").await;
    assert!(refused.contains("content-encoding: gzip"), "{refused}");
    server.abort();
    let _ = server.await;
}

/// A template read with no credential gets production's 401 body (2026-11-21 `RC-READ-05`); a
/// wrong credential and other routes keep the listener's own 401.
#[tokio::test]
async fn remote_config_read_without_a_credential_is_refused_as_production_refuses_it() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state(Arc::new(AtomicUsize::new(0)))),
    ));
    let send = |method: &'static str, path: &'static str, auth: &'static str| async move {
        let wire = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n{auth}Content-Length: 0\r\n\r\n");
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(wire.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        let end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let status = String::from_utf8_lossy(&response[9..12]).to_string();
        let body: Value = serde_json::from_slice(&response[end + 4..]).unwrap();
        (status, body)
    };
    let (status, body) = send("GET", "/v1/projects/demo-app/remoteConfig", "").await;
    assert_eq!(status, "401");
    assert_eq!(body["error"]["details"][0]["reason"], "CREDENTIALS_MISSING");
    assert_eq!(
        body["error"]["details"][0]["metadata"]["method"],
        "google.firebase.remoteconfig.v1.RemoteConfigService.GetRemoteConfig"
    );
    let own = "Remote Config administration requires the local control capability";
    for (method, path, auth) in [
        (
            "GET",
            "/v1/projects/demo-app/remoteConfig",
            "Authorization: Bearer wrong\r\n",
        ),
        ("PUT", "/v1/projects/demo-app/remoteConfig", ""),
        ("GET", "/v1/projects/demo-app/remoteConfig:listVersions", ""),
    ] {
        let (status, body) = send(method, path, auth).await;
        assert_eq!(status, "401", "{method} {path}");
        assert_eq!(body["error"]["message"], own, "{method} {path}");
    }
    server.abort();
    let _ = server.await;
}

/// The race loser is decided by the version current when its request arrived, before its body is
/// read (coordinator ruling 5): a body that finishes after the winner commits still gets the
/// strict race refusal recorded on 2026-11-21, not the stale-tag answer.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn remote_config_race_loser_is_decided_on_arrival_even_with_a_slow_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut state = state(Arc::new(AtomicUsize::new(0)));
    state.remote_config.project_number = Some(123_456_789_012);
    state.remote_config.strict_concurrent_publish = true;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state),
    ));
    let draft = |label: &str| {
        json!({
            "conditions": [
                {"name": "c_a", "expression": "percent <= 10"},
                {"name": "c_b", "expression": "percent <= 20"},
            ],
            "parameters": {"p": {"defaultValue": {"value": label}, "conditionalValues": {"c_a": {"value": "a"}, "c_b": {"value": "b"}}}},
        })
        .to_string()
    };
    let head = |tag: &str, length: usize| {
        format!("PUT /v1/projects/demo-app/remoteConfig HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nAccept-Encoding: gzip\r\nIf-Match: {tag}\r\nContent-Length: {length}\r\n\r\n")
    };
    let finish = |mut stream: tokio::net::TcpStream| async move {
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        let text = String::from_utf8_lossy(&response).to_string();
        let status = text[9..12].to_owned();
        let etag = text
            .lines()
            .find_map(|line| line.strip_prefix("etag: "))
            .map(str::to_owned);
        (status, etag)
    };
    let publish = |tag: String, body: String| async move {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(format!("{}{body}", head(&tag, body.len())).as_bytes())
            .await
            .unwrap();
        finish(stream).await
    };
    let (status, first) = publish("*".into(), draft("first")).await;
    assert_eq!(status, "200");
    let first = first.unwrap();
    assert_eq!(first, "etag-123456789012-1");
    // B sends its headers with the current tag, and its body only after A has committed.
    let slow_body = draft("slow");
    let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
    slow.write_all(head(&first, slow_body.len()).as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let (status, _) = publish(first.clone(), draft("fast")).await;
    assert_eq!(status, "200");
    slow.write_all(slow_body.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        slow.read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 400"), "{text}");
    // A tag that was already stale on arrival is the stale-tag refusal.
    let (status, _) = publish(first, draft("late")).await;
    assert_eq!(status, "412");
    server.abort();
    let _ = server.await;
}

/// One HTTP/1.1 exchange on a fresh connection (the answer read to its end).
async fn exchange(addr: std::net::SocketAddr, request: String) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

fn publish_request(addr: std::net::SocketAddr, message: &str) -> String {
    let body = json!({
        "conditions": [{"name": "premium", "expression": "app.customSignal['tier'].exactlyMatches(['premium'])"}],
        "parameters": {"message": {"defaultValue": {"value": format!("{message}-default")}, "conditionalValues": {"premium": {"value": format!("{message}-premium")}}}}
    })
    .to_string();
    format!("PUT /v1/projects/demo-app/remoteConfig HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer test-token\r\nIf-Match: *\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

fn fetch_request(addr: std::net::SocketAddr, project: &str, tag: &str) -> String {
    let body = r#"{"app_instance_id":"cAAAAAAAAAAAAAAAAAAAAA","app_id":"1:1:web:ab","custom_signals":{"tier":"premium"}}"#;
    format!("POST /v1/projects/{project}/namespaces/firebase:fetch?key=K HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nOrigin: http://localhost:5173\r\nIf-None-Match: {tag}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .split("\r\n\r\n")
        .next()?
        .lines()
        .find_map(|line| {
            line.split_once(": ")
                .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        })
        .map(|(_, value)| value)
}

#[tokio::test]
async fn the_web_client_fetch_needs_no_control_token_and_answers_update_then_no_change() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state(Arc::new(AtomicUsize::new(0)))),
    ));
    assert!(exchange(addr, publish_request(addr, "v1"))
        .await
        .starts_with("HTTP/1.1 200 "));
    let first = exchange(addr, fetch_request(addr, "demo-app", "*")).await;
    assert!(first.starts_with("HTTP/1.1 200 "), "{first}");
    assert!(first.ends_with("\"entries\": {\n    \"message\": \"v1-premium\"\n  },\n  \"state\": \"UPDATE\",\n  \"templateVersion\": \"1\"\n}\n"), "{first}");
    assert_eq!(
        header(&first, "content-type"),
        Some("application/json; charset=UTF-8")
    );
    assert_eq!(
        header(&first, "access-control-allow-origin"),
        Some("http://localhost:5173")
    );
    assert_eq!(
        header(&first, "access-control-expose-headers"),
        Some("etag")
    );
    let tag = header(&first, "etag").unwrap().to_owned();
    assert!(tag.starts_with("etag-demo-app-firebase-fetch-"), "{tag}");
    let again = exchange(addr, fetch_request(addr, "demo-app", &tag)).await;
    assert!(
        again.ends_with("{\n  \"state\": \"NO_CHANGE\",\n  \"templateVersion\": \"1\"\n}\n"),
        "{again}"
    );
    assert_eq!(header(&again, "etag"), Some(tag.as_str()));
    // Another project is not this emulator's.
    let other = exchange(addr, fetch_request(addr, "other-app", "*")).await;
    assert!(other.starts_with("HTTP/1.1 404 "), "{other}");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn web_remote_config_preflights_match_the_recorded_scoped_response() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let mut control = state(Arc::new(AtomicUsize::new(0)));
    control.remote_config.project_number = Some(123_456_789_012);
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(control),
    ));
    let table = include_str!("../src/remote_config_testdata/web-preflight.tsv");
    for row in table.lines().skip(1) {
        let cells: Vec<_> = row.split('\t').collect();
        let [route, project, origin, request] = cells.as_slice() else {
            panic!("invalid PICT row: {row}");
        };
        let project_name = match *project {
            "ID" => "demo-app",
            "Number" => "123456789012",
            "Other" => "other-app",
            _ => panic!("invalid project: {row}"),
        };
        let path = match *route {
            "Fetch" => format!("/v1/projects/{project_name}/namespaces/firebase:fetch?key=WEB"),
            "Stream" => {
                format!("/v1/projects/{project_name}/namespaces/firebase:streamFetchInvalidations")
            }
            "Admin" => format!("/v1/projects/{project_name}/remoteConfig"),
            "Auth" => "/identitytoolkit.googleapis.com/v1/accounts:signUp".into(),
            _ => panic!("invalid route: {row}"),
        };
        let origin_fields = match *origin {
            "Local" => "Origin: http://localhost:5173\r\n",
            "Foreign" => "Origin: https://example.invalid\r\n",
            "Missing" => "",
            _ => panic!("invalid origin: {row}"),
        };
        let requested = if *route == "Stream" {
            "content-encoding,content-type,x-goog-api-key,x-goog-firebase-installations-auth"
        } else {
            "content-encoding,content-type,if-none-match"
        };
        let request_fields = match *request {
            "PostHeaders" => format!("Access-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: {requested}\r\n"),
            "GetHeaders" => format!("Access-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: {requested}\r\n"),
            "PostBare" => "Access-Control-Request-Method: POST\r\n".into(),
            _ => panic!("invalid request shape: {row}"),
        };
        let response = exchange(
            addr,
            format!("OPTIONS {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n{origin_fields}{request_fields}\r\n"),
        )
        .await;
        let production = matches!(*route, "Fetch" | "Stream")
            && *project != "Other"
            && *origin == "Local"
            && *request == "PostHeaders";
        if *origin == "Foreign" {
            assert!(response.starts_with("HTTP/1.1 403 "), "{row}: {response}");
            assert_eq!(
                header(&response, "access-control-allow-origin"),
                None,
                "{row}"
            );
        } else if production {
            assert!(response.starts_with("HTTP/1.1 200 "), "{row}: {response}");
            for (name, value) in [
                ("access-control-allow-origin", Some("http://localhost:5173")),
                ("access-control-allow-headers", Some(requested)),
                (
                    "access-control-allow-methods",
                    Some("DELETE,GET,HEAD,OPTIONS,PATCH,POST,PUT"),
                ),
                ("access-control-max-age", Some("3600")),
                ("vary", Some("origin, referer, x-origin")),
                ("access-control-allow-credentials", None),
            ] {
                assert_eq!(header(&response, name), value, "{row}: {name}");
            }
            assert_eq!(response.split_once("\r\n\r\n").unwrap().1, "", "{row}");
        } else {
            assert!(response.starts_with("HTTP/1.1 204 "), "{row}: {response}");
            assert_eq!(
                header(&response, "access-control-allow-credentials"),
                Some("true"),
                "{row}"
            );
        }
    }
    server.abort();
    let _ = server.await;
}

async fn read_stream_version(
    stream: &mut tokio::net::TcpStream,
    version: u64,
    seen: &mut String,
    buffer: &mut [u8],
) {
    use tokio::io::AsyncReadExt;
    let marker = format!("\"latestTemplateVersionNumber\": \"{version}\"");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while !seen.contains(&marker) {
        let n = tokio::time::timeout_at(deadline, stream.read(buffer))
            .await
            .expect("realtime frame did not arrive before the deadline")
            .expect("realtime stream read failed");
        assert!(n > 0, "realtime stream ended before {marker}: {seen:?}");
        seen.push_str(&String::from_utf8_lossy(&buffer[..n]));
    }
}

#[tokio::test]
async fn the_realtime_stream_waits_for_a_newer_version_then_writes_one_frame_per_version() {
    use fireemu_adapter_http::remote_config::{RemoteConfigStores, WriteMode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let stores = Arc::new(RemoteConfigStores::default());
    let server = tokio::spawn(
        fireemu_adapter_http::server::serve_with_control_and_remote_config(
            listener,
            Arc::new(remote_config_wire_auth()),
            Arc::new(state(Arc::new(AtomicUsize::new(0)))),
            stores.clone(),
        ),
    );
    assert!(exchange(addr, publish_request(addr, "v1"))
        .await
        .starts_with("HTTP/1.1 200 "));
    let body = r#"{"project":"demo-app","namespace":"firebase","lastKnownVersionNumber":"1","appId":"1:1:web:ab","sdkVersion":"12.18.0","appInstanceId":"cAAAAAAAAAAAAAAAAAAAAA"}"#;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(format!("POST /v1/projects/demo-app/namespaces/firebase:streamFetchInvalidations?key=K HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://localhost:5173\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
        .await
        .unwrap();
    // Nothing is answered while no newer version exists (production held its headers too).
    let mut buffer = vec![0; 4096];
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(700),
        stream.read(&mut buffer)
    )
    .await
    .is_err());
    assert!(exchange(addr, publish_request(addr, "v2"))
        .await
        .starts_with("HTTP/1.1 200 "));
    let mut seen = String::new();
    read_stream_version(&mut stream, 2, &mut seen, &mut buffer).await;
    assert!(seen.starts_with("HTTP/1.1 200 "), "{seen}");
    assert_eq!(
        header(&seen, "content-type"),
        Some("application/json; charset=UTF-8")
    );
    assert!(
        seen.contains("[{\n  \"latestTemplateVersionNumber\": \"2\"\n}\n"),
        "{seen:?}"
    );
    // A same-content publication is a new version and another frame on the same response.
    assert!(exchange(addr, publish_request(addr, "v2"))
        .await
        .starts_with("HTTP/1.1 200 "));
    read_stream_version(&mut stream, 3, &mut seen, &mut buffer).await;
    assert!(
        seen.contains(",\r\n{\n  \"latestTemplateVersionNumber\": \"3\"\n}\n"),
        "{seen:?}"
    );
    // No newer version, no more bytes: a frame is written once per version.
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(700),
        stream.read(&mut buffer)
    )
    .await
    .is_err());
    // Both writes complete before the single-threaded test returns to the stream poller.
    for _ in 0..2 {
        stores
            .client
            .write(
                WriteMode::Publish,
                Some("*"),
                json!({}),
                LogicalInstant::from_unix_seconds(1_788_004_860),
            )
            .unwrap();
    }
    read_stream_version(&mut stream, 5, &mut seen, &mut buffer).await;
    let fourth = seen
        .find("\"latestTemplateVersionNumber\": \"4\"")
        .expect(&seen);
    let fifth = seen
        .find("\"latestTemplateVersionNumber\": \"5\"")
        .expect(&seen);
    assert!(fourth < fifth, "{seen:?}");
    assert_eq!(seen.matches('[').count(), 1, "{seen:?}");
    // An older lastKnownVersionNumber gets its first frame at once.
    let late = r#"{"lastKnownVersionNumber":"0"}"#;
    let mut other = tokio::net::TcpStream::connect(addr).await.unwrap();
    other
        .write_all(format!("POST /v1/projects/demo-app/namespaces/firebase:streamFetchInvalidations HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{late}", late.len()).as_bytes())
        .await
        .unwrap();
    let mut late_seen = String::new();
    read_stream_version(&mut other, 5, &mut late_seen, &mut buffer).await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn the_realtime_route_is_a_post_of_the_default_project_on_a_local_host_only() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fireemu_adapter_http::server::serve_with_control(
        listener,
        Arc::new(remote_config_wire_auth()),
        Arc::new(state(Arc::new(AtomicUsize::new(0)))),
    ));
    let path = "/v1/projects/demo-app/namespaces/firebase:streamFetchInvalidations";
    // Not a POST: not the stream (the earlier answer for an unknown route).
    let get = exchange(
        addr,
        format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(get.starts_with("HTTP/1.1 404 "), "{get}");
    // Another project: refused at once.
    let other = exchange(addr, format!("POST /v1/projects/other-app/namespaces/firebase:streamFetchInvalidations HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}")).await;
    assert!(other.starts_with("HTTP/1.1 404 "), "{other}");
    // Two Host headers: the host guard refuses with 400 per RFC 9112 §3.2.
    let hosts = exchange(addr, format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nHost: evil.example\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}")).await;
    assert!(hosts.starts_with("HTTP/1.1 400 "), "{hosts}");
    // A foreign origin: refused.
    let origin = exchange(addr, format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}")).await;
    assert!(origin.starts_with("HTTP/1.1 403 "), "{origin}");
    // Before any publication, nothing is answered (no frame for the initial state).
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\n\r\n{{}}")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut buffer = vec![0; 1024];
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(700),
        stream.read(&mut buffer)
    )
    .await
    .is_err());
    // A lastKnownVersionNumber at the current version holds as well.
    assert!(exchange(addr, publish_request(addr, "v1"))
        .await
        .starts_with("HTTP/1.1 200 "));
    let known = r#"{"lastKnownVersionNumber":"1"}"#;
    let mut current = tokio::net::TcpStream::connect(addr).await.unwrap();
    current
        .write_all(
            format!(
                "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{known}",
                known.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(700),
        current.read(&mut buffer)
    )
    .await
    .is_err());
    server.abort();
    let _ = server.await;
}

#[test]
fn rules_requests_merges_firestore_and_storage_in_chronological_order_with_timestamps() {
    use fireemu_core_rules::coverage::{Coverage, RequestTrace};

    let s = state(Arc::new(AtomicUsize::new(0)));
    let fs_source =
        "rules_version = '2'; service cloud.firestore { match /databases/{d}/documents/{doc=**} { allow read: if false; } }";
    let st_source =
        "rules_version = '2'; service firebase.storage { match /b/{b}/o/{path=**} { allow read: if false; } }";
    assert_eq!(
        handle(&s, "PUT", "/v1/rules", &json!({"source": fs_source})).status,
        200
    );
    assert_eq!(
        handle(
            &s,
            "PUT",
            "/v1/storage/rules",
            &json!({"source": st_source})
        )
        .status,
        200
    );
    // Enable trace recording on both rulesets via initial GET.
    let initial = handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    assert_eq!(initial.status, 200);

    let push_fs = |path: &str| {
        s.rules
            .snapshot()
            .unwrap()
            .diagnostics
            .lock()
            .unwrap()
            .push(&Coverage::default(), |sequence| RequestTrace {
                project: None,
                sequence,
                database: None,
                method: "get",
                path: path.to_owned(),
                allowed: false,
                reason: "denied".to_owned(),
                uid: Some("u1".to_owned()),
                expressions: Vec::new(),
            });
    };
    let push_st = |path: &str| {
        let slot = s.storage_rules.all_slots().into_iter().next().unwrap();
        slot.snapshot().unwrap().diagnostics.lock().unwrap().push(
            &Coverage::default(),
            |sequence| RequestTrace {
                project: None,
                sequence,
                database: None,
                method: "get",
                path: path.to_owned(),
                allowed: false,
                reason: "denied".to_owned(),
                uid: Some("u1".to_owned()),
                expressions: Vec::new(),
            },
        );
    };

    // Interleave: Firestore -> Storage -> Firestore -> Storage
    push_fs("notes/first");
    push_st("b/demo-app.firebasestorage.app/o/second.txt");
    push_fs("notes/third");
    push_st("b/demo-app.firebasestorage.app/o/fourth.txt");

    let res = handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    assert_eq!(res.status, 200);
    let requests = res.body["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 4);
    let order: Vec<(&str, &str)> = requests
        .iter()
        .map(|r| (r["service"].as_str().unwrap(), r["path"].as_str().unwrap()))
        .collect();
    assert_eq!(
        order,
        vec![
            ("storage", "b/demo-app.firebasestorage.app/o/fourth.txt"),
            ("firestore", "notes/third"),
            ("storage", "b/demo-app.firebasestorage.app/o/second.txt"),
            ("firestore", "notes/first"),
        ]
    );
    for entry in requests {
        let recorded_at = entry["recordedAt"].as_str().expect("recordedAt string");
        assert!(
            recorded_at.ends_with('Z') && recorded_at.contains('T'),
            "expected RFC3339 UTC timestamp, got {recorded_at:?}"
        );
    }
}

#[test]
fn rules_requests_includes_named_firestore_databases_with_database_scope() {
    use fireemu_core_rules::coverage::{Coverage, RequestTrace};
    use fireemu_core_rules::runtime::LoadedRules;

    let mut s = state(Arc::new(AtomicUsize::new(0)));
    let default_rules = LoadedRules::from_source(
        "rules_version = '2';\nservice cloud.firestore { match /databases/{database}/documents { match /{d=**} { allow read: if false; } } }\n",
    )
    .unwrap();
    let named_rules = LoadedRules::from_source(
        "rules_version = '2';\nservice cloud.firestore { match /databases/{database}/documents { match /reviews/{id} { allow read: if false; } } }\n",
    )
    .unwrap();
    s.rules.replace_loaded(default_rules).unwrap();
    let named_slot = Arc::new(fireemu_core_rules::runtime::RulesetSlot::new(named_rules));
    s.database_rules
        .insert("(default)".to_owned(), s.rules.clone());
    s.database_rules
        .insert("review-notes".to_owned(), named_slot.clone());

    let runtime_rules = LoadedRules::from_source(
        "rules_version = '2';\nservice cloud.firestore { match /databases/{database}/documents { match /dyn/{id} { allow read: if false; } } }\n",
    )
    .unwrap();
    let runtime_slot = Arc::new(fireemu_core_rules::runtime::RulesetSlot::new(runtime_rules));
    s.runtime_database_rules
        .write()
        .unwrap()
        .insert("dynamic-db".to_owned(), runtime_slot.clone());

    let initial = handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    assert_eq!(initial.status, 200);
    let dbs = initial.body["databases"].as_array().unwrap();
    assert_eq!(dbs.len(), 3);
    assert_eq!(dbs[0]["database"], "(default)");
    assert_eq!(dbs[0]["loaded"], true);
    assert_eq!(dbs[1]["database"], "dynamic-db");
    assert_eq!(dbs[1]["loaded"], true);
    assert_eq!(dbs[2]["database"], "review-notes");
    assert_eq!(dbs[2]["loaded"], true);

    {
        let snap = s.rules.snapshot().unwrap();
        let mut diag = snap.diagnostics.lock().unwrap();
        diag.push(&Coverage::default(), |sequence| RequestTrace {
            project: None,
            sequence,
            database: Some("(default)".to_owned()),
            method: "get",
            path: "databases/team/documents/default-denial-2".to_owned(),
            allowed: false,
            reason: "denied".to_owned(),
            uid: None,
            expressions: Vec::new(),
        });
    }
    {
        let snap = named_slot.snapshot().unwrap();
        let mut diag = snap.diagnostics.lock().unwrap();
        diag.push(&Coverage::default(), |sequence| RequestTrace {
            project: None,
            sequence,
            database: Some("review-notes".to_owned()),
            method: "get",
            path: "reviews/named-denial-2".to_owned(),
            allowed: false,
            reason: "denied".to_owned(),
            uid: None,
            expressions: Vec::new(),
        });
    }
    {
        let snap = runtime_slot.snapshot().unwrap();
        let mut diag = snap.diagnostics.lock().unwrap();
        diag.push(&Coverage::default(), |sequence| RequestTrace {
            project: None,
            sequence,
            database: Some("dynamic-db".to_owned()),
            method: "get",
            path: "dyn/runtime-denial-3".to_owned(),
            allowed: false,
            reason: "denied".to_owned(),
            uid: None,
            expressions: Vec::new(),
        });
    }

    let res = handle(&s, "GET", "/v1/sessions/default/rules/requests", &json!({}));
    assert_eq!(res.status, 200);
    let requests = res.body["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0]["database"], "dynamic-db");
    assert_eq!(requests[0]["path"], "dyn/runtime-denial-3");
    assert_eq!(requests[1]["database"], "review-notes");
    assert_eq!(requests[1]["path"], "reviews/named-denial-2");
    assert_eq!(requests[2]["database"], "(default)");
    assert_eq!(
        requests[2]["path"],
        "databases/team/documents/default-denial-2"
    );
}
