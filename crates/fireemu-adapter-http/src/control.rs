//! Control API (`CTL-1` subset, spec 15): virtual clock manipulation, health, capabilities.
//!
//! ```text
//! GET  /health/live
//! GET  /health/ready
//! GET  /v1/capabilities
//! GET  /v1/sessions/{session}                 -> { "clock": "<rfc3339>" }
//! POST /v1/sessions/{session}/clock:set       { "instant": "<rfc3339>", "allowBackwards": bool? }
//! POST /v1/sessions/{session}/clock:advance   { "seconds": n } | { "millis": n }
//! POST /v1/sessions/{session}/clock:advanceTo { "instant": "<rfc3339>" }
//! POST /v1/sessions/{session}/clock:preview  { "action": "advance" | "set" | "advanceTo", "move": { ... } }
//! POST /v1/sessions/{session}/clock:freeze    {}
//! POST /v1/sessions/{session}/clock:resume    { "syncToRealTime": bool?, "allowBackwards": bool? }
//! POST /v1/sessions/{session}:awaitIdle       { "timeoutSeconds": n }
//! GET  /v1/sessions/{session}/functions
//! POST /v1/sessions/{session}/functions/{name}:run
//! GET  /v1/sessions/{session}/rules/requests
//! ```
//!
//! `clock:set` moves backwards only with `"allowBackwards": true`. What a rewind does to an ID
//! token whose `iat` or `auth_time` is now in the future depends on the profile (owner decision
//! ledger 781). The `emulator` profile accepts it on every surface, as firebase-tools 15.28.2
//! does. `strict` refuses it until the clock reaches those claims again: Identity Toolkit answers
//! `INVALID_ID_TOKEN`, and Firestore and Storage Rules do not admit it. Expiry still applies in
//! both profiles. A rewind below an account's creation or revocation time makes even a new
//! sign-in's token count as revoked.
//! Conversely, a revocation or password change made after a rewind does not revoke tokens
//! issued later on the timeline (accepted at once in `emulator`, once the clock catches up in
//! `strict`).
//!
//! `functions/{name}:run` answers 400 `INVALID_ARGUMENT` for an unknown or unscheduled function
//! or a run its overlap policy refuses, and 429 `RESOURCE_EXHAUSTED` when the functions event
//! queue is at capacity; neither enqueues anything.
//!
//! The daemon currently runs one implicit session; every session name maps to it. Sessions,
//! snapshots and `await-idle` arrive with the session runtime.

use std::sync::{Arc, Mutex, OnceLock};

use fireemu_core_rules::runtime::{LoadedRules, RulesetSlot};
use fireemu_core_session::calendar::{
    decide, move_instant, Anchor, CalendarDuration, CalendarZone, FixedZone, MoveDecision, MoveKind,
};
use fireemu_core_session::clock::{ClockError, MoveFromSampleError, VirtualClock};
use fireemu_core_session::loopback::PrivilegedAdmission;
use fireemu_core_session::tenancy::Scope;
use fireemu_core_types::determinism::Clock;
use fireemu_core_types::edition::FirestoreEdition;
use fireemu_core_types::resources::{
    assert_quiescent, AllowedRoot, Gauge, Measure, RetentionRoot, RootBudget, ServiceResources,
    Unit,
};
use fireemu_core_types::time::{LogicalDuration, LogicalInstant};
use serde_json::{json, Value};

use crate::identity_toolkit::{JsonResponse, RequestHeaders};

/// Why the functions runtime did not enqueue a manual schedule run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunScheduleError {
    /// The function is unknown or not scheduled, or its overlap policy refuses the run.
    Refused(String),
    /// The runtime's event admission is at capacity; nothing was enqueued.
    Capacity(String),
}

/// Work included by the local await-idle control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdleScope {
    /// Every outstanding task, including future work.
    All,
    /// Exclude future task schedules and retry backoff only.
    Runnable,
}

impl IdleScope {
    /// Stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Runnable => "runnable",
        }
    }
}

/// Why a local Pub/Sub publish was refused. No message id was issued and no subscribed
/// function received anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishMessagesError {
    /// The topic or a message is invalid; the text says which.
    Invalid(String),
    /// The complete fan-out exceeds the shared event queue budget.
    Capacity,
    /// The runtime is shutting down or unavailable.
    Unavailable,
}

/// Why a local event could not be admitted. No target has received it on refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishEventError {
    /// The supplied metadata or required generation context is invalid.
    Invalid,
    /// The complete fanout exceeds the shared queue budget.
    Capacity,
    /// The runtime is shutting down or unavailable.
    Unavailable,
}

/// Reserved deliveries for a Remote Config version. Dropping it cancels delivery.
pub trait RemoteConfigPublication: Send {
    /// Publishes the reserved deliveries after the version has been appended.
    fn publish(self: Box<Self>);
}

impl RemoteConfigPublication for () {
    fn publish(self: Box<Self>) {}
}

/// Pub/Sub push broker settle state as seen by `awaitIdle` when `includeBroker: true`.
pub trait BrokerIdleHook: Send + Sync {
    /// Whether the push broker has no outstanding work for `scope`. When `include_deferred`
    /// is false, subscriptions whose next retry is still in the future are excluded.
    fn is_idle(&self, scope: &Scope, include_deferred: bool) -> bool;
    /// Monotonically increasing version counter changed on every broker state transition, used
    /// to detect concurrent handoffs while observing Functions and the broker together.
    fn state_version(&self) -> u64;
    /// Notified whenever a push delivery completes, defers, or is invalidated.
    fn idle_notify(&self) -> Arc<tokio::sync::Notify>;
    /// Bounded JSON projection of active, queued, and deferred push subscriptions for `scope`.
    fn idle_diagnostics(&self, scope: &Scope) -> Value;
}

/// The functions runtime as the control API sees it (spec 10.5 `await-idle`, 11.2 clock
/// operations, manual schedule runs).
pub trait FunctionsHook: Send + Sync {
    /// Reject unsupported Date instants before a clock mutation.
    fn validate_clock_target(&self, _instant: LogicalInstant) -> Result<(), String> {
        Ok(())
    }
    /// Acknowledge installation in the current runner generations after admission is released.
    fn sync_clock(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
    /// Wait for the runners retired by a default-session restore to be ready again.
    fn await_restored_runners(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
    /// Drain one bounded application timer batch.
    fn run_due(
        &self,
        _budget: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, String>> + Send + '_>>
    {
        Box::pin(async { Err("virtual application timers are unavailable".into()) })
    }
    /// The virtual clock moved: enqueue due schedules and release due retries.
    fn on_clock_changed(&self);
    /// Runs a scheduled function now.
    fn run_schedule(&self, function: &str) -> Result<(), RunScheduleError>;
    /// Whether `function` is a task-queue function (`onTaskDispatched`), whose `:run` releases
    /// waiting Cloud Tasks instead of enqueueing a schedule run.
    fn is_task_queue(&self, _function: &str) -> bool {
        false
    }
    /// Releases the pending Cloud Tasks of `function` from waiting for their `scheduleTime`: the
    /// one named `task`, or every pending one when it is `None`. Returns how many were released.
    fn run_tasks_now(&self, _function: &str, _task: Option<&str>) -> usize {
        0
    }
    /// Whether no event is pending, leased, running or retry-waiting.
    fn is_idle(&self) -> bool;
    /// Scoped quiescence; adapters without task scheduling retain their usual predicate.
    fn is_idle_with_scope(&self, _scope: IdleScope) -> bool {
        self.is_idle()
    }
    /// Bounded task projection; `excluded` counts future work eligible for runnable-scope exclusion.
    fn idle_diagnostics(&self, _scope: IdleScope) -> Value {
        json!({})
    }
    /// Notified whenever work completes.
    fn idle_notify(&self) -> Arc<tokio::sync::Notify>;
    /// Status JSON (queue depths, functions).
    fn status(&self) -> Value;
    /// Invocation history and dead letters (`GET /v1/sessions/{s}/functions/history`).
    fn history(&self) -> Value {
        json!({"history": [], "deadLetters": []})
    }
    /// Retained runner log entries (`GET /v1/sessions/{s}/functions/logs`).
    fn logs(&self) -> Value {
        json!({"logs": [], "lines": []})
    }
    /// Publishes Pub/Sub messages (`{data, attributes, orderingKey}` each) on `topic`;
    /// returns the message IDs. A refusal issues no id and delivers nothing.
    fn publish(&self, topic: &str, messages: &[Value])
        -> Result<Vec<String>, PublishMessagesError>;
    /// Injects one caller-described Remote Config update; no template is persisted.
    fn publish_remote_config(&self, _body: &Value) -> Result<usize, PublishEventError> {
        Err(PublishEventError::Unavailable)
    }
    /// Reserves deliveries for a proposed Remote Config admin version.
    fn reserve_remote_config_version(
        &self,
        _version: &Value,
    ) -> Result<Box<dyn RemoteConfigPublication>, PublishEventError> {
        Ok(Box::new(()))
    }
    /// The project the functions belong to (the Pub/Sub REST path must name it).
    fn project(&self) -> String;
}

/// One service's resource diagnostics for one session (`GET /v1/sessions/{s}/resources`).
///
/// A hook reports what `scope` retains in the shared schema of
/// [`fireemu_core_types::resources`]: gauges against limits, refusal counts and bounded,
/// opaque retention roots. It never mutates, never reports a payload or a credential, and
/// locks only its own store: hooks are collected one after another, so no request ever holds
/// two services' locks at once.
pub trait ResourceHook: Send + Sync {
    /// The service (`firestore`, `functions`, ...).
    fn name(&self) -> &'static str;
    /// Collects the report for `scope`, listing at most `budget.max_roots` roots.
    fn collect(
        &self,
        scope: &Scope,
        budget: RootBudget,
    ) -> Result<ServiceResources, TransitionFailure>;
}

/// One adapter's failure during a session-state transition (a reset, a deletion, a
/// snapshot capture or a restore). The part names the store that could not take part, so
/// the response can say whether Storage or Auth was the one that refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionFailure {
    /// The store that failed (`firestore`, `storage`, `auth`, ...).
    pub part: &'static str,
    /// What went wrong.
    pub message: String,
}

impl TransitionFailure {
    /// A failure of `part`.
    pub fn new(part: &'static str, message: impl Into<String>) -> Self {
        Self {
            part,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for TransitionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.part, self.message)
    }
}

impl std::error::Error for TransitionFailure {}

/// Per-project state management for sessions other than the default one.
///
/// `reset_scope` and `remove` own several stores at once (Firestore databases, Storage
/// buckets, an Auth store). Both must check every store they will touch before they
/// mutate any of them, so that a failure leaves the project exactly as it was: the
/// control routes report the failure instead of publishing a half-wiped session.
pub trait ProjectHooks: Send + Sync {
    /// A session for `project` was created: allocate its state (an Auth store, ...).
    fn create(&self, project: &str) -> Result<(), String>;
    /// Wipe everything `scope` owns (Firestore databases, buckets, Auth users).
    fn reset_scope(&self, scope: &Scope) -> Result<(), TransitionFailure>;
    /// Drop the project's state and forget it.
    fn remove(&self, project: &str) -> Result<(), TransitionFailure>;
    /// The shared virtual clock moved: release Firestore history that no retention root can
    /// still observe. The default is a no-op for embedders without a Firestore backend.
    fn clock_advanced(&self, _now: LogicalInstant) {}
    /// The clock move is complete and the session admission barrier is released again: run
    /// the work that has to take ordinary admission, such as the Firestore time-to-live
    /// sweep, whose deletes are ordinary writes. Only `scope` is swept. Returns how many
    /// documents it deleted.
    fn clock_settled(&self, _scope: &Scope, _now: LogicalInstant) -> usize {
        0
    }
    /// Captures the live documents of one database for an explicit local text-index build.
    /// The control route already owns session admission and the catalog lock; implementations
    /// must not reacquire admission or call back into the text catalog.
    fn text_index_documents(
        &self,
        _project: &str,
        _database: &str,
    ) -> Result<Vec<fireemu_core_firestore::store::Document>, String> {
        Err("a Firestore document source is not attached".to_owned())
    }

    /// Captures one collection group in the same path order as the full database source.
    fn text_index_group_documents(
        &self,
        project: &str,
        database: &str,
        group: &fireemu_core_types::ids::CollectionId,
    ) -> Result<Vec<fireemu_core_firestore::store::Document>, String> {
        self.text_index_documents(project, database)
            .map(|documents| {
                documents
                    .into_iter()
                    .filter(|document| document.path.collection_id() == group)
                    .collect()
            })
    }

    /// Runs one Firestore time-to-live sweep over `scope` whether or not the interval has
    /// elapsed, and returns how many documents it deleted.
    fn sweep_expired_documents_now(&self, _scope: &Scope, _now: LogicalInstant) -> usize {
        0
    }
}

/// One adapter's part of a session snapshot: an opaque copy of its state.
pub type SnapshotPart = Arc<dyn std::any::Any + Send + Sync>;

/// A capability manifest that may defer its comparatively large JSON parse until requested.
pub struct CapabilityManifest {
    value: OnceLock<Value>,
    loader: Box<dyn Fn() -> Value + Send + Sync>,
}

impl CapabilityManifest {
    /// Creates a manifest whose loader runs at most once, on the first read.
    #[must_use]
    pub fn lazy(loader: impl Fn() -> Value + Send + Sync + 'static) -> Self {
        Self {
            value: OnceLock::new(),
            loader: Box::new(loader),
        }
    }

    /// Returns the manifest value, loading it on the first call.
    #[must_use]
    pub fn value(&self) -> Value {
        self.value.get_or_init(|| (self.loader)()).clone()
    }
}

impl From<Value> for CapabilityManifest {
    fn from(value: Value) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(value);
        Self {
            value: cell,
            loader: Box::new(|| Value::Null),
        }
    }
}

/// Captures and restores one adapter's state (Firestore databases, Storage objects, Auth
/// users, the clock, ...). `restore` runs under the exclusive session barrier, in the
/// order the hooks were registered.
///
/// A restore is a validate / prepare / apply protocol driven by the snapshot route: every
/// hook's [`SnapshotHook::validate`] runs first, then every hook's
/// [`SnapshotHook::capture`] takes a pre-image, and only then does the first
/// [`SnapshotHook::restore`] mutate anything. A hook that rejects the apply is rolled back
/// by re-applying the pre-image to the hooks before it, so no request ever observes a
/// half-restored session.
pub trait SnapshotHook: Send + Sync {
    /// Part name (`firestore`, `auth`, ...).
    fn name(&self) -> &'static str;
    /// Whether the part is shared by every session (the clock, rules, functions): only the
    /// default session's snapshots carry it.
    fn shared(&self) -> bool {
        false
    }
    /// Captures what `scope` owns for a named, user-visible snapshot. Never mutates.
    fn capture(&self, scope: &Scope) -> Result<SnapshotPart, TransitionFailure>;
    /// Captures an exact, transient pre-image for compensating rollback.
    ///
    /// The default reuses the user-visible snapshot shape. A hook whose published snapshot
    /// deliberately removes secrets or whose normal restore rotates credentials overrides this
    /// method; the returned part exists only for the duration of one restore request.
    fn capture_rollback(&self, scope: &Scope) -> Result<SnapshotPart, TransitionFailure> {
        self.capture(scope)
    }
    /// Whether `part` belongs to this hook and `scope` can be restored right now, without
    /// mutating anything. Every hook is validated before any hook applies.
    fn validate(&self, scope: &Scope, part: &SnapshotPart) -> Result<(), TransitionFailure>;
    /// Puts a captured part back for `scope`.
    fn restore(&self, scope: &Scope, part: &SnapshotPart) -> Result<(), TransitionFailure>;
    /// Restores a rollback pre-image after a later hook refused the operation.
    ///
    /// Most stores can use the normal restore operation. Stores whose successful restore has
    /// an intentional side effect, such as rotating a credential lifecycle value, override
    /// this method so a failed multi-store transition remains observationally exact.
    fn rollback(&self, scope: &Scope, part: &SnapshotPart) -> Result<(), TransitionFailure> {
        self.restore(scope, part)
    }
    /// A cheap, saturating estimate of the heap bytes `part` retains, for the per-session
    /// byte budget (`SNAP-MEM-01`). The default is zero: a hook whose part is negligible
    /// (the clock, the ruleset slot, the functions marker) need not implement it. A part
    /// that is not this hook's shape contributes zero rather than being counted wrong.
    fn retained_bytes(&self, _part: &SnapshotPart) -> u64 {
        0
    }
}

/// How many named snapshots one session may retain (`SNAP-MEM-01`). Each one holds a full
/// copy of the session's Firestore databases, Storage objects, Auth store, fault state and
/// text indexes, so an unbounded set of unique names would keep a test's whole history
/// resident for the daemon's lifetime. Capturing a new name beyond this budget is refused
/// with `RESOURCE_EXHAUSTED` (429) and changes nothing; replacing a name that is already
/// retained is always allowed and releases what that name held.
pub const MAX_SNAPSHOTS_PER_SESSION: usize = 16;

/// The estimated retained bytes one session's named snapshots may hold together
/// (`SNAP-MEM-01`), enforced in addition to [`MAX_SNAPSHOTS_PER_SESSION`]. The name cap alone
/// bounds the *number* of snapshots, not their size; with visible-state Firestore parts and
/// `Arc`-shared Storage blobs a single snapshot can no longer exceed the live data, but a
/// session could still pin a large live dataset under sixteen names. One gibibyte leaves room
/// for realistic datasets -- thousands of documents, or a few of the largest permitted objects
/// -- while bounding a session's estimated snapshot memory. The estimate counts each
/// snapshot's parts independently (a blob shared across snapshots is counted once per
/// snapshot), so it over-counts the real, `Arc`-shared footprint: the budget errs toward
/// refusing, the safe side for a resource-admission guard. A new name whose parts would take
/// the session past this budget is refused with `RESOURCE_EXHAUSTED` (429) and changes
/// nothing; replacing a name the session already holds is always admitted, exactly as for the
/// name cap.
pub const MAX_SNAPSHOT_BYTES_PER_SESSION: u64 = 1 << 30;

/// A named snapshot.
pub struct Snapshot {
    /// The clock at capture.
    pub clock: String,
    /// One part per hook, in hook order (`None` for a shared part a project session skips).
    pub parts: Vec<Option<SnapshotPart>>,
}

/// One composite index recorded as missing under the strict profile (in both `"refuse"` and
/// `"report"` modes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingIndexEntry {
    /// `projects/<p>/databases/<d>`.
    pub database: String,
    /// The `firestore.indexes.json` entry that serves the query, as JSON text.
    pub fragment: String,
    /// Production's refusal of the query, with the console link that creates the index.
    pub message: String,
}

/// The missing-index reports of the Firestore gateway, which the control API serves and clears
/// without depending on the gRPC adapter.
pub trait MissingIndexHook: Send + Sync {
    /// Whether the daemon records missing indexes at all: the strict profile (both `"refuse"` and
    /// `"report"` modes) with Firestore selected. Elsewhere an empty list says nothing.
    fn enabled(&self) -> bool;

    /// Every report, in the order first seen.
    fn reports(&self) -> Vec<MissingIndexEntry>;

    /// How many queries of `project` (all projects when `None`) were served with a missing index
    /// that is not in [`Self::reports`] because the list was full.
    fn dropped(&self, project: Option<&str>) -> usize;

    /// Forgets the reports of `project` (all of them when `None`), with the count of what was
    /// dropped for it, and says how many reports it removed.
    fn clear(&self, project: Option<&str>) -> usize;
}

/// Request parameters for a side-effect-free Security Rules replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesReplayRequest {
    /// Target project ID (from the routed session).
    pub project: String,
    /// Firestore database ID (defaults to `"(default)"`).
    pub database: String,
    /// Relative document path (for example `"sightings/estuary"`).
    pub path: String,
    /// Optional Auth UID to replay as (`None` replays as unauthenticated).
    pub uid: Option<String>,
}

/// Result of a side-effect-free Firestore document `get` Security Rules replay.
#[derive(Debug, Clone)]
pub struct RulesReplayOutcome {
    /// Target database ID.
    pub database: String,
    /// Canonical relative document path.
    pub path: String,
    /// UID replayed as (`None` when unauthenticated).
    pub uid: Option<String>,
    /// Email of the Auth user when present.
    pub email: Option<String>,
    /// Whether the ruleset allowed the read.
    pub allowed: bool,
    /// Empty when allowed, otherwise the denial reason text.
    pub reason: String,
    /// Source line of the evaluated rule condition, if any.
    pub evaluated_line: Option<u32>,
    /// Ruleset generation that evaluated this replay.
    pub generation: String,
    /// Ruleset source that evaluated this replay, if available.
    pub source: Option<String>,
    /// Evaluated expressions in the same shape as request traces.
    pub expressions: Vec<fireemu_core_rules::coverage::CoverageTraceEntry>,
}

/// Refusals returned by [`RulesReplayHook::replay_document_get`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulesReplayError {
    /// Malformed request parameters (HTTP 400).
    InvalidArgument(String),
    /// Requested Auth UID does not exist in the project (HTTP 404).
    UserNotFound(String),
    /// No Firestore ruleset is loaded for the target database (HTTP 409).
    RulesNotLoaded(String),
    /// Internal evaluation failure (HTTP 500).
    Internal(String),
}

/// Evaluates Firestore document `get` Security Rules without recording diagnostics or mutating state.
pub trait RulesReplayHook: Send + Sync {
    /// Replays a single Firestore document `get` for `request`.
    fn replay_document_get(
        &self,
        request: &RulesReplayRequest,
    ) -> Result<RulesReplayOutcome, RulesReplayError>;
}

/// Shared control-plane state.
pub struct ControlState {
    /// The virtual clock shared by every adapter.
    pub clock: Arc<Mutex<VirtualClock>>,
    /// Only `demo-` project IDs are accepted by the Firestore surface.
    pub require_demo_prefix: bool,
    /// Configured edition.
    pub edition: FirestoreEdition,
    /// Capability manifest served at `/v1/capabilities`.
    pub capabilities: CapabilityManifest,
    /// Loaded Firestore Security Rules (shared with the gRPC adapter).
    pub rules: Arc<RulesetSlot>,
    /// Loaded Firestore Security Rules for named databases (keyed by database ID).
    pub database_rules: std::collections::BTreeMap<String, Arc<RulesetSlot>>,
    /// Runtime-registered Firestore Security Rules for named databases created/updated via
    /// `:securityRules` after startup (shared with `RulesEnforcer`).
    pub runtime_database_rules:
        Arc<std::sync::RwLock<std::collections::BTreeMap<String, Arc<RulesetSlot>>>>,
    /// Loaded Storage Security Rules (shared with the Storage adapter).
    pub storage_rules: Arc<crate::storage::StorageRulesRegistry>,
    /// Hooks run by a reset of the default session after its scope is wiped (the shared
    /// parts: the functions runtime).
    /// The default session's shared parts. A hook reports a refusal instead of panicking:
    /// it runs holding the locks the services it resets are behind, so a panic here poisons
    /// them and every later request against those services panics in turn.
    pub reset_hooks: Vec<Arc<dyn Fn() -> Result<(), String> + Send + Sync>>,
    /// Snapshot capture / restore, one hook per adapter.
    pub snapshot_hooks: Vec<Arc<dyn SnapshotHook>>,
    /// Snapshots kept in memory, by session then name (at most
    /// [`MAX_SNAPSHOTS_PER_SESSION`] per session).
    pub snapshots: Mutex<SnapshotStore>,
    /// The sessions' fault plans (spec 18), one state per session, shared with every
    /// adapter.
    pub faults: Option<fireemu_core_session::fault::SharedFaultRegistry>,
    /// Text index definitions and explicit build state, by database.
    pub text_indexes: Arc<Mutex<fireemu_core_firestore::text_index::TextIndexCatalog>>,
    /// The default session's project.
    pub default_project: String,
    /// Which session owns which project, bucket and API key.
    pub tenancy: fireemu_core_session::tenancy::SharedTenancy,
    /// Sessions by name → project (`default` is always present). Sessions are isolated
    /// by project: each has its own Firestore databases, Storage buckets, Auth store,
    /// fault plan, snapshots and text indexes; the virtual clock, rules and functions
    /// are shared (they belong to the default session).
    pub sessions: Mutex<SessionMap>,
    /// Per-project state hooks for the sessions other than the default one.
    pub project_hooks: Option<Arc<dyn ProjectHooks>>,
    /// Functions runtime, when configured.
    pub functions: Option<Arc<dyn FunctionsHook>>,
    /// Pub/Sub push broker settle diagnostics, when attached.
    pub broker: Option<Arc<dyn BrokerIdleHook>>,
    /// Resource diagnostics, one hook per service; the snapshot store reports itself.
    pub resource_hooks: Vec<Arc<dyn ResourceHook>>,
    /// Session admission barrier: a reset holds it exclusively across every hook, so no
    /// request straddles a half-reset session; other control mutations are admitted.
    pub barrier: Option<Arc<fireemu_core_session::barrier::AdmissionBarrier>>,
    /// Control token (spec 15.2): browser requests (those carrying an `Origin`) must present
    /// it as `Authorization: Bearer <token>` on privileged routes, so a page on localhost
    /// cannot reset state, move the clock or change rules; command-line clients on loopback
    /// need not.
    pub control_token: String,
    /// The App Check registry, when App Check is enabled: the observation route reads it, and
    /// the lifecycle hooks rotate epochs through it.
    pub app_check: Option<fireemu_core_app_check::AppCheckGate>,
    /// Ends every end user's native gRPC `Firestore.Listen` stream now, as production ends one
    /// at its one-hour lifetime, and answers how many streams it ended
    /// (`POST /v1/firestore/listen:expire`). `None` when no Firestore enforcer runs.
    pub firestore_listen_expiry: Option<Arc<dyn Fn() -> usize + Send + Sync>>,
    /// The Firestore gateway's missing-index reports (`GET`/`DELETE
    /// /v1/firestore/missingIndexes`). `None` when no Firestore gateway runs.
    pub firestore_missing_indexes: Option<Arc<dyn MissingIndexHook>>,
    /// Side-effect-free Firestore Security Rules replay (`POST /v1/sessions/{s}/rules/replay`).
    pub rules_replay: Option<Arc<dyn RulesReplayHook>>,
    /// Every control request needs the control token, from a process as from a page, except
    /// the health checks: set with `network.allowNonLoopbackHosts`, where a forwarder in the
    /// listener's network namespace (`kubectl port-forward`, a sidecar proxy) delivers another
    /// host's client as a loopback peer.
    pub require_control_token: bool,
    /// Local Remote Config behaviour chosen by the daemon configuration (profile, updateUser).
    pub remote_config: crate::remote_config::RemoteConfigSettings,
    /// Time zones for calendar moves of the clock (`duration`, `to`, `timeZone`). `None`
    /// knows only `UTC` and has no configured default.
    pub calendar_zones: Option<CalendarZones>,
}

/// Zone rules for one calendar move of the clock.
pub type SharedCalendarZone = Arc<dyn CalendarZone + Send + Sync>;

/// Resolves a zone name; the error is the message the request is refused with.
pub type CalendarZoneResolver =
    Arc<dyn Fn(&str) -> Result<SharedCalendarZone, String> + Send + Sync>;

/// How the control API finds the zone of a calendar move: the request's `timeZone`, else
/// `default_time_zone` (`scheduler.defaultTimeZone`), else UTC.
pub struct CalendarZones {
    /// The configured default zone name.
    pub default_time_zone: Option<String>,
    /// Resolves a zone name; the error is the message the request is refused with.
    pub resolve: CalendarZoneResolver,
}

/// `POST /v1/firestore/listen:expire`: ends every end user's native `Listen` stream now.
fn expire_listen_streams(state: &ControlState) -> JsonResponse {
    match &state.firestore_listen_expiry {
        Some(expire) => ok(json!({"expired": expire()})),
        None => error(
            409,
            "FAILED_PRECONDITION : no Firestore Security Rules enforcer runs (rules.executionMode is disabled or Firestore is not selected), so no end-user Listen stream is held",
        ),
    }
}

/// Where one session's missing-index reports are served, and the same list for every project.
/// Privileged for every method, like the resource report: the entries name the collections and
/// fields the queries under test filter and order on.
pub const MISSING_INDEXES_SUFFIX: &str = "/firestore/missingIndexes";
const MISSING_INDEXES_PATH: &str = "/v1/firestore/missingIndexes";

/// `GET`/`DELETE /v1/firestore/missingIndexes` (every project) and
/// `/v1/sessions/{s}/firestore/missingIndexes` (the session's project).
///
/// `GET` lists the composite indexes recorded as missing under the strict profile (both
/// `"refuse"` and `"report"` modes), each with production's refusal text and the entry to add,
/// and `indexesJson` groups
/// the entries per database as `firestore.indexes.json` holds them. The list is bounded: when
/// queries were served whose index did not fit, the answer says `truncated` and how many were
/// `dropped`, and a project that lost every one of its indexes is refused (409) instead of
/// answering an empty list. It is refused (409) too where nothing is reported, since an empty
/// list there would pass a check it cannot support. `DELETE` forgets the list and the dropped
/// count (200 with how many entries, also where nothing is reported). A session reset leaves the
/// list alone.
fn missing_indexes_route(
    state: &ControlState,
    method: &str,
    project: Option<&str>,
) -> JsonResponse {
    let hook = state.firestore_missing_indexes.as_ref();
    match method {
        "DELETE" => ok(json!({"cleared": hook.map_or(0, |h| h.clear(project))})),
        "GET" => match hook {
            Some(hook) if hook.enabled() => {
                let prefix = project.map(|p| format!("projects/{p}/databases/"));
                let entries: Vec<MissingIndexEntry> = hook
                    .reports()
                    .into_iter()
                    .filter(|e| prefix.as_ref().is_none_or(|p| e.database.starts_with(p)))
                    .collect();
                let dropped = hook.dropped(project);
                if entries.is_empty() && dropped > 0 {
                    return error(
                        409,
                        &format!(
                            "FAILED_PRECONDITION : {dropped} quer{} of this project were served with a missing composite index that is not listed, because the list is full; the list is incomplete, not empty. DELETE it and run again",
                            if dropped == 1 { "y" } else { "ies" }
                        ),
                    );
                }
                let mut answer = missing_indexes_json(&entries);
                answer["truncated"] = json!(dropped > 0);
                answer["dropped"] = json!(dropped);
                ok(answer)
            }
            _ => error(
                409,
                "FAILED_PRECONDITION : missing composite indexes (firestore.missingIndexes) are reported only under the strict profile with Firestore selected; the emulator profile assumes every index, and nothing is reported when Firestore is not selected",
            ),
        },
        _ => error(
            400,
            "INVALID_ARGUMENT : the missing-index reports are read with GET and cleared with DELETE",
        ),
    }
}

fn missing_indexes_json(entries: &[MissingIndexEntry]) -> Value {
    let mut grouped = serde_json::Map::new();
    let listed: Vec<Value> = entries
        .iter()
        .map(|entry| {
            // The fragment is JSON by construction; text that is not stays visible as a string.
            let index = serde_json::from_str::<Value>(&entry.fragment)
                .unwrap_or_else(|_| Value::String(entry.fragment.clone()));
            let (project, database) = entry
                .database
                .strip_prefix("projects/")
                .and_then(|rest| rest.split_once("/databases/"))
                .unwrap_or(("", entry.database.as_str()));
            let entry_doc = grouped
                .entry(entry.database.clone())
                .or_insert_with(|| json!({"indexes": []}));
            if index.get("fieldPath").is_some() {
                let cg = index.get("collectionGroup").and_then(|v| v.as_str());
                let fp = index.get("fieldPath").and_then(|v| v.as_str());
                let overrides = entry_doc
                    .as_object_mut()
                    .expect("created as an object")
                    .entry("fieldOverrides".to_owned())
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .expect("created as an array");
                if let (Some(cg), Some(fp)) = (cg, fp) {
                    if let Some(existing) = overrides.iter_mut().find(|e| {
                        e.get("collectionGroup").and_then(|v| v.as_str()) == Some(cg)
                            && e.get("fieldPath").and_then(|v| v.as_str()) == Some(fp)
                    }) {
                        if let (Some(existing_indexes), Some(new_indexes)) = (
                            existing.get_mut("indexes").and_then(|v| v.as_array_mut()),
                            index.get("indexes").and_then(|v| v.as_array()),
                        ) {
                            for mode in new_indexes {
                                if !existing_indexes.contains(mode) {
                                    existing_indexes.push(mode.clone());
                                }
                            }
                        }
                    } else {
                        overrides.push(index.clone());
                    }
                } else {
                    overrides.push(index.clone());
                }
            } else {
                entry_doc["indexes"]
                    .as_array_mut()
                    .expect("created as an array")
                    .push(index.clone());
            }
            json!({
                "project": project,
                "database": database,
                "name": entry.database,
                "index": index,
                "message": entry.message,
            })
        })
        .collect();
    json!({"count": listed.len(), "missingIndexes": listed, "indexesJson": grouped})
}

/// Where the App Check observations of one session are served.
///
/// The route is privileged for every method whatever the `Origin` (specification section 15),
/// unlike the rest of the control API, whose guard only challenges browser requests: the
/// detailed failure reasons here are exactly what an unprivileged view must never see.
pub const APP_CHECK_OBSERVATIONS_SUFFIX: &str = "/appCheck/observations";

/// Where one session's resource diagnostics are served. Privileged for every method: the
/// report names retention roots and refusal counts a page must not read without the token.
pub const RESOURCES_SUFFIX: &str = "/resources";
/// The quiescence assertion on the same report.
pub const RESOURCES_ASSERT_SUFFIX: &str = "/resources:assertQuiescent";

/// Where the Security Rules request trace is served. Privileged for every method like the
/// resource report: the trace carries what every expression evaluated to, including the
/// subject of `request.auth` and the document fields a rule read, for every request the
/// daemon decided.
pub const RULES_REQUESTS_SUFFIX: &str = "/rules/requests";

/// Side-effect-free Security Rules replay route (`POST /v1/sessions/{s}/rules/replay`).
pub const RULES_REPLAY_SUFFIX: &str = "/rules/replay";

/// Whether a response to `path` must carry `Cache-Control: no-store`.
#[must_use]
pub fn is_no_store_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    path.starts_with("/v1/sessions/")
        && (path.ends_with(APP_CHECK_OBSERVATIONS_SUFFIX)
            || is_resources_path(path)
            || is_rules_requests_path(path)
            || is_rules_replay_path(path)
            || is_rules_diagnostics_path(path)
            || is_missing_indexes_path(path)
            || is_functions_diagnostics_path(path))
        || path == MISSING_INDEXES_PATH
}

/// The diagnostics routes are privileged for pages on every method, read included (see
/// [`RESOURCES_SUFFIX`] and [`RULES_REQUESTS_SUFFIX`]); this check is repeated after the
/// query string is stripped so it cannot depend on the browser guard's spelling alone.
fn diagnostics_guard(
    state: &ControlState,
    path: &str,
    headers: &RequestHeaders,
) -> Option<JsonResponse> {
    let refusal = if is_resources_path(path) {
        "CONTROL_TOKEN_REQUIRED : resource diagnostics need Authorization: Bearer <control token> on every method"
    } else if is_rules_diagnostics_path(path) {
        "CONTROL_TOKEN_REQUIRED : Security Rules collection diagnostics need Authorization: Bearer <control token> on every method"
    } else if is_rules_requests_path(path) {
        "CONTROL_TOKEN_REQUIRED : the Security Rules request trace needs Authorization: Bearer <control token> on every method"
    } else if is_rules_replay_path(path) {
        "CONTROL_TOKEN_REQUIRED : Security Rules replay needs Authorization: Bearer <control token>"
    } else if is_missing_indexes_path(path) {
        "CONTROL_TOKEN_REQUIRED : the missing-index reports need Authorization: Bearer <control token> on every method"
    } else if is_functions_diagnostics_path(path) {
        "CONTROL_TOKEN_REQUIRED : functions history and logs need Authorization: Bearer <control token> on every method"
    } else {
        return None;
    };
    if !(is_rules_diagnostics_path(path)
        || is_rules_replay_path(path)
        || headers.browser_metadata
        || headers.origin.is_some())
    {
        return None;
    }
    let presented = headers
        .authorization
        .as_deref()
        .and_then(|a| a.strip_prefix("Bearer "))
        .map(str::trim);
    (!token_matches(presented, &state.control_token)).then(|| error(403, refusal))
}

/// Whether a query-stripped path is one of the resource diagnostics routes.
fn is_resources_path(path: &str) -> bool {
    path.starts_with("/v1/sessions/")
        && (path.ends_with(RESOURCES_SUFFIX) || path.ends_with(RESOURCES_ASSERT_SUFFIX))
}

/// Whether a query-stripped path is a missing-index report route.
fn is_missing_indexes_path(path: &str) -> bool {
    path == MISSING_INDEXES_PATH
        || (path.starts_with("/v1/sessions/") && path.ends_with(MISSING_INDEXES_SUFFIX))
}

/// Whether a query-stripped path is the Security Rules request trace route.
fn is_rules_requests_path(path: &str) -> bool {
    path.starts_with("/v1/sessions/") && path.ends_with(RULES_REQUESTS_SUFFIX)
}

/// Whether a query-stripped path is the Security Rules replay route.
fn is_rules_replay_path(path: &str) -> bool {
    path.starts_with("/v1/sessions/") && path.ends_with(RULES_REPLAY_SUFFIX)
}

/// Fireemu-specific diagnostic collection controls, separate from standard coverage.
fn is_rules_diagnostics_path(path: &str) -> bool {
    path.starts_with("/v1/sessions/")
        && (path.ends_with("/rules/diagnostics") || path.ends_with("/rules/diagnostics:clear"))
}

/// Functions invocation history and runner log diagnostics.
fn is_functions_diagnostics_path(path: &str) -> bool {
    path.starts_with("/v1/sessions/")
        && (path.ends_with("/functions/history") || path.ends_with("/functions/logs"))
}

fn error(status: u16, message: &str) -> JsonResponse {
    JsonResponse {
        status,
        body: fireemu_adapter_support::api_error::firebase_minimal(status, message),
    }
}

fn ok(body: Value) -> JsonResponse {
    JsonResponse { status: 200, body }
}

/// Whether a presented bearer value is the control token, compared in constant time like the
/// other credentials the daemon holds (debug tokens, download tokens, the runner secret).
#[must_use]
pub fn token_matches(presented: Option<&str>, expected: &str) -> bool {
    fireemu_adapter_support::secret::optional_str_matches(presented, expected)
}

/// What the session owning `project` owns.
fn scope_of(state: &ControlState, project: &str) -> Scope {
    state.tenancy.read().map_or_else(
        |_| Scope::Project(project.to_owned()),
        |t| t.scope_of(project),
    )
}

/// Retained snapshots by session then name.
pub type SnapshotStore =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, Snapshot>>;

/// Sessions by name to project.
pub type SessionMap = std::collections::BTreeMap<String, String>;

/// Whether every book a session is registered in can be written. The only failure these
/// locks have is poisoning, which is permanent, so a probe that passes means the apply
/// that follows cannot fail on a lock. Each is taken and released on its own: a caller
/// runs project hooks between the probe and the apply, and those reach the same registries.
fn probe_session_books(state: &ControlState) -> Option<JsonResponse> {
    let poisoned = if state.sessions.lock().is_err() {
        "the session map"
    } else if state.tenancy.write().is_err() {
        "the tenancy registry"
    } else if state.text_indexes.lock().is_err() {
        "the text index catalog"
    } else if state.snapshots.lock().is_err() {
        "the snapshot store"
    } else {
        return None;
    };
    Some(error(
        500,
        &format!("INTERNAL : {poisoned} is poisoned; the session is unchanged"),
    ))
}

/// Applies `apply` to every book a session is registered in at once, so that a
/// deregistration cannot be observed half done. The locks are taken in the order a
/// creation takes them (the session map, then the tenancy registry, then the text index
/// catalog, then the snapshot store), and both callers hold the exclusive barrier.
fn with_session_books(
    state: &ControlState,
    apply: impl FnOnce(
        &mut SnapshotStore,
        &mut fireemu_core_firestore::text_index::TextIndexCatalog,
        &mut fireemu_core_session::tenancy::Tenancy,
        &mut SessionMap,
    ),
) -> Result<(), String> {
    let mut sessions = state
        .sessions
        .lock()
        .map_err(|_| "the session map is poisoned".to_owned())?;
    let mut tenancy = state
        .tenancy
        .write()
        .map_err(|_| "the tenancy registry is poisoned".to_owned())?;
    let mut catalog = state
        .text_indexes
        .lock()
        .map_err(|_| "the text index catalog is poisoned".to_owned())?;
    let mut snapshots = state
        .snapshots
        .lock()
        .map_err(|_| "the snapshot store is poisoned".to_owned())?;
    apply(&mut snapshots, &mut catalog, &mut tenancy, &mut sessions);
    Ok(())
}

fn clock_json(clock: &VirtualClock, published: Option<LogicalInstant>) -> Value {
    let now = || published.unwrap_or_else(|| clock.now());
    json!({"clock": now().to_rfc3339().unwrap_or_else(|_| now().to_string()), "backwardsSets": clock.backwards_sets(), "running": clock.is_following()})
}

/// Whether `path` belongs to the control API.
#[must_use]
pub fn is_control_path(path: &str) -> bool {
    path.starts_with("/v1/") || path.starts_with("/health/")
}

/// Routes one control request.
#[must_use]
pub fn handle(state: &ControlState, method: &str, path: &str, body: &Value) -> JsonResponse {
    handle_with(state, method, path, &RequestHeaders::default(), body)
}

/// Route a request and settle runner clocks without holding the admission barrier.
pub async fn handle_async(
    state: &ControlState,
    method: &str,
    path: &str,
    headers: &RequestHeaders,
    body: &Value,
) -> JsonResponse {
    let response = handle_with(state, method, path, headers, body);
    if response.status != 200 || method != "POST" {
        return response;
    }
    let path = path.split('?').next().unwrap_or(path);
    if path.ends_with("/clock:preview") {
        return response;
    }
    let Some(functions) = &state.functions else {
        return response;
    };
    if path.ends_with("/clock:runDue") {
        let budget = usize::try_from(body.get("budget").and_then(Value::as_u64).unwrap_or(1000))
            .unwrap_or(1000);
        return match functions.run_due(budget).await {
            Ok(status) => ok(status),
            Err(error_message) => error(503, &error_message),
        };
    }
    let restoring = path.contains("/snapshots/") && path.ends_with(":restore");
    if restoring
        && path.starts_with("/v1/sessions/default/snapshots/")
        && body.get("waitForFunctions").and_then(Value::as_bool) == Some(true)
    {
        if let Err(cause) = functions.await_restored_runners().await {
            return error(503, &format!("FUNCTIONS_NOT_READY : {cause}"));
        }
    }
    if path.contains("/clock:") || restoring {
        if let Err(error_message) = functions.sync_clock().await {
            return error(503, &format!("CLOCK_NOT_SETTLED : {error_message}"));
        }
    }
    response
}

/// Routes one control request with its headers: browser requests from non-loopback origins
/// are refused (the control API mutates runtime state).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn handle_with(
    state: &ControlState,
    method: &str,
    path: &str,
    headers: &RequestHeaders,
    body: &Value,
) -> JsonResponse {
    if let Some(refusal) = browser_guard(state, method, path, headers) {
        return refusal;
    }
    let path = path.split('?').next().unwrap_or(path);
    if let Some(refusal) = remote_config_guard(state, method, path, headers) {
        return refusal;
    }
    if let Some(refusal) = diagnostics_guard(state, path, headers) {
        return refusal;
    }
    match (method, path) {
        ("GET", "/health/live" | "/health/ready") => ok(json!({"status": "ok"})),
        ("GET", "/v1/capabilities") => ok(state.capabilities.value()),
        ("GET", "/v1/limits") => ok(json!({
            "catalogs": fireemu_core_limits::catalogs::ALL_CATALOGS.iter().map(|c| json!({
                "id": c.meta.id,
                "product": c.meta.product,
                "edition": c.meta.edition,
                "officialLastUpdatedUtc": c.meta.official_last_updated_utc,
                "limits": c.limits.iter().map(|l| json!({
                    "id": l.id,
                    "boundary": format!("{:?}", l.boundary),
                    "unit": format!("{:?}", l.unit),
                    "maximum": match l.maximum {
                        fireemu_core_limits::model::LimitMaximum::Fixed(v) => json!(v),
                        fireemu_core_limits::model::LimitMaximum::PlanDependent { billing_disabled, billing_enabled } => json!({"billingDisabled": billing_disabled, "billingEnabled": billing_enabled}),
                        fireemu_core_limits::model::LimitMaximum::NotApplicable => Value::Null,
                    },
                    "precision": format!("{:?}", l.precision),
                    "implemented": format!("{:?}", l.implemented),
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>()
        })),
        ("GET", "/v1/sessions") => {
            let Ok(sessions) = state.sessions.lock() else {
                return error(500, "INTERNAL");
            };
            let tenancy = state.tenancy.read().ok();
            ok(json!({"sessions": sessions.iter().map(|(name, project)| {
                let buckets = tenancy.as_ref().map(|t| t.declared_buckets(project)).unwrap_or_default();
                json!({"name": name, "project": project, "buckets": buckets})
            }).collect::<Vec<_>>()}))
        }
        ("POST", "/v1/sessions") => create_session(state, body),
        (m, p) if p.starts_with("/v1/sessions/") && p.ends_with(APP_CHECK_OBSERVATIONS_SUFFIX) => {
            app_check_observations(state, m, p, headers)
        }
        (m, p) if p.starts_with("/v1/sessions/") => session_route(state, m, p, body),
        // The Pub/Sub REST shape (`projects/{p}/topics/{t}:publish`), for clients that speak it.
        ("POST", p) if p.starts_with("/v1/projects/") && p.ends_with(":publish") => {
            let _admitted = state.barrier.as_ref().map(|b| b.admit());
            match p["/v1/projects/".len()..]
                .strip_suffix(":publish")
                .and_then(|r| r.split_once("/topics/"))
            {
                Some((project, topic)) if !topic.is_empty() && !topic.contains('/') => {
                    match &state.functions {
                        Some(f) if f.project() != project => error(
                            404,
                            &format!("NOT_FOUND : this runtime serves project {}", f.project()),
                        ),
                        _ => publish_route(state, topic, body),
                    }
                }
                _ => error(404, "NOT_FOUND"),
            }
        }
        ("POST", "/v1/firestore/listen:expire") => expire_listen_streams(state),
        (m, MISSING_INDEXES_PATH) => missing_indexes_route(state, m, None),
        ("GET" | "PUT" | "DELETE", "/v1/storage/rules") => {
            let _admitted = state.barrier.as_ref().map(|b| b.admit());
            storage_rules_route(&state.storage_rules, method, body)
        }
        ("GET", "/v1/rules") => match state.rules.snapshot() {
            Ok(r) => ok(json!({"loaded": r.is_loaded(), "source": r.source})),
            Err(_) => error(500, "INTERNAL"),
        },
        ("PUT", "/v1/rules") => {
            // Admitted like a data request: a snapshot or reset never straddles it.
            let _admitted = state.barrier.as_ref().map(|b| b.admit());
            let Some(source) = body.get("source").and_then(Value::as_str) else {
                return error(
                    400,
                    "INVALID_ARGUMENT : body.source (rules text) is required",
                );
            };
            match LoadedRules::from_source(source) {
                Ok(loaded) => match state.rules.replace_loaded(loaded) {
                    Ok(_) => {
                        state
                            .runtime_database_rules
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .retain(|key, _| !key.ends_with("/databases/(default)"));
                        ok(json!({"loaded": true}))
                    }
                    Err(_) => error(500, "INTERNAL"),
                },
                Err(e) => error(400, &format!("INVALID_ARGUMENT : rules do not parse: {e}")),
            }
        }
        ("DELETE", "/v1/rules") => {
            let _admitted = state.barrier.as_ref().map(|b| b.admit());
            match state.rules.clear() {
                Ok(_) => {
                    state
                        .runtime_database_rules
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .retain(|key, _| !key.ends_with("/databases/(default)"));
                    ok(json!({"loaded": false}))
                }
                Err(_) => error(500, "INTERNAL"),
            }
        }
        _ => error(404, "NOT_FOUND"),
    }
}

/// `POST /v1/sessions/{session}/firestore/ttl:sweep`: runs one expiry sweep at once.
///
/// The sweep otherwise runs when the virtual clock passes the configured interval, which is
/// how production's deletion delay is reproduced. A test or a campaign that wants to observe
/// the post-expiry state without advancing a whole day drives this route instead; it deletes
/// only what has already expired, so it can never delete a document production would keep.
/// It sweeps only the session's own project.
fn ttl_sweep_route(state: &ControlState, method: &str, project: &str) -> JsonResponse {
    if method != "POST" {
        return error(
            400,
            "INVALID_ARGUMENT : a time-to-live sweep is started with POST",
        );
    }
    let Some(hooks) = &state.project_hooks else {
        return error(
            400,
            "FAILED_PRECONDITION : this daemon serves no Firestore backend",
        );
    };
    let Ok(now) = state.clock.lock().map(|clock| clock.now()) else {
        return error(500, "INTERNAL");
    };
    let deleted = hooks.sweep_expired_documents_now(&scope_of(state, project), now);
    JsonResponse {
        status: 200,
        body: json!({ "deletedDocumentCount": deleted }),
    }
}

fn expr_value_to_json(v: &fireemu_core_rules::coverage::ExprValue) -> Value {
    use fireemu_core_rules::coverage::ExprValue;
    match v {
        ExprValue::Null => json!({"kind": "null"}),
        ExprValue::Bool(b) => json!({"kind": "bool", "bool": b}),
        ExprValue::Int(i) => json!({"kind": "int", "int": i.to_string()}),
        ExprValue::Float(f) => json!({"kind": "float", "float": f}),
        ExprValue::String(s) => json!({"kind": "string", "string": s}),
        ExprValue::TruncatedString(s) => {
            json!({"kind": "string", "string": s, "truncated": true})
        }
        ExprValue::Composite(t) => json!({"kind": "composite", "type": t}),
        ExprValue::Undefined(cause) => json!({
            "kind": "undefined",
            "cause": {
                "line": cause.span.line,
                "column": cause.span.column,
                "currentOffset": cause.span.offset,
                "endOffset": cause.end,
                "message": cause.message,
            },
        }),
        ExprValue::TruncatedUndefined(cause) => json!({
            "kind": "undefined",
            "cause": {
                "line": cause.span.line,
                "column": cause.span.column,
                "currentOffset": cause.span.offset,
                "endOffset": cause.end,
                "message": cause.message,
            },
            "truncated": true,
        }),
    }
}

fn trace_expressions_to_json(
    expressions: &[fireemu_core_rules::coverage::CoverageTraceEntry],
) -> Vec<Value> {
    expressions
        .iter()
        .map(|e| {
            let mut expression = json!({
                "line": e.span.line,
                "column": e.span.column,
                "currentOffset": e.span.offset,
                "endOffset": e.end,
                "values": e.values.iter().map(|(v, count)| json!({
                    "value": expr_value_to_json(v),
                    "count": count,
                })).collect::<Vec<_>>(),
            });
            if e.omitted > 0 {
                expression["valuesOmitted"] = json!(e.omitted);
                expression["valuesCountMayBeLower"] = json!(true);
            }
            expression
        })
        .collect()
}

/// `POST /v1/sessions/{s}/rules/replay`: side-effect-free Firestore document `get` Security
/// Rules replay for comparing decisions across identities.
fn rules_replay_route(
    state: &ControlState,
    method: &str,
    is_default: bool,
    project: &str,
    body: &Value,
) -> JsonResponse {
    if method != "POST" {
        return error(400, "INVALID_ARGUMENT : Security Rules replay uses POST");
    }
    if !is_default {
        return error(
            400,
            "FAILED_PRECONDITION : the ruleset belongs to the default session; use /v1/sessions/default/rules/replay",
        );
    }
    let Some(hook) = state.rules_replay.as_ref() else {
        return error(
            409,
            "FAILED_PRECONDITION : Security Rules replay is unavailable when Firestore is not running",
        );
    };
    if !body.is_object() {
        return error(400, "INVALID_ARGUMENT : body must be a JSON object");
    }
    let parsed = body;
    let service = match parsed.get("service") {
        None | Some(Value::Null) => "firestore",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return error(400, "INVALID_ARGUMENT : service must be a string"),
    };
    if service != "firestore" {
        return error(
            400,
            "INVALID_ARGUMENT : only Firestore Security Rules replay is supported",
        );
    }
    let replay_method = match parsed.get("method") {
        None | Some(Value::Null) => "get",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return error(400, "INVALID_ARGUMENT : method must be a string"),
    };
    if !replay_method.eq_ignore_ascii_case("get") {
        return error(
            400,
            "INVALID_ARGUMENT : only read-only document get replay is supported",
        );
    }
    let database = match parsed.get("database") {
        None | Some(Value::Null) => fireemu_core_types::ids::DatabaseId::DEFAULT.to_owned(),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                fireemu_core_types::ids::DatabaseId::DEFAULT.to_owned()
            } else {
                trimmed.to_owned()
            }
        }
        Some(_) => return error(400, "INVALID_ARGUMENT : database must be a string"),
    };
    let path = match parsed.get("path") {
        Some(Value::String(s)) if !s.is_empty() => s.as_str(),
        _ => return error(400, "INVALID_ARGUMENT : path is required"),
    };
    let uid = match parsed.get("uid") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => (!s.is_empty()).then(|| s.clone()),
        Some(_) => return error(400, "INVALID_ARGUMENT : uid must be a string or null"),
    };
    let request = RulesReplayRequest {
        project: project.to_owned(),
        database,
        path: path.to_owned(),
        uid,
    };
    match hook.replay_document_get(&request) {
        Ok(outcome) => ok(json!({
            "service": "firestore",
            "database": outcome.database,
            "method": "get",
            "path": outcome.path,
            "uid": outcome.uid,
            "email": outcome.email,
            "allowed": outcome.allowed,
            "reason": outcome.reason,
            "evaluatedLine": outcome.evaluated_line,
            "generation": outcome.generation,
            "source": outcome.source,
            "expressions": trace_expressions_to_json(&outcome.expressions),
        })),
        Err(RulesReplayError::InvalidArgument(msg)) => {
            error(400, &format!("INVALID_ARGUMENT : {msg}"))
        }
        Err(RulesReplayError::UserNotFound(msg)) => error(404, &format!("NOT_FOUND : {msg}")),
        Err(RulesReplayError::RulesNotLoaded(msg)) => {
            error(409, &format!("FAILED_PRECONDITION : {msg}"))
        }
        Err(RulesReplayError::Internal(msg)) => error(500, &format!("INTERNAL : {msg}")),
    }
}

/// `GET /v1/sessions/{s}/rules/requests`: the last requests Security Rules decided, newest
/// first, each with what every expression evaluated to while it was being decided
/// (`RULES-PARITY-04`).
///
/// This is fireemu's own route rather than an official one, and it carries the guard every
/// privileged control route carries: a page needs the control token for it on every method,
/// like the resource report. The ruleset and its diagnostics are shared by the whole daemon,
/// so only the default session that owns them serves the trace; another session is refused
/// rather than shown the decisions of every project. What it publishes is the same class of information the
/// official emulator prints in a denial message and serves from `:ruleCoverage`: positions,
/// counts and evaluated values. It never carries a token, a signature or a claim other than
/// the subject the rule saw as `request.auth.uid`.
///
/// `limit` caps the number of requests returned (default and maximum
/// [`fireemu_core_rules::coverage::REQUEST_TRACE_CAPACITY`]).
#[allow(clippy::too_many_lines)]
fn rules_requests_route(state: &ControlState, method: &str, is_default: bool) -> JsonResponse {
    use fireemu_core_rules::coverage::{ExprValue, REQUEST_TRACE_CAPACITY};

    if method != "GET" {
        return error(400, "INVALID_ARGUMENT : the request trace is read with GET");
    }
    if !is_default {
        return error(
            400,
            "FAILED_PRECONDITION : the ruleset and its request trace belong to the default session; use /v1/sessions/default/rules/requests",
        );
    }
    let Ok(rules) = state.rules.snapshot() else {
        return error(500, "INTERNAL");
    };
    let Ok(mut diagnostics) = rules.diagnostics.lock() else {
        return error(500, "INTERNAL");
    };
    diagnostics.enable_request_traces();
    let value = |v: &ExprValue| match v {
        ExprValue::Null => json!({"kind": "null"}),
        ExprValue::Bool(b) => json!({"kind": "bool", "bool": b}),
        ExprValue::Int(i) => json!({"kind": "int", "int": i.to_string()}),
        ExprValue::Float(f) => json!({"kind": "float", "float": f}),
        ExprValue::String(s) => json!({"kind": "string", "string": s}),
        ExprValue::TruncatedString(s) => {
            json!({"kind": "string", "string": s, "truncated": true})
        }
        ExprValue::Composite(t) => json!({"kind": "composite", "type": t}),
        ExprValue::Undefined(cause) => json!({
            "kind": "undefined",
            "cause": {
                "line": cause.span.line,
                "column": cause.span.column,
                "currentOffset": cause.span.offset,
                "endOffset": cause.end,
                "message": cause.message,
            },
        }),
        ExprValue::TruncatedUndefined(cause) => json!({
            "kind": "undefined",
            "cause": {
                "line": cause.span.line,
                "column": cause.span.column,
                "currentOffset": cause.span.offset,
                "endOffset": cause.end,
                "message": cause.message,
            },
            "truncated": true,
        }),
    };
    let format_trace = |service: &str,
                        database: Option<&str>,
                        trace: &fireemu_core_rules::coverage::RequestTrace,
                        recorded_at_ms: u64| {
        let recorded_at = fireemu_core_types::time::LogicalInstant::from_nanos(
            i128::from(recorded_at_ms) * 1_000_000,
        )
        .to_rfc3339()
        .map(|s| {
            s.strip_suffix("000000Z")
                .map_or_else(|| s.clone(), |prefix| format!("{prefix}Z"))
        })
        .unwrap_or_default();
        let mut entry = json!({
            "sequence": trace.sequence,
            "service": service,
            "recordedAt": recorded_at,
            "method": trace.method,
            "path": trace.path,
            "allowed": trace.allowed,
            "reason": trace.reason,
            "uid": trace.uid,
            "expressions": trace.expressions.iter().map(|e| {
                let mut expression = json!({
                    "line": e.span.line,
                    "column": e.span.column,
                    "currentOffset": e.span.offset,
                    "endOffset": e.end,
                    "values": e.values.iter().map(|(v, count)| json!({
                        "value": value(v),
                        "count": count,
                    })).collect::<Vec<_>>(),
                });
                if e.omitted > 0 {
                    expression["valuesOmitted"] = json!(e.omitted);
                    expression["valuesCountMayBeLower"] = json!(true);
                }
                expression
            }).collect::<Vec<_>>(),
        });
        if let Some(project) = &trace.project {
            entry["project"] = json!(project);
        }
        if let Some(database) = database {
            entry["database"] = json!(database);
        }
        entry
    };
    let default_database = fireemu_core_types::ids::DatabaseId::DEFAULT;
    let mut ordered: Vec<(u64, Value)> = diagnostics
        .requests_with_meta()
        .into_iter()
        .take(REQUEST_TRACE_CAPACITY)
        .map(|(trace, order, recorded_at_ms)| {
            let db = trace.database.as_deref().unwrap_or(default_database);
            (
                order,
                format_trace("firestore", Some(db), trace, recorded_at_ms),
            )
        })
        .collect();
    let mut databases = vec![json!({
        "database": default_database,
        "loaded": rules.is_loaded(),
        "source": rules.source,
        "generation": rules.generation().to_string(),
    })];
    let mut named_slots: std::collections::BTreeMap<String, Arc<RulesetSlot>> =
        state.database_rules.clone();
    if let Ok(runtime_slots) = state.runtime_database_rules.read() {
        for (database, slot) in runtime_slots.iter() {
            named_slots
                .entry(database.clone())
                .or_insert_with(|| Arc::clone(slot));
        }
    }
    for (database, slot) in &named_slots {
        if database == default_database {
            continue;
        }
        if let Ok(named_rules) = slot.snapshot() {
            databases.push(json!({
                "database": database,
                "loaded": named_rules.is_loaded(),
                "source": named_rules.source,
                "generation": named_rules.generation().to_string(),
            }));
            if let Ok(mut named_diag) = named_rules.diagnostics.lock() {
                named_diag.enable_request_traces();
                for (trace, order, recorded_at_ms) in named_diag
                    .requests_with_meta()
                    .into_iter()
                    .take(REQUEST_TRACE_CAPACITY)
                {
                    let db = trace.database.as_deref().unwrap_or(database.as_str());
                    ordered.push((
                        order,
                        format_trace("firestore", Some(db), trace, recorded_at_ms),
                    ));
                }
            }
        }
    }
    let mut storage_loaded = false;
    let mut storage_source: Option<String> = None;
    state.storage_rules.set_request_traces(true);
    for slot in state.storage_rules.all_slots() {
        if let Ok(sr) = slot.snapshot() {
            if sr.is_loaded() {
                storage_loaded = true;
                if storage_source.is_none() {
                    storage_source.clone_from(&sr.source);
                }
            }
            if let Ok(mut sdiag) = sr.diagnostics.lock() {
                sdiag.enable_request_traces();
                for (trace, order, recorded_at_ms) in sdiag
                    .requests_with_meta()
                    .into_iter()
                    .take(REQUEST_TRACE_CAPACITY)
                {
                    ordered.push((order, format_trace("storage", None, trace, recorded_at_ms)));
                }
            }
        }
    }
    ordered.sort_by_key(|a| std::cmp::Reverse(a.0));
    ordered.truncate(REQUEST_TRACE_CAPACITY);
    let requests: Vec<Value> = ordered.into_iter().map(|(_, entry)| entry).collect();
    ok(json!({
        "capacity": REQUEST_TRACE_CAPACITY,
        "loaded": rules.is_loaded(),
        "source": rules.source,
        "databases": databases,
        "storageLoaded": storage_loaded,
        "storageSource": storage_source,
        "generation": rules.generation().to_string(),
        "requests": requests,
    }))
}

/// Completion-linearized collection intervals; this does not export or reload rules.
fn rules_diagnostics_route(
    state: &ControlState,
    method: &str,
    is_default: bool,
    clear: bool,
    body: &Value,
) -> JsonResponse {
    use fireemu_core_rules::runtime::RulesDiagnosticsError;
    if method != if clear { "POST" } else { "GET" } {
        return error(
            400,
            "INVALID_ARGUMENT : diagnostic inspection uses GET and explicit clear uses POST",
        );
    }
    if !is_default {
        return error(
            400,
            "FAILED_PRECONDITION : Firestore rule diagnostics belong to the default session",
        );
    }
    let result = if clear {
        let decimal = |key: &str| {
            body[key]
                .as_str()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
        };
        let (Some(generation), Some(interval)) =
            (decimal("expectedGeneration"), decimal("expectedInterval"))
        else {
            return error(400, "INVALID_ARGUMENT : expectedGeneration and expectedInterval must be decimal u64 strings");
        };
        state.rules.clear_diagnostics(generation, interval)
    } else {
        state.rules.diagnostics_snapshot()
    };
    match result {
        Ok(snapshot) => ok(json!({
            "service": "firestore", "loaded": snapshot.loaded,
            "generation": snapshot.generation.to_string(), "interval": snapshot.interval_epoch.to_string(),
            "expressionCount": snapshot.expression_count, "distinctValueCount": snapshot.distinct_value_count,
            "observationCount": snapshot.observation_count, "estimatedCoverageBytes": snapshot.estimated_coverage_bytes,
            "requestTraceCount": snapshot.request_trace_count, "requestTraceCapacity": snapshot.request_trace_capacity,
        })),
        Err(e) => {
            let status = match e {
                RulesDiagnosticsError::StaleGeneration { .. }
                | RulesDiagnosticsError::StaleInterval { .. }
                | RulesDiagnosticsError::IntervalExhausted => 409,
                RulesDiagnosticsError::SlotPoisoned
                | RulesDiagnosticsError::DiagnosticsPoisoned => 500,
            };
            error(
                status,
                &format!(
                    "{} : {e}",
                    if status == 409 {
                        "FAILED_PRECONDITION"
                    } else {
                        "INTERNAL"
                    }
                ),
            )
        }
    }
}

/// GET / PUT / DELETE on the Storage rules registry.
fn storage_rules_route(
    registry: &crate::storage::StorageRulesRegistry,
    method: &str,
    body: &Value,
) -> JsonResponse {
    match method {
        "GET" => match registry.global_snapshot() {
            Ok(Some(rules)) => {
                ok(json!({"loaded": rules.is_loaded(), "source": rules.source, "targeted": false}))
            }
            Ok(None) => ok(json!({"loaded": true, "source": Value::Null, "targeted": true})),
            Err(_) => error(500, "INTERNAL"),
        },
        "PUT" => {
            let Some(source) = body.get("source").and_then(Value::as_str) else {
                return error(
                    400,
                    "INVALID_ARGUMENT : body.source (rules text) is required",
                );
            };
            match registry.replace_source(source) {
                Ok(()) => ok(json!({"loaded": true})),
                Err(crate::storage::StorageRulesSourceError::Invalid(reason)) => error(
                    400,
                    &format!("INVALID_ARGUMENT : rules do not parse: {reason}"),
                ),
                Err(crate::storage::StorageRulesSourceError::Internal(_)) => error(500, "INTERNAL"),
            }
        }
        _ => match registry.clear() {
            Ok(()) => ok(json!({"loaded": false})),
            Err(_) => error(500, "INTERNAL"),
        },
    }
}

/// `POST /v1/sessions {"name"?, "project"}`: a session isolated by project. The name
/// defaults to the project; `demo-` projects only when `requireDemoPrefix` is set.
#[allow(clippy::too_many_lines)]
fn create_session(state: &ControlState, body: &Value) -> JsonResponse {
    let Some(project) = body.get("project").and_then(Value::as_str) else {
        return error(400, "INVALID_ARGUMENT : project is required");
    };
    let valid_id = |s: &str| {
        (1..=63).contains(&s.len())
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !s.starts_with('-')
    };
    if !valid_id(project) {
        return error(
            400,
            "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)",
        );
    }
    if state.require_demo_prefix && !project.starts_with("demo-") {
        return error(
            400,
            "INVALID_ARGUMENT : projects must start with demo- (projects.requireDemoPrefix)",
        );
    }
    let name = body.get("name").and_then(Value::as_str).unwrap_or(project);
    if !valid_id(name) {
        return error(
            400,
            "INVALID_ARGUMENT : name must be lowercase letters, digits and dashes (1..=63)",
        );
    }
    // A first look without the barrier: a name or project that is already taken is
    // refused without disturbing the requests in flight (taking the barrier exclusively
    // publishes a new epoch, ADR-011). The authoritative check runs under it below.
    match state.sessions.lock() {
        Ok(sessions) => {
            if let Some(taken) = conflicting_session(&sessions, name, project) {
                return taken;
            }
        }
        Err(_) => return error(500, "INTERNAL : the session map is poisoned"),
    }
    let mut buckets = Vec::new();
    for (i, b) in body
        .get("buckets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(bucket) = b.as_str() else {
            return error(
                400,
                &format!("INVALID_ARGUMENT : buckets[{i}] must be a string"),
            );
        };
        if let Err(e) = fireemu_core_storage::name::BucketName::try_new(bucket) {
            return error(400, &format!("INVALID_ARGUMENT : buckets[{i}]: {e}"));
        }
        buckets.push(bucket.to_owned());
    }
    let mut api_keys = Vec::new();
    for (i, k) in body
        .get("apiKeys")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(key) = k.as_str().filter(|k| {
            (1..=128).contains(&k.len())
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        }) else {
            return error(
                400,
                &format!("INVALID_ARGUMENT : apiKeys[{i}] must be 1..=128 of [A-Za-z0-9._-]"),
            );
        };
        api_keys.push(key.to_owned());
    }
    // Exclusive while the session comes into being: no request observes the tenancy, the
    // Auth store, the fault state and the session map in a half-registered state, and
    // whatever the default session had stored under this project is wiped so the new
    // session starts empty rather than inheriting it. The barrier is taken before the
    // session map, in the same order a reset and a deletion take them.
    let _exclusive = state.barrier.as_ref().map(|b| b.exclusive());
    let Ok(mut sessions) = state.sessions.lock() else {
        return error(500, "INTERNAL : the session map is poisoned");
    };
    if let Some(taken) = conflicting_session(&sessions, name, project) {
        return taken;
    }
    {
        let Ok(mut tenancy) = state.tenancy.write() else {
            return error(500, "INTERNAL : the tenancy registry is poisoned");
        };
        if let Err(e) = tenancy.register(project, &buckets, &api_keys) {
            return error(409, &format!("ALREADY_EXISTS : {e}"));
        }
    }
    if let Some(hooks) = &state.project_hooks {
        if let Err(e) = hooks.create(project) {
            if let Ok(mut tenancy) = state.tenancy.write() {
                tenancy.unregister(project);
            }
            return error(500, &format!("INTERNAL : {e}"));
        }
        // Wiping what the default session held under the project is part of the creation:
        // a store that refuses it takes the whole creation back.
        if let Err(e) = hooks.reset_scope(&Scope::Project(project.to_owned())) {
            let undone = hooks.remove(project).is_ok();
            if let Ok(mut tenancy) = state.tenancy.write() {
                tenancy.unregister(project);
            }
            let tail = if undone {
                "; nothing was registered"
            } else {
                "; the project's Auth store could not be dropped either"
            };
            return error(
                500,
                &format!("INTERNAL : creating session {name:?}: {e}{tail}"),
            );
        }
    }
    if let Ok(mut catalog) = state.text_indexes.lock() {
        catalog.retain_others(|p| p == project);
    }
    if let Some(faults) = &state.faults {
        faults.register(project);
    }
    sessions.insert(name.to_owned(), project.to_owned());
    ok(json!({"name": name, "project": project, "buckets": buckets, "created": true}))
}

/// The refusal for a session name or project that is already taken, if either is.
fn conflicting_session(
    sessions: &std::collections::BTreeMap<String, String>,
    name: &str,
    project: &str,
) -> Option<JsonResponse> {
    if sessions.contains_key(name) {
        return Some(error(409, &format!("ALREADY_EXISTS : session {name:?}")));
    }
    if sessions.values().any(|p| p == project) {
        return Some(error(
            409,
            &format!("ALREADY_EXISTS : project {project:?} already has a session"),
        ));
    }
    None
}

/// `GET /v1/sessions/{session}/appCheck/observations` (specification section 15).
///
/// Every method needs the control token, whether or not an `Origin` is present, because the
/// body carries the stable failure reasons that public responses deliberately collapse. App
/// IDs come from the observations, which already aggregate an unverified identity into the
/// bounded `unknown` bucket, so no caller-supplied text becomes a counter label.
///
/// The registry keeps one ring and one set of counters per project, and this route reads the
/// session's project alone: another project's traffic can neither be read here nor push this
/// project's recent observations out of the window. The counters count every observation
/// recorded since the project was last reset, including the ones the ring has since dropped.
fn app_check_observations(
    state: &ControlState,
    method: &str,
    path: &str,
    headers: &RequestHeaders,
) -> JsonResponse {
    let presented = headers
        .authorization
        .as_deref()
        .and_then(|a| a.strip_prefix("Bearer "))
        .map(str::trim);
    if !token_matches(presented, &state.control_token) {
        return error(
            403,
            "CONTROL_TOKEN_REQUIRED : App Check observations carry privileged failure reasons and need Authorization: Bearer <control token> on every method",
        );
    }
    let session = path["/v1/sessions/".len()..]
        .strip_suffix(APP_CHECK_OBSERVATIONS_SUFFIX)
        .unwrap_or_default();
    if session.is_empty() || session.contains('/') {
        return error(404, "NOT_FOUND");
    }
    let project = match state.sessions.lock() {
        Ok(sessions) => sessions.get(session).cloned(),
        Err(_) => return error(500, "INTERNAL"),
    };
    let Some(project) = project else {
        return error(
            404,
            &format!("NOT_FOUND : no session {session:?} (POST /v1/sessions creates one)"),
        );
    };
    if method != "GET" {
        return error(405, "METHOD_NOT_ALLOWED : this route is read-only");
    }
    let Some(gate) = &state.app_check else {
        return error(
            404,
            "NOT_FOUND : App Check is not enabled in this runtime (appCheck.enabled)",
        );
    };
    let Ok(registry) = gate.registry().read() else {
        return error(500, "INTERNAL");
    };
    // The session's own project ring and its own counters: a project is never served another
    // project's observations, and no filter here is what makes that true.
    let observations = registry.observations(&project);
    let counters = registry.observation_counters(&project);
    ok(json!({
        "session": session,
        "project": project,
        "policyGeneration": registry.policy_generation(&project),
        "counters": counters.into_iter().map(|(key, count)| json!({
            "service": key.service,
            "appId": key.app_id,
            "function": key.function,
            "category": key.category.as_str(),
            "outcome": key.outcome(),
            "count": count,
        })).collect::<Vec<_>>(),
        "observations": observations.iter().map(|o| json!({
            "service": o.service,
            "transport": o.transport,
            "operation": o.operation,
            "mode": o.mode.as_config_str(),
            "category": o.category.as_str(),
            "reason": o.privileged_reason(),
            "appId": o.app_id,
            "at": o.at.to_rfc3339().unwrap_or_default(),
            "policyGeneration": o.policy_generation,
            "admitted": o.admitted,
        })).collect::<Vec<_>>(),
    }))
}

#[allow(clippy::too_many_lines)]
fn session_route(state: &ControlState, method: &str, path: &str, body: &Value) -> JsonResponse {
    let rest = &path["/v1/sessions/".len()..];
    let (session, action) = rest.split_once('/').map_or((rest, ""), |(s, a)| (s, a));
    if session.is_empty() {
        return error(404, "NOT_FOUND");
    }
    let project = match state.sessions.lock() {
        Ok(sessions) => sessions.get(session).cloned(),
        Err(_) => return error(500, "INTERNAL"),
    };
    let Some(project) = project else {
        return error(
            404,
            &format!("NOT_FOUND : no session {session:?} (POST /v1/sessions creates one)"),
        );
    };
    let is_default = project == state.default_project;
    if (method, action) == ("DELETE", "") {
        if is_default {
            return error(
                400,
                "INVALID_ARGUMENT : the default session cannot be deleted; reset it",
            );
        }
        return delete_session(state, session, &project);
    }
    if (method, action) == ("POST", "reset") {
        return reset_session(state, session, &project, is_default);
    }
    if let Some(rest) = action.strip_prefix("snapshots") {
        return snapshot_route(state, session, &project, method, rest, body);
    }
    if action == "faultPlan" {
        return fault_plan_route(state, session, &project, method, body);
    }
    if action == "rules/diagnostics" || action == "rules/diagnostics:clear" {
        return rules_diagnostics_route(
            state,
            method,
            is_default,
            action.ends_with(":clear"),
            body,
        );
    }
    if action == "rules/requests" {
        return rules_requests_route(state, method, is_default);
    }
    if action == "firestore/missingIndexes" {
        return missing_indexes_route(state, method, Some(&project));
    }
    if action == "firestore/ttl:sweep" {
        return ttl_sweep_route(state, method, &project);
    }
    if let Some(rest) = action.strip_prefix("firestore/text-indexes") {
        return text_index_route(state, session, &project, method, rest, body);
    }
    if action == "clock:preview" {
        return preview_clock_route(state, method, body);
    }
    if action.starts_with("clock:") {
        // Moving the shared clock and compacting every Firestore database is one admission
        // transition. No read, write or listener can enter after the new time is visible but
        // before all retention floors have advanced. It starts no new epoch: a request that began
        // before the move (a writer waiting for a lock) keeps its credentials and intent.
        let (response, now) = {
            let _exclusive = state.barrier.as_ref().map(|barrier| barrier.pause());
            let response = clock_route(state, session, method, action, body);
            let now = if response.status == 200 {
                let now = state.clock.lock().ok().map(|clock| clock.now());
                if let (Some(hooks), Some(now)) = (&state.project_hooks, now) {
                    hooks.clock_advanced(now);
                }
                if let Some(functions) = &state.functions {
                    functions.on_clock_changed();
                }
                now
            } else {
                None
            };
            (response, now)
        };
        // The expiry sweep deletes through the ordinary write path, which takes admission,
        // so it runs after the exclusive transition above has been released.
        if let (Some(hooks), Some(now)) = (&state.project_hooks, now) {
            // The sweep belongs to the session whose clock moved: another session's project
            // keeps the grace period its own clock defines.
            hooks.clock_settled(&scope_of(state, &project), now);
        }
        return response;
    }
    let _admitted = state.barrier.as_ref().map(|b| b.admit());
    if action == "rules/replay" {
        return rules_replay_route(state, method, is_default, &project, body);
    }
    if action == "resources" || action == "resources:assertQuiescent" {
        return resources_route(state, session, &project, method, action, body);
    }
    if !is_default && (action.starts_with("functions") || action.starts_with("pubsub/topics/")) {
        // The functions runtime (and its fault plan) belongs to the default session.
        return error(
            400,
            "FAILED_PRECONDITION : functions and Pub/Sub topics belong to the default session; use /v1/sessions/default/...",
        );
    }
    if action == "functions/remoteConfig:publish" && session != "default" {
        return error(
            400,
            "FAILED_PRECONDITION : Remote Config injection belongs to the default session",
        );
    }
    if let Some(rest) = action.strip_prefix("functions") {
        return functions_route(state, method, rest, body);
    }
    if let Some(rest) = action.strip_prefix("pubsub/topics/") {
        return match (method, rest.strip_suffix(":publish")) {
            ("POST", Some(topic)) if !topic.is_empty() && !topic.contains('/') => {
                publish_route(state, topic, body)
            }
            _ => error(404, "NOT_FOUND"),
        };
    }
    clock_route(state, session, method, action, body)
}

/// `DELETE /v1/sessions/{s}`: wipes the project's state and deregisters the session, or
/// reports which store refused and leaves the session exactly as it was
/// (`SESSION-ATOMIC-03`, `SESSION-ATOMIC-05`).
fn delete_session(state: &ControlState, session: &str, project: &str) -> JsonResponse {
    let _exclusive = state.barrier.as_ref().map(|b| b.exclusive());
    // Validate before anything mutates: every book the deletion writes is probed first.
    // The probes are taken and released one at a time because the project hooks reach the
    // same registries, and holding one across them would deadlock.
    if let Some(refusal) = probe_session_books(state) {
        return refusal;
    }
    // The adapter state goes first: it is the fallible half of the deletion, and it
    // validates its own stores before wiping any of them. Nothing the session is
    // registered in has changed yet, so a refusal leaves the session usable.
    if let Some(hooks) = &state.project_hooks {
        if let Err(e) = hooks.remove(project) {
            return error(
                500,
                &format!("INTERNAL : deleting session {session:?}: {e}; the session is unchanged"),
            );
        }
    }
    if let Some(faults) = &state.faults {
        faults.remove(project);
    }
    let books = with_session_books(state, |snapshots, catalog, tenancy, sessions| {
        snapshots.remove(session);
        catalog.retain_others(|p| p == project);
        tenancy.unregister(project);
        sessions.remove(session);
    });
    if let Err(e) = books {
        return error(
            500,
            &format!("INTERNAL : session {session:?} was wiped but not deregistered: {e}"),
        );
    }
    // The project is gone: what was reported for it goes too, so one created again under the
    // same name starts with an empty list.
    if let Some(hook) = &state.firestore_missing_indexes {
        hook.clear(Some(project));
    }
    ok(json!({"session": session, "project": project, "deleted": true}))
}

/// `POST /v1/sessions/{s}/reset`: wipes what the session owns, or reports which store
/// refused and leaves every store as it was (`SESSION-ATOMIC-03`).
fn reset_session(
    state: &ControlState,
    session: &str,
    project: &str,
    is_default: bool,
) -> JsonResponse {
    // Exclusive across every hook: requests in flight finish first, new ones wait. Taking
    // it publishes the new epoch (ADR-011), so work that started in the previous one is
    // discarded whether or not the wipe below succeeds, which is the conservative side of
    // the invariant.
    let _exclusive = state.barrier.as_ref().map(|b| b.exclusive());
    let scope = scope_of(state, project);
    if let Some(hooks) = &state.project_hooks {
        if let Err(e) = hooks.reset_scope(&scope) {
            return error(
                500,
                &format!("INTERNAL : resetting session {session:?}: {e}; no store was wiped"),
            );
        }
    }
    if is_default {
        // The shared parts (functions) belong to the default session.
        for hook in &state.reset_hooks {
            if let Err(e) = hook() {
                return error(
                    500,
                    &format!("INTERNAL : resetting session {session:?}: {e}"),
                );
            }
        }
        return ok(
            json!({"session": session, "project": project, "reset": true, "scope": "default", "hooks": state.reset_hooks.len()}),
        );
    }
    ok(json!({"session": session, "project": project, "reset": true, "scope": "project"}))
}

/// Refuses keys outside `allowed` (strict validation: nothing is silently ignored).
fn only_keys(value: &Value, what: &str, allowed: &[&str]) -> Result<(), String> {
    let Some(obj) = value.as_object() else {
        return Err(format!("{what} must be an object"));
    };
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{what}.{key} is outside the supported subset"));
        }
    }
    Ok(())
}

/// Parses one entry of the canonical `firestore.text-indexes.json` (`{"index": {...},
/// "xFirebaseTestd": {...}}`, or the bare `index` object) into its project, database and
/// definition. Every level is checked strictly: an unknown or output-only field is refused.
#[allow(clippy::too_many_lines)]
pub fn parse_text_index(
    entry: &Value,
) -> Result<
    (
        String,
        String,
        fireemu_core_firestore::text_index::TextIndexDefinition,
    ),
    String,
> {
    use fireemu_core_firestore::text_index::{
        DefaultTextLanguage, LanguageOverridePolicy, TextIndexDefinition, TextIndexState,
        TextIndexType, TextIndexedField, TextMatchType,
    };
    let (index, local) = match entry.get("index") {
        Some(index) => {
            only_keys(entry, "entry", &["index", "xFirebaseTestd"])?;
            (index, entry.get("xFirebaseTestd"))
        }
        None => (entry, None),
    };
    only_keys(
        index,
        "index",
        &[
            "name",
            "queryScope",
            "apiScope",
            "fields",
            "searchIndexOptions",
            "state",
            "density",
            "multikey",
            "unique",
            "shardCount",
        ],
    )?;
    for key in ["density", "multikey", "unique", "shardCount"] {
        if index.get(key).is_some() {
            return Err(format!(
                "index.{key} is not supported for text indexes (refused rather than ignored)"
            ));
        }
    }
    if index.get("state").is_some() {
        return Err(
            "index.state is output only (xFirebaseTestd.state models a lifecycle state)".to_owned(),
        );
    }
    let name = index
        .get("name")
        .and_then(Value::as_str)
        .ok_or("index.name is required")?;
    // projects/{p}/databases/{d}/collectionGroups/{c}/indexes/{id}
    let parts: Vec<&str> = name.split('/').collect();
    let (project, database, collection, id) = match parts.as_slice() {
        ["projects", p, "databases", d, "collectionGroups", c, "indexes", id] => (*p, *d, *c, *id),
        _ => {
            return Err(
                "index.name must be projects/{p}/databases/{d}/collectionGroups/{c}/indexes/{id}"
                    .to_owned(),
            )
        }
    };
    fireemu_core_types::ids::ProjectId::try_new(project.to_owned())
        .map_err(|e| format!("index.name project: {e}"))?;
    fireemu_core_types::ids::DatabaseId::try_new(database.to_owned())
        .map_err(|e| format!("index.name database: {e}"))?;
    let collection_id = fireemu_core_types::ids::CollectionId::try_new(collection)
        .map_err(|e| format!("collection group: {e}"))?;
    let query_scope = match index.get("queryScope") {
        None => fireemu_core_firestore::index::IndexQueryScope::Collection,
        Some(Value::String(s)) if s == "COLLECTION" => {
            fireemu_core_firestore::index::IndexQueryScope::Collection
        }
        Some(Value::String(s)) if s == "COLLECTION_GROUP" => {
            fireemu_core_firestore::index::IndexQueryScope::CollectionGroup
        }
        Some(other) => return Err(format!("unsupported queryScope {other}")),
    };
    let api_scope = match index.get("apiScope") {
        None => "ANY_API".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => return Err(format!("apiScope must be a string, got {other}")),
    };
    let mut fields = Vec::new();
    for f in index
        .get("fields")
        .and_then(Value::as_array)
        .ok_or("index.fields is required")?
    {
        only_keys(f, "fields[]", &["fieldPath", "searchConfig"])?;
        let path = f
            .get("fieldPath")
            .and_then(Value::as_str)
            .ok_or("fields[].fieldPath is required")?;
        let path = fireemu_core_firestore::field_path::FieldPath::parse(path)
            .map_err(|e| format!("fieldPath {path:?}: {e}"))?;
        let Some(config) = f.get("searchConfig") else {
            return Err(format!(
                "field {}: searchConfig.textSpec is required (only text indexes are defined here)",
                path.canonical()
            ));
        };
        only_keys(config, "fields[].searchConfig", &["textSpec"])?;
        let text = config.get("textSpec").ok_or_else(|| {
            format!(
                "field {}: searchConfig.textSpec is required",
                path.canonical()
            )
        })?;
        only_keys(text, "fields[].searchConfig.textSpec", &["indexSpecs"])?;
        let specs = text
            .get("indexSpecs")
            .and_then(Value::as_array)
            .ok_or("textSpec.indexSpecs is required")?;
        let [spec] = specs.as_slice() else {
            return Err(format!(
                "field {}: exactly one indexSpec is supported",
                path.canonical()
            ));
        };
        only_keys(spec, "indexSpecs[]", &["indexType", "matchType"])?;
        let index_type = match spec.get("indexType") {
            None => TextIndexType::Tokenized,
            Some(Value::String(s)) if s == "TOKENIZED" => TextIndexType::Tokenized,
            Some(other) => return Err(format!("unsupported indexType {other} (TOKENIZED only)")),
        };
        let match_type = match spec.get("matchType") {
            None => TextMatchType::MatchGlobally,
            Some(Value::String(s)) if s == "MATCH_GLOBALLY" => TextMatchType::MatchGlobally,
            Some(other) => {
                return Err(format!(
                    "unsupported matchType {other} (MATCH_GLOBALLY only)"
                ))
            }
        };
        fields.push(TextIndexedField {
            path,
            index_type,
            match_type,
        });
    }
    let options = index.get("searchIndexOptions");
    if let Some(o) = options {
        only_keys(
            o,
            "index.searchIndexOptions",
            &["textLanguage", "textLanguageOverrideFieldPath"],
        )?;
    }
    let language = match options.and_then(|o| o.get("textLanguage")) {
        None => DefaultTextLanguage::Autodetect,
        Some(Value::String(s)) if s.is_empty() || s == "auto" => DefaultTextLanguage::Autodetect,
        Some(Value::String(tag)) => DefaultTextLanguage::Tag(tag.clone()),
        Some(other) => return Err(format!("textLanguage must be a string, got {other}")),
    };
    let language_override = match options.and_then(|o| o.get("textLanguageOverrideFieldPath")) {
        Some(Value::String(p)) if !p.is_empty() => LanguageOverridePolicy::ExplicitField(
            fireemu_core_firestore::field_path::FieldPath::parse(p)
                .map_err(|e| format!("textLanguageOverrideFieldPath: {e}"))?,
        ),
        Some(Value::String(_)) => LanguageOverridePolicy::Disabled,
        Some(_) => return Err("textLanguageOverrideFieldPath must be a string".to_owned()),
        None => match local.and_then(|l| l.get("languageOverride")) {
            // Production defaults omitted textLanguageOverrideFieldPath to "language"
            // (FS-PIPELINE-OBS-20261215).
            None => LanguageOverridePolicy::ImplicitLanguageField,
            Some(Value::String(s)) if s == "implicit" => {
                LanguageOverridePolicy::ImplicitLanguageField
            }
            Some(Value::String(s)) if s == "disabled" => LanguageOverridePolicy::Disabled,
            Some(other) => {
                return Err(format!(
                    "xFirebaseTestd.languageOverride {other} must be implicit or disabled"
                ))
            }
        },
    };
    let mut state = TextIndexState::Ready;
    if let Some(local) = local {
        only_keys(
            local,
            "xFirebaseTestd",
            &["state", "buildPolicy", "languageOverride"],
        )?;
        match local.get("state") {
            None => {}
            Some(Value::String(s)) => {
                state = TextIndexState::parse(s).ok_or_else(|| format!("unknown state {s:?}"))?;
            }
            Some(other) => {
                return Err(format!(
                    "xFirebaseTestd.state must be a string, got {other}"
                ))
            }
        }
        match local.get("buildPolicy") {
            None => {}
            Some(Value::String(p)) if p == "synchronous" || p == "validation-only" => {}
            Some(Value::String(p)) if p == "manual" => {
                if local.get("state").is_none() {
                    state = TextIndexState::Creating;
                }
            }
            Some(other) => {
                return Err(format!(
                    "buildPolicy {other} must be synchronous, manual or validation-only"
                ))
            }
        }
    }
    Ok((
        project.to_owned(),
        database.to_owned(),
        TextIndexDefinition {
            id: id.to_owned(),
            collection_id,
            query_scope,
            api_scope,
            fields,
            language,
            language_override,
            state,
        },
    ))
}

/// A definition as JSON (list / describe output).
fn text_index_json(
    project: &str,
    database: &str,
    d: &fireemu_core_firestore::text_index::TextIndexDefinition,
) -> Value {
    use fireemu_core_firestore::text_index::{DefaultTextLanguage, LanguageOverridePolicy};
    json!({
        "id": d.id,
        "project": project,
        "database": database,
        "name": format!("projects/{project}/databases/{database}/collectionGroups/{}/indexes/{}", d.collection_id.as_str(), d.id),
        "collectionGroup": d.collection_id.as_str(),
        "queryScope": match d.query_scope {
            fireemu_core_firestore::index::IndexQueryScope::Collection => "COLLECTION",
            fireemu_core_firestore::index::IndexQueryScope::CollectionGroup => "COLLECTION_GROUP",
        },
        "apiScope": d.api_scope,
        "fields": d.fields.iter().map(|f| json!({"fieldPath": f.path.canonical(), "indexType": "TOKENIZED", "matchType": "MATCH_GLOBALLY"})).collect::<Vec<_>>(),
        "textLanguage": match &d.language { DefaultTextLanguage::Tag(t) => json!(t), DefaultTextLanguage::Autodetect => json!("auto") },
        "languageOverride": match &d.language_override {
            LanguageOverridePolicy::ExplicitField(p) => json!({"field": p.canonical()}),
            LanguageOverridePolicy::ImplicitLanguageField => json!("implicit"),
            LanguageOverridePolicy::Disabled => json!("disabled"),
            LanguageOverridePolicy::BackendDefaultUnresolved => json!("unresolved"),
        },
        "state": d.state.as_str(),
        "fidelity": "fireemu-lexical-v1",
    })
}

/// `firestore/text-indexes` (`:load` a canonical file body, POST one definition, GET
/// lists), `firestore/text-indexes/{id}` (GET, DELETE; `body.project` / `body.database`
/// select the target scope) and explicit local backfill, failure, and repair actions.
/// A session sees only the databases of the projects it owns. Text indexes are an Enterprise feature.
#[allow(clippy::too_many_lines)]
fn text_index_route(
    state: &ControlState,
    session: &str,
    project: &str,
    method: &str,
    rest: &str,
    body: &Value,
) -> JsonResponse {
    use fireemu_core_firestore::text_index::{TextIndexBuildError, TextIndexCatalog};
    let _admitted = state.barrier.as_ref().map(|barrier| barrier.admit());
    if state.edition != FirestoreEdition::Enterprise {
        return error(
            400,
            "FAILED_PRECONDITION : text indexes need firestore.edition = enterprise",
        );
    }
    let scope = scope_of(state, project);
    let Ok(mut catalog) = state.text_indexes.lock() else {
        return error(500, "INTERNAL");
    };
    let add = |catalog: &mut TextIndexCatalog, entry: &Value| -> Result<Value, String> {
        let (p, d, def) = parse_text_index(entry)?;
        if !scope.owns_project(&p) {
            return Err(format!(
                "index.name names project {p:?}, which this session does not own"
            ));
        }
        let id = def.id.clone();
        let warnings = catalog.add(&p, &d, def).map_err(|e| e.to_string())?;
        Ok(json!({"id": id, "project": p, "database": d, "warnings": warnings}))
    };
    let encode = |catalog: &TextIndexCatalog,
                  p: &str,
                  d: &str,
                  def: &fireemu_core_firestore::text_index::TextIndexDefinition| {
        let mut value = text_index_json(p, d, def);
        if let Some(build) = catalog.build(p, d, &def.id) {
            value["build"] = json!({
                "generation": build.generation,
                "processedDocuments": build.processed,
                "indexedDocuments": build.indexed_documents(),
                "totalDocuments": build.total,
                "failure": build.failure,
            });
        }
        value
    };
    let owned_total = |catalog: &TextIndexCatalog| {
        catalog
            .entries()
            .filter(|(p, _, _)| scope.owns_project(p))
            .count()
    };
    match (method, rest) {
        ("POST", ":load") => {
            let Some(entries) = body.get("indexes").and_then(Value::as_array) else {
                return error(
                    400,
                    "INVALID_ARGUMENT : body.indexes (the canonical file's array) is required",
                );
            };
            // Validated as a whole before any is kept: a bad entry rejects the file.
            let mut trial = catalog.clone();
            let mut loaded = Vec::with_capacity(entries.len());
            for (i, e) in entries.iter().enumerate() {
                match add(&mut trial, e) {
                    Ok(v) => loaded.push(v),
                    Err(m) => return error(400, &format!("INVALID_ARGUMENT : indexes[{i}]: {m}")),
                }
            }
            *catalog = trial;
            ok(json!({"session": session, "loaded": loaded, "total": owned_total(&catalog)}))
        }
        ("POST", "") => match add(&mut catalog, body) {
            Ok(v) => ok(v),
            Err(m) => error(400, &format!("INVALID_ARGUMENT : {m}")),
        },
        ("GET", "") => ok(json!({
            "session": session,
            "indexes": catalog
                .entries()
                .filter(|(p, _, _)| scope.owns_project(p))
                .map(|(p, d, def)| encode(&catalog, p, d, def))
                .collect::<Vec<_>>(),
        })),
        (verb, rest) => {
            let Some(rest) = rest.strip_prefix('/') else {
                return error(404, "NOT_FOUND");
            };
            let (id, action) = rest
                .split_once(':')
                .map_or((rest, None), |(i, a)| (i, Some(a)));
            let wanted = (
                body.get("project").and_then(Value::as_str),
                body.get("database").and_then(Value::as_str),
            );
            let candidates: Vec<(String, String)> = catalog
                .entries()
                .filter(|(p, d, def)| {
                    scope.owns_project(p)
                        && def.id == id
                        && wanted.0.is_none_or(|wanted| wanted == *p)
                        && wanted.1.is_none_or(|wanted| wanted == *d)
                })
                .map(|(p, d, _)| (p.to_owned(), d.to_owned()))
                .collect();
            let target = match candidates.as_slice() {
                [] => return error(404, &format!("NOT_FOUND : no text index {id:?}")),
                [one] => one.clone(),
                _ => return error(409, &format!("ALREADY_EXISTS : text index {id:?} exists in several databases; pass body.project and body.database")),
            };
            let (project, database) = (target.0.as_str(), target.1.as_str());
            match (verb, action) {
                ("GET", None) => match catalog.get(project, database, id) {
                    Some(def) => ok(encode(&catalog, project, database, def)),
                    None => error(404, &format!("NOT_FOUND : no text index {id:?}")),
                },
                ("DELETE", None) => {
                    if catalog.remove(project, database, id) {
                        ok(
                            json!({"id": id, "project": project, "database": database, "deleted": true}),
                        )
                    } else {
                        error(404, &format!("NOT_FOUND : no text index {id:?}"))
                    }
                }
                (
                    "POST",
                    Some(
                        lifecycle @ ("advanceBackfill" | "completeBackfill" | "failBuild"
                        | "repair"),
                    ),
                ) => {
                    let Some(object) = body.as_object() else {
                        return error(400, "INVALID_ARGUMENT : lifecycle body must be an object");
                    };
                    if let Some(key) = object.keys().find(|key| {
                        !(matches!(key.as_str(), "project" | "database" | "generation")
                            || (lifecycle == "advanceBackfill" && key.as_str() == "batchSize")
                            || (lifecycle == "failBuild" && key.as_str() == "reason"))
                    }) {
                        return error(
                            400,
                            &format!("INVALID_ARGUMENT : unknown lifecycle option {key:?}"),
                        );
                    }
                    if ["project", "database"]
                        .iter()
                        .any(|key| body.get(key).is_some_and(|v| !v.is_string()))
                    {
                        return error(
                            400,
                            "INVALID_ARGUMENT : project and database must be strings",
                        );
                    }
                    let generation = match body.get("generation") {
                        None => None,
                        Some(value) => match value.as_u64().filter(|v| *v > 0) {
                            Some(value) => Some(value),
                            None => {
                                return error(
                                    400,
                                    "INVALID_ARGUMENT : generation must be a positive integer",
                                )
                            }
                        },
                    };
                    let batch = match body.get("batchSize") {
                        None => 100,
                        Some(value) => match value.as_u64().filter(|v| (1..=10_000).contains(v)) {
                            Some(value) => usize::try_from(value).unwrap_or(100),
                            None => return error(400, "INVALID_ARGUMENT : batchSize must be an integer between 1 and 10000"),
                        },
                    };
                    let reason = match body.get("reason") {
                        None => None,
                        Some(Value::String(value)) if !value.is_empty() && value.len() <= 1024 => Some(value.as_str()),
                        Some(_) => return error(400, "INVALID_ARGUMENT : reason must be a nonempty string of at most 1024 bytes"),
                    };
                    // Reject stale/state-invalid work before capturing a potentially large source.
                    let Some(definition) = catalog.get(project, database, id).cloned() else {
                        return error(404, "NOT_FOUND");
                    };
                    if generation.is_some_and(|value| {
                        catalog
                            .build(project, database, id)
                            .is_none_or(|b| b.generation != value)
                    }) {
                        return error(409, "ABORTED : text index generation has changed");
                    }
                    if matches!(lifecycle, "advanceBackfill" | "completeBackfill")
                        && definition.state
                            != fireemu_core_firestore::text_index::TextIndexState::Creating
                    {
                        return error(
                            409,
                            "FAILED_PRECONDITION : only CREATING indexes can backfill",
                        );
                    }
                    let observed_generation = catalog
                        .build(project, database, id)
                        .map(|build| build.generation);
                    // Database reads precede catalog acquisition everywhere. Drop the catalog
                    // while capturing source and reject a concurrent replacement on re-entry.
                    drop(catalog);
                    let documents = if matches!(lifecycle, "advanceBackfill" | "completeBackfill") {
                        let Some(hooks) = &state.project_hooks else {
                            return error(
                                501,
                                "UNIMPLEMENTED : a Firestore document source is not attached",
                            );
                        };
                        match hooks.text_index_group_documents(
                            project,
                            database,
                            &definition.collection_id,
                        ) {
                            Ok(documents) => documents,
                            Err(message) => return error(500, &format!("INTERNAL : {message}")),
                        }
                    } else {
                        Vec::new()
                    };
                    catalog = match state.text_indexes.lock() {
                        Ok(catalog) => catalog,
                        Err(_) => return error(500, "INTERNAL : text catalog is poisoned"),
                    };
                    if catalog.get(project, database, id) != Some(&definition)
                        || catalog
                            .build(project, database, id)
                            .map(|build| build.generation)
                            != observed_generation
                    {
                        return error(
                            409,
                            "ABORTED : text index changed while capturing build source",
                        );
                    }
                    match catalog.lifecycle(
                        project,
                        database,
                        id,
                        lifecycle,
                        generation,
                        batch,
                        reason,
                        documents,
                        fireemu_adapter_support::lexical::tokenize_index,
                    ) {
                        Ok(()) => match catalog.get(project, database, id) {
                            Some(def) => ok(encode(&catalog, project, database, def)),
                            None => {
                                error(500, "INTERNAL : index vanished during a build operation")
                            }
                        },
                        Err(error_kind) => {
                            let status = match error_kind {
                                TextIndexBuildError::NotFound => 404,
                                TextIndexBuildError::InvalidBatch
                                | TextIndexBuildError::InvalidSource(_) => 400,
                                TextIndexBuildError::GenerationExhausted => 429,
                                TextIndexBuildError::InvalidState
                                | TextIndexBuildError::StaleGeneration => 409,
                            };
                            error(status, &error_kind.to_string())
                        }
                    }
                }
                _ => error(404, "NOT_FOUND"),
            }
        }
    }
}

/// Whether `action` means anything for `operation` (a plan naming a combination the
/// adapters would ignore is refused instead of reporting faults that never happen).
fn action_allowed(operation: &str, action: &fireemu_core_session::fault::FaultAction) -> bool {
    use fireemu_core_session::fault::FaultAction as A;
    match operation {
        "firestore.commit" | "storage.upload" => matches!(
            action,
            A::ReturnError { .. }
                | A::Delay { .. }
                | A::Timeout
                | A::TransactionConflict
                | A::DropConnection
        ),
        "firestore.read"
        | "firestore.beginTransaction"
        | "storage.read"
        | "storage.delete"
        | "storage.list"
        | "storage.request" => matches!(
            action,
            A::ReturnError { .. } | A::Delay { .. } | A::Timeout | A::DropConnection
        ),
        "functions.invoke" => matches!(
            action,
            A::ReturnError { .. }
                | A::Delay { .. }
                | A::Timeout
                | A::DeadLetter
                | A::CrashRunner
                | A::DropConnection
        ),
        "functions.deliver" => matches!(action, A::Duplicate { .. }),
        _ => false,
    }
}

/// `PUT /v1/sessions/{s}/faultPlan` installs the session's plan (spec 18.2 shape), `GET`
/// returns it with the faults that fired, `DELETE` removes it. Each session has its own
/// plan and counters.
#[allow(clippy::too_many_lines)]
fn fault_plan_route(
    state: &ControlState,
    session: &str,
    project: &str,
    method: &str,
    body: &Value,
) -> JsonResponse {
    use fireemu_core_session::fault::{FaultAction, FaultMatch, FaultPlan, FaultRule};
    let Some(registry) = &state.faults else {
        return error(404, "NOT_FOUND : fault plans are not available");
    };
    let faults = registry.for_project(project);
    match method {
        "GET" => {
            let Ok(f) = faults.lock() else {
                return error(500, "INTERNAL");
            };
            let plan = f.plan().map(|p| json!({"seed": p.seed, "rules": p.rules.iter().map(rule_json).collect::<Vec<_>>()}));
            let fired: Vec<Value> = f
                .fired()
                .iter()
                .map(|r| json!({"operation": r.operation, "occurrence": r.occurrence, "functionOccurrence": r.function_occurrence, "function": r.function, "action": r.action.to_string()}))
                .collect();
            // `fired` is a bounded ring (`fireemu_core_session::fault::MAX_FIRED_RECORDS`), so
            // the reader is told how many records fell out of it rather than being served a
            // silently shortened history.
            ok(json!({
                "session": session,
                "plan": plan,
                "fired": fired,
                "droppedFired": f.dropped_fired(),
                "counters": f.counters(),
            }))
        }
        "PUT" => {
            let seed = body.get("seed").and_then(Value::as_u64).unwrap_or(0);
            let Some(rules) = body.get("rules").and_then(Value::as_array) else {
                return error(400, "INVALID_ARGUMENT : rules must be an array");
            };
            let mut parsed = Vec::with_capacity(rules.len());
            for (i, r) in rules.iter().enumerate() {
                let Some(m) = r.get("match") else {
                    return error(
                        400,
                        &format!("INVALID_ARGUMENT : rules[{i}].match is required"),
                    );
                };
                let event_type = m
                    .get("eventType")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                // A rule naming only an event type is a delivery rule (spec 18.2).
                let operation = match m.get("operation") {
                    None if event_type.is_some() => "functions.deliver",
                    Some(Value::String(o)) if KNOWN_OPERATIONS.contains(&o.as_str()) => o.as_str(),
                    _ => {
                        return error(
                            400,
                            &format!(
                                "INVALID_ARGUMENT : rules[{i}].match.operation must be one of {}",
                                KNOWN_OPERATIONS.join(", ")
                            ),
                        )
                    }
                };
                let nth = match m.get("nth") {
                    None | Some(Value::Null) => None,
                    Some(v) => match v.as_u64().filter(|n| *n >= 1) {
                        Some(n) => Some(n),
                        None => return error(400, &format!("INVALID_ARGUMENT : rules[{i}].match.nth must be a positive integer")),
                    },
                };
                let a = r.get("action").cloned().unwrap_or(Value::Null);
                let action = match a.get("type").and_then(Value::as_str) {
                    Some("returnError") => match a.get("code").and_then(Value::as_str) {
                        Some(code) if !code.is_empty() => FaultAction::ReturnError { code: code.to_owned() },
                        _ => return error(400, &format!("INVALID_ARGUMENT : rules[{i}].action.code is required")),
                    },
                    Some("delay") => match a.get("seconds").and_then(Value::as_i64) {
                        Some(seconds) if (0..=86_400 * 366).contains(&seconds) => FaultAction::Delay { seconds },
                        _ => return error(400, &format!("INVALID_ARGUMENT : rules[{i}].action.seconds must be 0..=31622400")),
                    },
                    Some("duplicate") => match a.get("count").and_then(Value::as_u64) {
                        Some(count) if (1..=100).contains(&count) => FaultAction::Duplicate { count: u32::try_from(count).unwrap_or(1) },
                        _ => return error(400, &format!("INVALID_ARGUMENT : rules[{i}].action.count must be 1..=100")),
                    },
                    Some("crashRunner") => FaultAction::CrashRunner,
                    Some("timeout") => FaultAction::Timeout,
                    Some("deadLetter") => FaultAction::DeadLetter,
                    Some("transactionConflict") => FaultAction::TransactionConflict,
                    Some("dropConnection") => FaultAction::DropConnection,
                    _ => return error(400, &format!("INVALID_ARGUMENT : rules[{i}].action.type must be one of returnError, delay, duplicate, crashRunner, timeout, deadLetter, transactionConflict, dropConnection")),
                };
                if !action_allowed(operation, &action) {
                    return error(
                        400,
                        &format!("INVALID_ARGUMENT : rules[{i}]: action {action} does not apply to {operation}"),
                    );
                }
                parsed.push(FaultRule {
                    matches: FaultMatch {
                        operation: operation.to_owned(),
                        nth,
                        function: m.get("function").and_then(Value::as_str).map(str::to_owned),
                        event_type,
                    },
                    action,
                });
            }
            let Ok(mut f) = faults.lock() else {
                return error(500, "INTERNAL");
            };
            let count = parsed.len();
            f.install(FaultPlan {
                seed,
                rules: parsed,
            });
            ok(json!({"session": session, "installed": true, "rules": count}))
        }
        "DELETE" => {
            let Ok(mut f) = faults.lock() else {
                return error(500, "INTERNAL");
            };
            f.clear();
            ok(json!({"session": session, "installed": false}))
        }
        _ => error(405, "METHOD_NOT_ALLOWED"),
    }
}

/// Operations a fault rule can name.
const KNOWN_OPERATIONS: &[&str] = &[
    "firestore.commit",
    "firestore.read",
    "firestore.beginTransaction",
    "storage.upload",
    "storage.read",
    "storage.delete",
    "storage.list",
    "storage.request",
    "functions.invoke",
    "functions.deliver",
];

fn rule_json(r: &fireemu_core_session::fault::FaultRule) -> Value {
    use fireemu_core_session::fault::FaultAction;
    let action = match &r.action {
        FaultAction::ReturnError { code } => json!({"type": "returnError", "code": code}),
        FaultAction::Delay { seconds } => json!({"type": "delay", "seconds": seconds}),
        FaultAction::Duplicate { count } => json!({"type": "duplicate", "count": count}),
        FaultAction::CrashRunner => json!({"type": "crashRunner"}),
        FaultAction::Timeout => json!({"type": "timeout"}),
        FaultAction::DeadLetter => json!({"type": "deadLetter"}),
        FaultAction::TransactionConflict => json!({"type": "transactionConflict"}),
        FaultAction::DropConnection => json!({"type": "dropConnection"}),
    };
    json!({"match": {"operation": r.matches.operation, "nth": r.matches.nth, "function": r.matches.function, "eventType": r.matches.event_type}, "action": action})
}

/// `snapshots` (POST `{"name"}` captures, GET lists), `snapshots/{name}:restore`,
/// `snapshots/{name}` (DELETE). Snapshots belong to the session that took them and hold
/// what it owns: its Firestore databases, buckets, Realtime Database namespaces, users,
/// fault plan and text indexes;
/// the default session's also carry the shared parts (clock, rules, the auto-ID generator)
/// and reset the functions runtime on restore. Capture and restore hold the exclusive
/// session barrier, so a snapshot never straddles a request and a restore is atomic
/// across every adapter. A default-session capture refuses outstanding functions work
/// unless `allowNonQuiescent` is set (spec 14.3): that work is not captured, and a restore
/// drops it.
///
/// A capture is all or nothing: every hook is copied before any of them is retained, so a
/// store that cannot be read refuses the snapshot instead of leaving an empty part behind.
/// A session retains at most [`MAX_SNAPSHOTS_PER_SESSION`] names; a new name beyond that
/// is `RESOURCE_EXHAUSTED` (429) and changes nothing, while capturing over a retained name
/// is always admitted and releases what that name held. `GET` reports `retained`, `limit`
/// and `remaining`.
#[allow(clippy::too_many_lines)]
fn snapshot_route(
    state: &ControlState,
    session: &str,
    project: &str,
    method: &str,
    rest: &str,
    body: &Value,
) -> JsonResponse {
    let valid_name = |n: &str| {
        !n.is_empty()
            && n.len() <= 64
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    let scope = scope_of(state, project);
    match (method, rest) {
        ("GET", "") => {
            let Ok(snapshots) = state.snapshots.lock() else {
                return error(500, "INTERNAL : the snapshot store is poisoned");
            };
            let list: Vec<Value> = snapshots
                .get(session)
                .into_iter()
                .flatten()
                .map(|(name, s)| json!({"name": name, "clock": s.clock, "parts": s.parts.iter().flatten().count(), "bytes": parts_bytes(&state.snapshot_hooks, &s.parts)}))
                .collect();
            let retained = list.len();
            let retained_bytes = session_snapshot_bytes(&state.snapshot_hooks, &snapshots, session);
            ok(json!({
                "session": session,
                "snapshots": list,
                "retained": retained,
                "limit": MAX_SNAPSHOTS_PER_SESSION,
                "remaining": MAX_SNAPSHOTS_PER_SESSION.saturating_sub(retained),
                "retainedBytes": retained_bytes,
                "byteLimit": MAX_SNAPSHOT_BYTES_PER_SESSION,
                "remainingBytes": MAX_SNAPSHOT_BYTES_PER_SESSION.saturating_sub(retained_bytes),
            }))
        }
        ("POST", "") => {
            let Some(name) = body
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| valid_name(n))
            else {
                return error(
                    400,
                    "INVALID_ARGUMENT : name ([A-Za-z0-9._-], at most 64 characters) is required",
                );
            };
            let _exclusive = state.barrier.as_ref().map(|b| b.exclusive());
            let quiescent =
                !scope.is_default() || state.functions.as_ref().is_none_or(|f| f.is_idle());
            if !quiescent && body.get("allowNonQuiescent").and_then(Value::as_bool) != Some(true) {
                return error(
                    409,
                    "FAILED_PRECONDITION : functions work is outstanding; await idle first or set allowNonQuiescent",
                );
            }
            // Admission before any state is copied: a new name beyond the budget is
            // refused and nothing is captured, so the retained set is unchanged. A name
            // that is already retained is a replacement and is always admitted.
            match state.snapshots.lock() {
                Ok(snapshots) => {
                    if let Some(refusal) = over_budget(&snapshots, session, name) {
                        return refusal;
                    }
                }
                Err(_) => return error(500, "INTERNAL : the snapshot store is poisoned"),
            }
            // Every part is captured before any of them is kept: a store that cannot be
            // copied refuses the whole snapshot rather than leaving an empty part behind
            // that a later restore would put back as the truth (SESSION-ATOMIC-01).
            let mut parts: Vec<Option<SnapshotPart>> =
                Vec::with_capacity(state.snapshot_hooks.len());
            for hook in &state.snapshot_hooks {
                if scope.is_default() || !hook.shared() {
                    match hook.capture(&scope) {
                        Ok(part) => parts.push(Some(part)),
                        Err(e) => {
                            return error(
                                500,
                                &format!(
                                    "INTERNAL : capturing {e}; snapshot {name:?} was not taken"
                                ),
                            )
                        }
                    }
                } else {
                    parts.push(None);
                }
            }
            let names: Vec<&str> = state
                .snapshot_hooks
                .iter()
                .zip(&parts)
                .filter(|(_, p)| p.is_some())
                .map(|(h, _)| h.name())
                .collect();
            let clock = state
                .clock
                .lock()
                .map(|c| c.now().to_rfc3339().unwrap_or_default())
                .unwrap_or_default();
            let Ok(mut snapshots) = state.snapshots.lock() else {
                return error(500, "INTERNAL : the snapshot store is poisoned");
            };
            if let Some(refusal) = over_budget(&snapshots, session, name) {
                return refusal;
            }
            // The byte budget is checked once the parts are sized. A replacement subtracts
            // the old part estimate first; any capture that would exceed the budget is
            // refused before the store changes (`SNAP-MEM-01`).
            let new_bytes = parts_bytes(&state.snapshot_hooks, &parts);
            if let Some(refusal) =
                over_byte_budget(&state.snapshot_hooks, &snapshots, session, name, new_bytes)
            {
                return refusal;
            }
            // The replaced entry is dropped here: what only it held is released.
            let replaced = snapshots
                .entry(session.to_owned())
                .or_default()
                .insert(
                    name.to_owned(),
                    Snapshot {
                        clock: clock.clone(),
                        parts,
                    },
                )
                .is_some();
            let retained = snapshots
                .get(session)
                .map_or(0, std::collections::BTreeMap::len);
            let retained_bytes = session_snapshot_bytes(&state.snapshot_hooks, &snapshots, session);
            ok(
                json!({"session": session, "name": name, "clock": clock, "replaced": replaced, "parts": names, "retained": retained, "limit": MAX_SNAPSHOTS_PER_SESSION, "bytes": new_bytes, "retainedBytes": retained_bytes, "byteLimit": MAX_SNAPSHOT_BYTES_PER_SESSION}),
            )
        }
        ("POST", r) => {
            let Some(name) = r.strip_prefix('/').and_then(|r| r.strip_suffix(":restore")) else {
                return error(404, "NOT_FOUND");
            };
            let _exclusive = state.barrier.as_ref().map(|b| b.exclusive());
            // The parts are lifted out of the store (they are reference-counted copies)
            // and the lock released: the hooks below take locks of their own.
            let (parts, clock) = match state.snapshots.lock() {
                Ok(snapshots) => match snapshots.get(session).and_then(|s| s.get(name)) {
                    Some(snapshot) => (snapshot.parts.clone(), snapshot.clock.clone()),
                    None => return error(404, &format!("NOT_FOUND : no snapshot {name:?}")),
                },
                Err(_) => return error(500, "INTERNAL : the snapshot store is poisoned"),
            };
            if parts.len() != state.snapshot_hooks.len() {
                return error(500, "INTERNAL : snapshot shape mismatch");
            }
            let applicable: Vec<(&Arc<dyn SnapshotHook>, &SnapshotPart)> = state
                .snapshot_hooks
                .iter()
                .zip(&parts)
                .filter_map(|(hook, part)| part.as_ref().map(|part| (hook, part)))
                .collect();
            if let Err(e) = restore_parts(&scope, &applicable) {
                return error(500, &e);
            }
            ok(json!({"session": session, "name": name, "restored": true, "clock": clock}))
        }
        ("DELETE", r) => {
            let Some(name) = r.strip_prefix('/') else {
                return error(404, "NOT_FOUND");
            };
            let Ok(mut snapshots) = state.snapshots.lock() else {
                return error(500, "INTERNAL : the snapshot store is poisoned");
            };
            // Dropping the entry releases every part only it held.
            match snapshots.get_mut(session).and_then(|s| s.remove(name)) {
                Some(_) => {
                    let retained = snapshots
                        .get(session)
                        .map_or(0, std::collections::BTreeMap::len);
                    let retained_bytes =
                        session_snapshot_bytes(&state.snapshot_hooks, &snapshots, session);
                    ok(
                        json!({"session": session, "name": name, "deleted": true, "retained": retained, "limit": MAX_SNAPSHOTS_PER_SESSION, "retainedBytes": retained_bytes, "byteLimit": MAX_SNAPSHOT_BYTES_PER_SESSION}),
                    )
                }
                None => error(404, &format!("NOT_FOUND : no snapshot {name:?}")),
            }
        }
        _ => error(404, "NOT_FOUND"),
    }
}

/// The refusal for a capture that would take `session` past
/// [`MAX_SNAPSHOTS_PER_SESSION`], if it would. Replacing a retained name never does.
fn over_budget(snapshots: &SnapshotStore, session: &str, name: &str) -> Option<JsonResponse> {
    let held = snapshots.get(session)?;
    if held.contains_key(name) || held.len() < MAX_SNAPSHOTS_PER_SESSION {
        return None;
    }
    Some(error(
        429,
        &format!(
            "RESOURCE_EXHAUSTED : session {session:?} already retains {} snapshots (the per-session budget); delete one or capture over a name it already holds",
            held.len()
        ),
    ))
}

/// Estimated retained bytes of one snapshot's parts, summed across the hooks that own them
/// (saturating, so the estimate can never wrap; `SNAP-MEM-01`).
fn parts_bytes(hooks: &[Arc<dyn SnapshotHook>], parts: &[Option<SnapshotPart>]) -> u64 {
    hooks
        .iter()
        .zip(parts)
        .filter_map(|(hook, part)| part.as_ref().map(|part| hook.retained_bytes(part)))
        .fold(0u64, u64::saturating_add)
}

/// Estimated retained bytes of every snapshot a session currently holds (saturating).
fn session_snapshot_bytes(
    hooks: &[Arc<dyn SnapshotHook>],
    snapshots: &SnapshotStore,
    session: &str,
) -> u64 {
    snapshots
        .get(session)
        .into_iter()
        .flatten()
        .map(|(_, snapshot)| parts_bytes(hooks, &snapshot.parts))
        .fold(0u64, u64::saturating_add)
}

/// The refusal for a capture whose parts (`new_bytes`) would take the session's estimated
/// retained snapshot bytes past [`MAX_SNAPSHOT_BYTES_PER_SESSION`], if it would. A replacement
/// first releases the estimate of the snapshot currently held under that name.
fn over_byte_budget(
    hooks: &[Arc<dyn SnapshotHook>],
    snapshots: &SnapshotStore,
    session: &str,
    name: &str,
    new_bytes: u64,
) -> Option<JsonResponse> {
    let replaced_bytes = snapshots
        .get(session)
        .and_then(|held| held.get(name))
        .map_or(0, |snapshot| parts_bytes(hooks, &snapshot.parts));
    let projected = session_snapshot_bytes(hooks, snapshots, session)
        .saturating_sub(replaced_bytes)
        .saturating_add(new_bytes);
    if projected <= MAX_SNAPSHOT_BYTES_PER_SESSION {
        return None;
    }
    Some(error(
        429,
        &format!(
            "RESOURCE_EXHAUSTED : session {session:?} would retain about {projected} bytes across its snapshots (the per-session byte budget is {MAX_SNAPSHOT_BYTES_PER_SESSION} bytes); delete or reduce a retained snapshot"
        ),
    ))
}

/// Restores every part of a snapshot as one transition: validate, then take a pre-image of
/// every hook, then apply in hook order. A hook that refuses the apply is reported and the
/// hooks before it are put back to their pre-image, so the session is the one that entered
/// the route rather than a mixture of two (`SESSION-ATOMIC-02`, `SESSION-ATOMIC-05`).
fn restore_parts(
    scope: &Scope,
    applicable: &[(&Arc<dyn SnapshotHook>, &SnapshotPart)],
) -> Result<(), String> {
    for (hook, part) in applicable {
        hook.validate(scope, part)
            .map_err(|e| format!("INTERNAL : restoring {e}; nothing was restored"))?;
    }
    let mut pre_image = Vec::with_capacity(applicable.len());
    for (hook, _) in applicable {
        pre_image.push(hook.capture_rollback(scope).map_err(|e| {
            format!("INTERNAL : preparing the rollback of {e}; nothing was restored")
        })?);
    }
    for (i, (hook, part)) in applicable.iter().enumerate() {
        let Err(failure) = hook.restore(scope, part) else {
            continue;
        };
        let mut rollback: Vec<String> = Vec::new();
        for ((earlier, _), pre) in applicable[..i].iter().zip(&pre_image).rev() {
            if let Err(e) = earlier.rollback(scope, pre) {
                rollback.push(e.to_string());
            }
        }
        return Err(if rollback.is_empty() {
            format!("INTERNAL : restoring {failure}; the session was rolled back to the state it had before the restore")
        } else {
            format!(
                "INTERNAL : restoring {failure}; the rollback failed too ({}) and the session is partially restored",
                rollback.join(", ")
            )
        });
    }
    Ok(())
}

/// The most allowances one quiescence assertion may carry, and the longest field.
const MAX_ALLOWANCES: usize = 64;
const MAX_ALLOWANCE_FIELD: usize = 256;

/// One session's report, collected service by service.
struct ResourceReport {
    services: Vec<ServiceResources>,
    errors: Vec<TransitionFailure>,
}

fn collect_resources(state: &ControlState, session: &str, scope: &Scope) -> ResourceReport {
    let budget = RootBudget::DEFAULT;
    let mut services = Vec::with_capacity(state.resource_hooks.len() + 1);
    let mut errors = Vec::new();
    match state.snapshots.lock() {
        Ok(snapshots) => services.push(snapshot_resources(state, &snapshots, session, budget)),
        Err(_) => errors.push(TransitionFailure::new(
            "snapshots",
            "the snapshot store is poisoned",
        )),
    }
    for hook in &state.resource_hooks {
        match hook.collect(scope, budget) {
            Ok(report) => services.push(report),
            Err(failure) => errors.push(failure),
        }
    }
    ResourceReport { services, errors }
}

/// The snapshot store's own report: retained snapshots and their estimated bytes against the
/// per-session budgets. Snapshot names are identifiers the caller chose, so they are the roots.
fn snapshot_resources(
    state: &ControlState,
    snapshots: &SnapshotStore,
    session: &str,
    budget: RootBudget,
) -> ServiceResources {
    let retained = snapshots
        .get(session)
        .map_or(0, std::collections::BTreeMap::len);
    let bytes = session_snapshot_bytes(&state.snapshot_hooks, snapshots, session);
    let mut retained_bytes = Gauge::logical(
        "snapshots.retained_bytes",
        Unit::Bytes,
        bytes,
        Some(MAX_SNAPSHOT_BYTES_PER_SESSION),
    );
    retained_bytes.measure = Measure::Estimate;
    let roots = snapshots
        .get(session)
        .into_iter()
        .flatten()
        .map(|(name, snapshot)| RetentionRoot {
            kind: "snapshot".to_owned(),
            id: name.clone(),
            count: snapshot.parts.iter().flatten().count() as u64,
            bytes: parts_bytes(&state.snapshot_hooks, &snapshot.parts),
            outstanding: false,
        })
        .collect();
    ServiceResources {
        service: "snapshots".to_owned(),
        gauges: vec![
            Gauge::logical(
                "snapshots.retained",
                Unit::Count,
                retained as u64,
                Some(MAX_SNAPSHOTS_PER_SESSION as u64),
            ),
            retained_bytes,
        ],
        refusals: Vec::new(),
        roots: budget.bound(roots),
    }
}

fn gauge_json(gauge: &Gauge) -> Value {
    json!({
        "id": gauge.id,
        "measure": gauge.measure.as_str(),
        "unit": gauge.unit.as_str(),
        "current": gauge.current,
        "limit": gauge.limit,
        "reclaimable": gauge.reclaimable,
    })
}

fn root_json(root: &RetentionRoot) -> Value {
    json!({
        "kind": root.kind,
        "id": root.id,
        "count": root.count,
        "bytes": root.bytes,
        "outstanding": root.outstanding,
    })
}

fn service_json(service: &ServiceResources) -> Value {
    json!({
        "service": service.service,
        "gauges": service.gauges.iter().map(gauge_json).collect::<Vec<_>>(),
        "refusals": service.refusals.iter().map(|r| json!({"reason": r.reason, "count": r.count})).collect::<Vec<_>>(),
        "roots": {
            "total": service.roots.total,
            "truncated": service.roots.truncated,
            "items": service.roots.roots.iter().map(root_json).collect::<Vec<_>>(),
        },
    })
}

fn errors_json(errors: &[TransitionFailure]) -> Value {
    Value::Array(
        errors
            .iter()
            .map(|e| json!({"service": e.part, "message": e.message}))
            .collect(),
    )
}

/// A non-empty, bounded field of an allowance, without control characters.
fn allowance_field(entry: &Value, field: &str) -> Result<String, String> {
    let value = entry
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("allow[].{field} (string) is required"))?;
    if value.is_empty() || value.len() > MAX_ALLOWANCE_FIELD {
        return Err(format!(
            "allow[].{field} must be 1 to {MAX_ALLOWANCE_FIELD} bytes"
        ));
    }
    if value.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    }) {
        return Err(format!(
            "allow[].{field} must not contain control or bidi formatting characters"
        ));
    }
    Ok(value.to_owned())
}

fn parse_allowances(body: &Value) -> Result<Vec<AllowedRoot>, String> {
    let entries = match body.get("allow") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(entries)) => entries,
        Some(_) => return Err("allow must be an array of {service, kind, id, reason}".to_owned()),
    };
    if entries.len() > MAX_ALLOWANCES {
        return Err(format!("allow may list at most {MAX_ALLOWANCES} roots"));
    }
    entries
        .iter()
        .map(|entry| {
            Ok(AllowedRoot {
                service: allowance_field(entry, "service")?,
                kind: allowance_field(entry, "kind")?,
                id: allowance_field(entry, "id")?,
                reason: allowance_field(entry, "reason")?,
            })
        })
        .collect()
}

fn allowance_json(allowance: &AllowedRoot) -> Value {
    json!({
        "service": allowance.service,
        "kind": allowance.kind,
        "id": allowance.id,
        "reason": allowance.reason,
    })
}

/// `GET /v1/sessions/{s}/resources` and `POST /v1/sessions/{s}/resources:assertQuiescent`.
fn resources_route(
    state: &ControlState,
    session: &str,
    project: &str,
    method: &str,
    action: &str,
    body: &Value,
) -> JsonResponse {
    let scope = scope_of(state, project);
    match (method, action) {
        ("GET", "resources") => {
            let report = collect_resources(state, session, &scope);
            ok(json!({
                "schemaVersion": 1,
                "session": session,
                "project": project,
                "complete": report.errors.is_empty(),
                "rootBudget": RootBudget::DEFAULT.max_roots,
                "services": report.services.iter().map(service_json).collect::<Vec<_>>(),
                "errors": errors_json(&report.errors),
            }))
        }
        ("POST", "resources:assertQuiescent") => {
            let allowed = match parse_allowances(body) {
                Ok(allowed) => allowed,
                Err(message) => return error(400, &format!("INVALID_ARGUMENT : {message}")),
            };
            let report = collect_resources(state, session, &scope);
            if !report.errors.is_empty() {
                return JsonResponse {
                    status: 500,
                    body: json!({
                        "error": {"code": 500, "status": "INTERNAL", "message": "INTERNAL : a service could not report its resources, so quiescence cannot be asserted"},
                        "errors": errors_json(&report.errors),
                    }),
                };
            }
            match assert_quiescent(&report.services, &allowed) {
                Ok(()) => {
                    ok(json!({"quiescent": true, "session": session, "allowed": allowed.len()}))
                }
                Err(failure) => JsonResponse {
                    status: 409,
                    body: json!({
                        "quiescent": false,
                        "session": session,
                        "leaks": failure.leaks.iter().map(|(service, root)| json!({
                            "service": service,
                            "kind": root.kind,
                            "id": root.id,
                            "count": root.count,
                            "bytes": root.bytes,
                        })).collect::<Vec<_>>(),
                        "staleAllowances": failure.stale_allowances.iter().map(allowance_json).collect::<Vec<_>>(),
                        "truncatedServices": failure.truncated_services,
                    }),
                },
            }
        }
        _ => error(404, "NOT_FOUND"),
    }
}

fn functions_route(state: &ControlState, method: &str, rest: &str, body: &Value) -> JsonResponse {
    let Some(functions) = &state.functions else {
        return error(404, "NOT_FOUND : no functions runtime is configured");
    };
    match (method, rest) {
        ("GET", "") => ok(functions.status()),
        ("GET", "/history") => ok(functions.history()),
        ("GET", "/logs") => ok(functions.logs()),
        ("POST", "/remoteConfig:publish") => match functions.publish_remote_config(body) {
            Ok(deliveries) => ok(json!({"deliveries": deliveries})),
            Err(PublishEventError::Invalid) => error(
                400,
                "INVALID_ARGUMENT : Remote Config metadata or generation context is invalid",
            ),
            Err(PublishEventError::Capacity) => error(
                429,
                "RESOURCE_EXHAUSTED : the functions event queue is at capacity",
            ),
            Err(PublishEventError::Unavailable) => error(
                503,
                "UNAVAILABLE : the functions runtime cannot admit events",
            ),
        },
        ("POST", r) => match r.strip_prefix('/').and_then(|r| r.strip_suffix(":run")) {
            // A task-queue function has no schedule to run: `:run` releases the Cloud Tasks
            // that wait for their `scheduleTime` (all of them, or the one named by `task`).
            Some(name) if !name.is_empty() && functions.is_task_queue(name) => {
                let task = match body.get("task") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(task)) if !task.is_empty() => Some(task.as_str()),
                    Some(_) => {
                        return error(400, "INVALID_ARGUMENT : task must be a non-empty string")
                    }
                };
                let released = functions.run_tasks_now(name, task);
                if released == 0 && task.is_some() {
                    return error(404, "NOT_FOUND : no pending task with that id");
                }
                ok(json!({"function": name, "released": released}))
            }
            Some(name) if !name.is_empty() => match functions.run_schedule(name) {
                Ok(()) => ok(json!({"function": name, "enqueued": true})),
                Err(RunScheduleError::Refused(e)) => error(400, &format!("INVALID_ARGUMENT : {e}")),
                // The request is valid; the local event queue is full, as with the other
                // local capacity refusals (snapshot budgets, Eventarc publish).
                Err(RunScheduleError::Capacity(e)) => {
                    error(429, &format!("RESOURCE_EXHAUSTED : {e}"))
                }
            },
            _ => error(404, "NOT_FOUND"),
        },
        _ => error(404, "NOT_FOUND"),
    }
}

/// `POST .../topics/{topic}:publish` with `{"messages": [{"data": <base64>, "attributes":
/// {...}, "orderingKey": "..."}]}` (a `json` value is accepted in place of `data` and
/// encoded for the function). Returns `{"messageIds": [...]}`.
fn publish_route(state: &ControlState, topic: &str, body: &Value) -> JsonResponse {
    let Some(functions) = &state.functions else {
        return error(404, "NOT_FOUND : no functions runtime is configured");
    };
    let Some(messages) = body.get("messages").and_then(Value::as_array) else {
        return error(400, "INVALID_ARGUMENT : messages must be an array");
    };
    let mut normalised = Vec::with_capacity(messages.len());
    for m in messages {
        let Some(obj) = m.as_object() else {
            return error(400, "INVALID_ARGUMENT : each message must be an object");
        };
        let mut msg = m.clone();
        match (obj.get("data"), obj.get("json")) {
            (Some(Value::String(data)), _) => {
                if !is_base64(data) {
                    return error(400, "INVALID_ARGUMENT : data must be base64");
                }
            }
            (None | Some(Value::Null), Some(json)) => {
                msg["data"] = Value::String(base64_encode(json.to_string().as_bytes()));
            }
            (None | Some(Value::Null), None) => msg["data"] = Value::String(String::new()),
            _ => return error(400, "INVALID_ARGUMENT : data must be a base64 string"),
        }
        if let Some(key) = obj.get("orderingKey") {
            if !key.is_null() && key.as_str().is_none_or(|k| k.len() > 1024) {
                return error(
                    400,
                    "INVALID_ARGUMENT : orderingKey must be a string of at most 1024 bytes",
                );
            }
        }
        if let Some(attrs) = obj.get("attributes") {
            if !attrs.is_null()
                && !attrs
                    .as_object()
                    .is_some_and(|a| a.values().all(Value::is_string))
            {
                return error(
                    400,
                    "INVALID_ARGUMENT : attributes must be an object of strings",
                );
            }
        }
        normalised.push(msg);
    }
    match functions.publish(topic, &normalised) {
        Ok(ids) => ok(json!({"messageIds": ids})),
        Err(PublishMessagesError::Invalid(e)) => error(400, &format!("INVALID_ARGUMENT : {e}")),
        // The request is valid; the local event queue is full, as for the Remote Config
        // publish and a manual schedule run. Nothing was published and no id was issued.
        Err(PublishMessagesError::Capacity) => error(
            429,
            "RESOURCE_EXHAUSTED : the functions event queue is at capacity",
        ),
        Err(PublishMessagesError::Unavailable) => error(
            503,
            "UNAVAILABLE : the functions runtime cannot admit events",
        ),
    }
}

/// Whether `s` is standard base64 (padding optional, correct length).
fn is_base64(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    let padding = s.len() - body.len();
    padding <= 2
        && (body.len() + padding) % 4 == 0
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// Standard base64 with padding.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let mut buf = [0u8; 3];
        buf[..chunk.len()].copy_from_slice(chunk);
        let bits = (u32::from(buf[0]) << 16) | (u32::from(buf[1]) << 8) | u32::from(buf[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((bits >> (18 - i * 6)) & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Authenticates the local Remote Config injection before its body is collected or parsed.
/// Every transport and the in-process router share this decision; other routes are unchanged.
#[must_use]
pub fn remote_config_guard(
    state: &ControlState,
    method: &str,
    path: &str,
    headers: &RequestHeaders,
) -> Option<JsonResponse> {
    let path = path.split('?').next().unwrap_or(path);
    if !path.starts_with("/v1/sessions/") || !path.ends_with("/functions/remoteConfig:publish") {
        return None;
    }
    if let Some(refusal) = browser_guard(state, method, path, headers) {
        return Some(refusal);
    }
    let presented = headers
        .authorization
        .as_deref()
        .and_then(|value| value.strip_prefix("Bearer "));
    (!token_matches(presented, &state.control_token)).then(|| {
        error(
            403,
            "CONTROL_TOKEN_REQUIRED : Remote Config injection requires the control capability",
        )
    })
}

/// The browser policy of every control route (also applied by the asynchronous
/// `awaitIdle` path): foreign origins are refused, and a page on a loopback origin needs
/// the control token for anything but reads.
///
/// The decision itself is [`fireemu_core_session::loopback::privileged_route_admission`], the
/// one privileged-route policy every surface applies; this function only decides which routes
/// of the control API are privileged. The HTTP transport populates
/// [`RequestHeaders::browser_metadata`] from [`fireemu_core_session::loopback::BROWSER_METADATA_HEADERS`]
/// (including non-UTF-8 instances) so browser requests without `Origin` are also challenged.
#[must_use]
pub fn browser_guard(
    state: &ControlState,
    method: &str,
    path: &str,
    headers: &RequestHeaders,
) -> Option<JsonResponse> {
    // Decide on the same path the router matches: a query string must not change which
    // routes are privileged.
    let path = path.split('?').next().unwrap_or(path);
    if state.require_control_token && !path.starts_with("/health/") {
        let presented = headers
            .authorization
            .as_deref()
            .and_then(|a| a.strip_prefix("Bearer "))
            .map(str::trim);
        if !token_matches(presented, &state.control_token) {
            return Some(error(
                403,
                "CONTROL_TOKEN_REQUIRED : network.allowNonLoopbackHosts is on, so every control request needs Authorization: Bearer <control token> (FIREEMU_CONTROL_TOKEN in a fireemu exec command)",
            ));
        }
    }
    let from_browser = headers.browser_metadata || headers.origin.is_some();
    if !from_browser {
        return None;
    }
    let privileged = (method != "GET" && !path.starts_with("/health/"))
        || is_resources_path(path)
        || is_rules_requests_path(path)
        || is_rules_diagnostics_path(path)
        || is_missing_indexes_path(path)
        || is_functions_diagnostics_path(path);
    let presented = headers
        .authorization
        .as_deref()
        .and_then(|a| a.strip_prefix("Bearer "))
        .map(str::trim);
    let token_ok = !privileged || token_matches(presented, &state.control_token);
    match fireemu_core_session::loopback::privileged_route_admission(
        true,
        headers.origin.as_deref(),
        token_ok,
    ) {
        PrivilegedAdmission::Admit => None,
        PrivilegedAdmission::ForeignOrigin => Some(error(403, "FORBIDDEN_ORIGIN")),
        PrivilegedAdmission::ControlTokenRequired => Some(error(
            403,
            "CONTROL_TOKEN_REQUIRED : browser requests need Authorization: Bearer <control token>",
        )),
    }
}

/// The scheduler marks future work as eligible for exclusion. Apply the requested scope
/// without making all-work waits claim that they exclude those tasks.
fn task_idle_diagnostics(functions: &dyn FunctionsHook, scope: IdleScope) -> Value {
    let mut tasks = functions.idle_diagnostics(scope);
    if let Some(object) = tasks.as_object_mut() {
        let future = object.get("excluded").cloned().unwrap_or(json!(0));
        object.insert("future".into(), future);
        if scope == IdleScope::All {
            object.insert("excluded".into(), json!(0));
            if let Some(Value::Array(rows)) = object.get_mut("waiting") {
                for row in rows {
                    if let Some(row) = row.as_object_mut() {
                        row.insert("excluded".into(), json!(false));
                    }
                }
            }
        }
    }
    tasks
}

/// `POST /v1/sessions/{s}:awaitIdle` for the default session.
pub async fn await_idle(state: &ControlState, body: &Value) -> JsonResponse {
    await_idle_for_session(state, "default", body).await
}

/// `POST /v1/sessions/{s}:awaitIdle` routed by request path, validating that `{s}` exists.
pub async fn await_idle_for_path(state: &ControlState, path: &str, body: &Value) -> JsonResponse {
    let path = path.split('?').next().unwrap_or(path);
    let Some(session) = path
        .strip_prefix("/v1/sessions/")
        .and_then(|rest| rest.strip_suffix(":awaitIdle"))
        .filter(|session| !session.is_empty() && !session.contains('/'))
    else {
        return error(404, "NOT_FOUND : unknown session");
    };
    await_idle_for_session(state, session, body).await
}

/// `POST /v1/sessions/{s}:awaitIdle`: waits until the functions runtime (and, when
/// `includeBroker: true`, the session's Pub/Sub push broker) has no outstanding work, or
/// `timeoutSeconds` (default 30) elapses.
#[allow(clippy::too_many_lines)]
pub async fn await_idle_for_session(
    state: &ControlState,
    session: &str,
    body: &Value,
) -> JsonResponse {
    let project = match state.sessions.lock() {
        Ok(sessions) => match sessions.get(session) {
            Some(project) => project.clone(),
            None => return error(404, &format!("NOT_FOUND : unknown session {session:?}")),
        },
        Err(_) => return error(500, "INTERNAL"),
    };
    let tenant_scope = match state.tenancy.read() {
        Ok(tenancy) => {
            if session == "default" {
                tenancy.default_scope()
            } else {
                tenancy.scope_of(&project)
            }
        }
        Err(_) => return error(500, "INTERNAL"),
    };
    let scope = match body.get("scope") {
        None => IdleScope::All,
        Some(Value::String(value)) if value == "all" => IdleScope::All,
        Some(Value::String(value)) if value == "runnable" => IdleScope::Runnable,
        _ => return error(400, "INVALID_ARGUMENT : scope must be all or runnable"),
    };
    let include_broker = match body.get("includeBroker") {
        None => false,
        Some(Value::Bool(value)) => *value,
        _ => return error(400, "INVALID_ARGUMENT : includeBroker must be a boolean"),
    };
    let compact = match body.get("compact") {
        None => false,
        Some(Value::Bool(value)) => *value,
        _ => return error(400, "INVALID_ARGUMENT : compact must be a boolean"),
    };
    let timeout = body
        .get("timeoutSeconds")
        .and_then(Value::as_f64)
        .unwrap_or(30.0)
        .clamp(0.0, 600.0);
    let include_deferred = matches!(scope, IdleScope::All);
    let functions = if session == "default" {
        state.functions.as_deref()
    } else {
        None
    };
    let broker = if include_broker {
        state.broker.as_deref()
    } else {
        None
    };
    let empty_broker = || {
        json!({
            "inFlight": 0,
            "ready": 0,
            "deferred": 0,
            "nextEligibleRetryAt": Value::Null,
            "subscriptions": [],
            "truncated": 0,
        })
    };
    let build_idle_ok = || {
        let mut resp = json!({"idle": true, "scope": scope.as_str()});
        if let Some(functions) = functions {
            resp["tasks"] = task_idle_diagnostics(functions, scope);
            if !compact {
                resp["status"] = functions.status();
            }
        } else {
            resp["note"] = json!("no functions runtime is configured");
        }
        if include_broker {
            resp["broker"] =
                broker.map_or_else(empty_broker, |b| b.idle_diagnostics(&tenant_scope));
        }
        ok(resp)
    };
    if functions.is_none() && broker.is_none() {
        return build_idle_ok();
    }
    // Bracket the combined check with the broker's monotonic state version so a concurrent
    // push A -> Functions -> push B handoff cannot report 200 while B is still pending.
    let is_settled = || {
        let v1 = broker.map(BrokerIdleHook::state_version);
        if !functions.is_none_or(|f| f.is_idle_with_scope(scope)) {
            return false;
        }
        if !broker.is_none_or(|b| b.is_idle(&tenant_scope, include_deferred)) {
            return false;
        }
        if !functions.is_none_or(|f| f.is_idle_with_scope(scope)) {
            return false;
        }
        let v2 = broker.map(BrokerIdleHook::state_version);
        v1 == v2
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs_f64(timeout);
    loop {
        if is_settled() {
            return build_idle_ok();
        }
        let fn_notify = functions.map(FunctionsHook::idle_notify);
        let broker_notify = broker.map(BrokerIdleHook::idle_notify);
        let fn_notified = fn_notify.as_ref().map(|n| n.notified());
        let broker_notified = broker_notify.as_ref().map(|n| n.notified());
        tokio::pin!(fn_notified);
        tokio::pin!(broker_notified);
        if let Some(n) = fn_notified.as_mut().as_pin_mut() {
            n.enable();
        }
        if let Some(n) = broker_notified.as_mut().as_pin_mut() {
            n.enable();
        }
        if is_settled() {
            return build_idle_ok();
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let woken = if remaining.is_zero() {
            false
        } else {
            tokio::time::timeout(remaining, async {
                tokio::select! {
                    () = async {
                        match fn_notified.as_pin_mut() {
                            Some(n) => n.await,
                            None => std::future::pending().await,
                        }
                    } => {},
                    () = async {
                        match broker_notified.as_pin_mut() {
                            Some(n) => n.await,
                            None => std::future::pending().await,
                        }
                    } => {},
                }
            })
            .await
            .is_ok()
        };
        if !woken {
            let mut status = functions.map_or_else(|| json!({}), FunctionsHook::status);
            status["scope"] = json!(scope.as_str());
            if let Some(functions) = functions {
                status["tasks"] = task_idle_diagnostics(functions, scope);
            }
            if include_broker {
                status["broker"] =
                    broker.map_or_else(empty_broker, |b| b.idle_diagnostics(&tenant_scope));
            }
            return JsonResponse {
                status: 504,
                body: fireemu_adapter_support::api_error::control_deadline(
                    "DEADLINE_EXCEEDED : work is still outstanding",
                    &status,
                ),
            };
        }
    }
}

/// Whether `path` is the `awaitIdle` endpoint (served asynchronously by the server).
#[must_use]
pub fn is_await_idle_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    path.starts_with("/v1/sessions/") && path.ends_with(":awaitIdle")
}

fn clock_route(
    state: &ControlState,
    session: &str,
    method: &str,
    action: &str,
    body: &Value,
) -> JsonResponse {
    let Ok(mut clock) = state.clock.lock() else {
        return error(500, "INTERNAL");
    };
    match (method, action) {
        ("GET", "") => ok(
            json!({"session": session, "edition": state.edition.as_config_str(), "requireDemoPrefix": state.require_demo_prefix, "clock": clock_json(&clock, None)}),
        ),
        ("POST", "clock:runDue") => {
            if state.functions.is_none() {
                return error(400, "virtual application timers are unavailable");
            }
            if let Some(value) = body.get("budget") {
                if !value.as_u64().is_some_and(|n| (1..=10_000).contains(&n)) {
                    return error(400, "INVALID_ARGUMENT : budget must be 1..10000");
                }
            }
            ok(json!({}))
        }
        ("POST", "clock:advance" | "clock:set" | "clock:advanceTo") if is_calendar_move(body) => {
            calendar_move_route(state, &mut clock, action, body)
        }
        ("POST", "clock:advance") => {
            let duration = match legacy_advance_duration(body) {
                Ok(duration) => duration,
                Err(message) => return error(400, message),
            };
            let Some(target) = clock.now().checked_add(duration) else {
                return error(400, "INVALID_ARGUMENT : clock overflow");
            };
            if let Some(functions) = &state.functions {
                if let Err(message) = functions.validate_clock_target(target) {
                    return error(400, &message);
                }
            }
            match clock.advance(duration) {
                Ok(_) => ok(clock_json(&clock, None)),
                Err(e) => error(400, &format!("INVALID_ARGUMENT : {e}")),
            }
        }
        ("POST", "clock:set" | "clock:advanceTo") => {
            let target = match absolute_move_target(body) {
                Ok(target) => target,
                Err(message) => return error(400, message),
            };
            if let Some(functions) = &state.functions {
                if let Err(message) = functions.validate_clock_target(target) {
                    return error(400, &message);
                }
            }
            let allow_backwards = body
                .get("allowBackwards")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if action == "clock:set" && allow_backwards {
                return match clock.try_set_allow_backwards(target) {
                    Ok(()) => ok(clock_json(&clock, None)),
                    Err(e) => error(400, &format!("INVALID_ARGUMENT : {e}")),
                };
            }
            match clock.advance_to(target) {
                Ok(_) => ok(clock_json(&clock, None)),
                Err(e) => error(400, &format!("INVALID_ARGUMENT : {e}")),
            }
        }
        ("POST", "clock:freeze") => match clock.freeze() {
            Ok(()) => ok(clock_json(&clock, None)),
            Err(e) => error(400, &format!("INVALID_ARGUMENT : {e}")),
        },
        ("POST", "clock:resume") => resume_route(state, &mut clock, body),
        _ => error(404, "NOT_FOUND"),
    }
}

fn legacy_advance_duration(body: &Value) -> Result<LogicalDuration, &'static str> {
    if let Some(seconds) = body.get("seconds").and_then(Value::as_i64) {
        return Ok(LogicalDuration::from_seconds(seconds));
    }
    body.get("millis")
        .and_then(Value::as_i64)
        .map(LogicalDuration::from_millis)
        .ok_or("INVALID_ARGUMENT : seconds or millis required")
}

fn absolute_move_target(body: &Value) -> Result<LogicalInstant, &'static str> {
    let instant = body
        .get("instant")
        .and_then(Value::as_str)
        .ok_or("INVALID_ARGUMENT : instant required")?;
    LogicalInstant::parse_rfc3339(instant)
        .map_err(|_| "INVALID_ARGUMENT : instant must be RFC 3339")
}

const CALENDAR_MOVE_FIELDS: [&str; 3] = ["to", "duration", "timeZone"];

/// Whether the request uses the calendar fields; any other request keeps its earlier answer.
fn is_calendar_move(body: &Value) -> bool {
    CALENDAR_MOVE_FIELDS
        .iter()
        .any(|field| body.get(field).is_some_and(|value| !value.is_null()))
}

/// The longest zone name a request may send (IANA names are far shorter).
const MAX_TIME_ZONE_NAME: usize = 64;

/// One parsed calendar move: what to apply, in which zone.
struct CalendarMove {
    duration: Option<CalendarDuration>,
    anchor: Option<Anchor>,
    zone: SharedCalendarZone,
    allow_backwards: bool,
}

fn parse_calendar_move(
    state: &ControlState,
    action: &str,
    body: &Value,
) -> Result<CalendarMove, String> {
    let field = |name: &str| body.get(name).filter(|value| !value.is_null());
    let present = |fields: &[&'static str]| -> Vec<&'static str> {
        fields
            .iter()
            .copied()
            .filter(|name| field(name).is_some())
            .collect()
    };
    let old_present: Vec<&str> = ["seconds", "millis", "instant"]
        .into_iter()
        .filter(|name| body.get(name).is_some())
        .collect();
    if !old_present.is_empty() {
        return Err(format!(
            "INVALID_ARGUMENT : {} cannot be combined with {}",
            old_present.join(" and "),
            present(&CALENDAR_MOVE_FIELDS).join(" and ")
        ));
    }
    let duration = match field("duration") {
        None => None,
        Some(Value::String(text)) => Some(
            CalendarDuration::parse(text).map_err(|e| format!("INVALID_ARGUMENT : {e}"))?,
        ),
        Some(_) => {
            return Err("INVALID_ARGUMENT : duration must be a string ISO 8601 duration such as P1M, PT36H or -P3D".to_owned())
        }
    };
    let anchor = if action == "clock:advance" {
        if field("to").is_some() {
            return Err(
                "INVALID_ARGUMENT : to is accepted by clock:set and clock:advanceTo".to_owned(),
            );
        }
        if duration.is_none() {
            return Err("INVALID_ARGUMENT : duration required".to_owned());
        }
        None
    } else {
        let Some(to) = field("to") else {
            return Err("INVALID_ARGUMENT : duration on clock:set and clock:advanceTo needs to; clock:advance moves by a duration alone".to_owned());
        };
        let anchor = to.as_str().and_then(Anchor::parse).ok_or_else(|| {
            let names: Vec<&str> = Anchor::ALL.iter().map(|a| a.name()).collect();
            format!("INVALID_ARGUMENT : to must be one of {}", names.join(", "))
        })?;
        Some(anchor)
    };
    let zone = calendar_zone(state, field("timeZone"))?;
    let allow_backwards = body
        .get("allowBackwards")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(CalendarMove {
        duration,
        anchor,
        zone,
        allow_backwards,
    })
}

/// The request's `timeZone`, else the configured default, else UTC.
fn calendar_zone(
    state: &ControlState,
    requested: Option<&Value>,
) -> Result<SharedCalendarZone, String> {
    let name = match requested {
        None => state
            .calendar_zones
            .as_ref()
            .and_then(|zones| zones.default_time_zone.clone()),
        Some(Value::String(name)) if name.len() <= MAX_TIME_ZONE_NAME => Some(name.clone()),
        Some(_) => {
            return Err(format!("INVALID_ARGUMENT : timeZone must be an IANA time zone name of at most {MAX_TIME_ZONE_NAME} bytes"))
        }
    };
    let name = name.unwrap_or_else(|| "UTC".to_owned());
    match &state.calendar_zones {
        Some(zones) => (zones.resolve)(&name).map_err(|e| format!("INVALID_ARGUMENT : {e}")),
        None if name == "UTC" => Ok(Arc::new(FixedZone(0))),
        None => Err(format!("INVALID_ARGUMENT : unknown time zone {name:?}")),
    }
}

/// `clock:advance {duration}` and `clock:set` / `clock:advanceTo {to, duration?}`.
fn calendar_move_route(
    state: &ControlState,
    clock: &mut VirtualClock,
    action: &str,
    body: &Value,
) -> JsonResponse {
    let request = match parse_calendar_move(state, action, body) {
        Ok(request) => request,
        Err(message) => return error(400, &message),
    };
    let kind = match action {
        "clock:advance" => MoveKind::Advance,
        "clock:set" => MoveKind::Set,
        _ => MoveKind::AdvanceTo,
    };
    let result = clock.move_from_sample(|start| calendar_move_plan(state, &request, kind, start));
    clock_move_response(clock, result)
}

fn calendar_move_plan(
    state: &ControlState,
    request: &CalendarMove,
    kind: MoveKind,
    start: LogicalInstant,
) -> Result<(LogicalInstant, bool), String> {
    let target = move_instant(
        start,
        &*request.zone,
        request.duration.as_ref(),
        request.anchor,
    )
    .map_err(|e| format!("INVALID_ARGUMENT : {e}"))?;
    if let Some(functions) = &state.functions {
        functions.validate_clock_target(target)?;
    }
    let rewinds = decide(kind, request.allow_backwards, start, target) == MoveDecision::Rewind;
    Ok((target, rewinds))
}

/// Computes the proposed target without entering the clock mutation or Functions settlement paths.
fn preview_clock_route(state: &ControlState, method: &str, body: &Value) -> JsonResponse {
    if method != "POST" {
        return error(404, "NOT_FOUND");
    }
    let (action, kind) = match body.get("action").and_then(Value::as_str) {
        Some("advance") => ("clock:advance", MoveKind::Advance),
        Some("set") => ("clock:set", MoveKind::Set),
        Some("advanceTo") => ("clock:advanceTo", MoveKind::AdvanceTo),
        _ => {
            return error(
                400,
                "INVALID_ARGUMENT : action must be advance, set or advanceTo",
            )
        }
    };
    let Some(request) = body.get("move").filter(|value| value.is_object()) else {
        return error(400, "INVALID_ARGUMENT : move must be a JSON object");
    };
    let Ok(clock) = state.clock.lock() else {
        return error(500, "INTERNAL");
    };
    let result = if is_calendar_move(request) {
        let request = match parse_calendar_move(state, action, request) {
            Ok(request) => request,
            Err(message) => return error(400, &message),
        };
        clock.preview_move_from_sample(|start| calendar_move_plan(state, &request, kind, start))
    } else {
        clock.preview_move_from_sample(|start| legacy_move_plan(state, request, kind, start))
    };
    clock_move_response(&clock, result)
}

fn legacy_move_plan(
    state: &ControlState,
    body: &Value,
    kind: MoveKind,
    start: LogicalInstant,
) -> Result<(LogicalInstant, bool), String> {
    let (target, negative_advance) = if kind == MoveKind::Advance {
        let duration = legacy_advance_duration(body)?;
        let target = start
            .checked_add(duration)
            .ok_or("INVALID_ARGUMENT : clock overflow")?;
        (target, duration.as_nanos() < 0)
    } else {
        (absolute_move_target(body)?, false)
    };
    if let Some(functions) = &state.functions {
        functions.validate_clock_target(target)?;
    }
    if negative_advance {
        return Err(format!(
            "INVALID_ARGUMENT : {}",
            ClockError::NegativeDuration
        ));
    }
    let allow_backwards = kind == MoveKind::Set
        && body
            .get("allowBackwards")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    Ok((target, allow_backwards))
}

fn clock_move_response(
    clock: &VirtualClock,
    result: Result<LogicalInstant, MoveFromSampleError<String>>,
) -> JsonResponse {
    match result {
        Ok(target) => ok(clock_json(clock, Some(target))),
        Err(MoveFromSampleError::Plan(message)) => error(400, &message),
        Err(MoveFromSampleError::Clock(e)) => error(400, &format!("INVALID_ARGUMENT : {e}")),
    }
}

/// `clock:resume`: let the clock follow real time from the instant now, or, with
/// `syncToRealTime`, from the wall clock's instant, which is a set and refuses to go backwards
/// unless `allowBackwards` says so.
fn resume_route(state: &ControlState, clock: &mut VirtualClock, body: &Value) -> JsonResponse {
    // Both HTTP entry points read an empty POST as `{}`; any other non-object, a literal `null`
    // included, is refused.
    if !body.is_object() {
        return error(400, "INVALID_ARGUMENT : the body must be a JSON object");
    }
    let flag = |name: &str| match body.get(name) {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("INVALID_ARGUMENT : {name} must be a boolean")),
    };
    let (sync, allow_backwards) = match (flag("syncToRealTime"), flag("allowBackwards")) {
        (Ok(sync), Ok(allow)) => (sync, allow),
        (Err(message), _) | (_, Err(message)) => return error(400, &message),
    };
    let result = if sync {
        // One reading: the target, the comparison and the anchor the clock runs from.
        let Some(wall) = clock.read_wall() else {
            return error(
                400,
                "FAILED_PRECONDITION : this clock has no wall clock to sync to",
            );
        };
        if let Some(functions) = &state.functions {
            if let Err(message) = functions.validate_clock_target(wall.instant) {
                return error(400, &message);
            }
        }
        clock.resume_at_wall(wall, allow_backwards)
    } else {
        clock.resume()
    };
    match result {
        Ok(()) => ok(clock_json(clock, None)),
        Err(e @ fireemu_core_session::clock::ClockError::NoTimeSource) => {
            error(400, &format!("FAILED_PRECONDITION : {e}"))
        }
        Err(e) => error(400, &format!("INVALID_ARGUMENT : {e}")),
    }
}

#[cfg(test)]
mod capability_manifest_tests {
    use super::CapabilityManifest;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn a_lazy_manifest_is_loaded_once_on_first_read() {
        let loads = Arc::new(AtomicUsize::new(0));
        let observed = loads.clone();
        let manifest = CapabilityManifest::lazy(move || {
            observed.fetch_add(1, Ordering::SeqCst);
            json!({"schemaVersion": 1})
        });

        assert_eq!(loads.load(Ordering::SeqCst), 0);
        assert_eq!(manifest.value(), json!({"schemaVersion": 1}));
        assert_eq!(manifest.value(), json!({"schemaVersion": 1}));
        assert_eq!(loads.load(Ordering::SeqCst), 1);
    }

    fn browser_guard_test_state() -> super::ControlState {
        use fireemu_core_rules::runtime::RulesetSlot;
        use fireemu_core_session::clock::VirtualClock;
        use fireemu_core_types::edition::FirestoreEdition;
        use fireemu_core_types::time::LogicalInstant;
        use std::sync::{Mutex, RwLock};

        super::ControlState {
            clock: Arc::new(Mutex::new(VirtualClock::new(
                LogicalInstant::from_unix_seconds(1_700_000_000),
            ))),
            require_demo_prefix: true,
            edition: FirestoreEdition::Standard,
            capabilities: json!({"schemaVersion": 1}).into(),
            rules: Arc::new(RulesetSlot::default()),
            database_rules: std::collections::BTreeMap::new(),
            runtime_database_rules: Arc::new(std::sync::RwLock::new(
                std::collections::BTreeMap::new(),
            )),
            storage_rules: Arc::new(crate::storage::StorageRulesRegistry::default()),
            reset_hooks: Vec::new(),
            functions: None,
            broker: None,
            control_token: "secret-token".to_owned(),
            app_check: None,
            firestore_listen_expiry: None,
            firestore_missing_indexes: None,
            rules_replay: None,
            require_control_token: false,
            remote_config: crate::remote_config::RemoteConfigSettings::default(),
            calendar_zones: None,
            barrier: None,
            snapshot_hooks: Vec::new(),
            snapshots: Mutex::new(std::collections::BTreeMap::new()),
            faults: Some(Arc::new(fireemu_core_session::fault::FaultRegistry::new())),
            text_indexes: Arc::new(Mutex::new(
                fireemu_core_firestore::text_index::TextIndexCatalog::default(),
            )),
            default_project: "demo-test".to_owned(),
            tenancy: Arc::new(RwLock::new(fireemu_core_session::tenancy::Tenancy::new(
                "demo-test",
            ))),
            sessions: Mutex::new(std::collections::BTreeMap::from([(
                "default".to_owned(),
                "demo-test".to_owned(),
            )])),
            project_hooks: None,
            resource_hooks: Vec::new(),
        }
    }

    #[test]
    fn browser_metadata_without_origin_requires_control_token_on_privileged_and_diagnostics_routes()
    {
        use super::{browser_guard, diagnostics_guard};
        use crate::identity_toolkit::RequestHeaders;

        let state = browser_guard_test_state();
        let browser_no_origin = RequestHeaders {
            browser_metadata: true,
            ..RequestHeaders::default()
        };
        let browser_with_token = RequestHeaders {
            browser_metadata: true,
            authorization: Some("Bearer secret-token".to_owned()),
            ..RequestHeaders::default()
        };
        let process_no_metadata = RequestHeaders::default();

        // Privileged write without Origin but with browser metadata must be refused without token.
        assert_eq!(
            browser_guard(
                &state,
                "POST",
                "/v1/sessions/default/reset",
                &browser_no_origin
            )
            .map(|r| r.status),
            Some(403)
        );
        assert!(browser_guard(
            &state,
            "POST",
            "/v1/sessions/default/reset",
            &browser_with_token
        )
        .is_none());
        assert!(browser_guard(
            &state,
            "POST",
            "/v1/sessions/default/reset",
            &process_no_metadata
        )
        .is_none());

        // Non-privileged GET without Origin remains allowed for loopback browser metadata.
        assert!(browser_guard(&state, "GET", "/v1/sessions/default", &browser_no_origin).is_none());

        // Diagnostics routes require token when browser metadata is present, even without Origin.
        for path in [
            "/v1/sessions/default/resources",
            "/v1/sessions/default/rules/requests",
            "/v1/sessions/default/firestore/missingIndexes",
            "/v1/sessions/default/functions/history",
            "/v1/sessions/default/functions/logs",
        ] {
            assert_eq!(
                browser_guard(&state, "GET", path, &browser_no_origin).map(|r| r.status),
                Some(403),
                "browser_guard should refuse {path}"
            );
            assert_eq!(
                diagnostics_guard(&state, path, &browser_no_origin).map(|r| r.status),
                Some(403),
                "diagnostics_guard should refuse {path}"
            );
            assert!(
                browser_guard(&state, "GET", path, &browser_with_token).is_none(),
                "browser_guard should admit {path} with token"
            );
            assert!(
                diagnostics_guard(&state, path, &browser_with_token).is_none(),
                "diagnostics_guard should admit {path} with token"
            );
            assert!(
                diagnostics_guard(&state, path, &process_no_metadata).is_none(),
                "diagnostics_guard should admit {path} for process"
            );
        }
    }
}
