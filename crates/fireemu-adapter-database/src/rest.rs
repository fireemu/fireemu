//! The REST API: `GET`, `PUT`, `POST`, `PATCH` and `DELETE` on `.json` URLs, `ETag`s and
//! `if-match`, the output options, queries, and event streams (`Accept: text/event-stream`).
//!
//! Every answer and refusal follows what the official emulator (firebase-database-emulator
//! v4.11.2, the jar firebase-tools 15.28.2 runs) answers to the same request; the lane's
//! exploration logs hold those answers. Production has not been observed yet.
//!
//! Not followed: the official emulator streams null written to an absent child to a query
//! stream whose range holds the child's key; a query stream here receives such a null only
//! when its view changes, which matches the official emulator for a full limit window.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use fireemu_core_database::hash::etag;
use fireemu_core_database::key::validate_key;
use fireemu_core_database::node::VALUE_KEY;
use fireemu_core_database::path::PRIORITY_KEY;
use fireemu_core_database::push_id::PushIdGenerator;
use fireemu_core_database::rules::ReadKind;
use fireemu_core_database::server_value::{
    has_server_value, resolve, stored_priority, SERVER_VALUE_KEY,
};
use fireemu_core_database::{
    Content, DatabaseError, ErrorKind, Format, Json, Limits, Node, Path, Priority, QueryParams,
    ServerValueContext, Tree,
};
use fireemu_core_types::admission::EventAdmissionError;

use crate::access::{Access, LoadedRules, WriteOp};
pub use crate::access::{Credentials, IdTokenVerifier};
use crate::body_text::decode_as_official;
use crate::json_parse::{
    parse_member_union, parse_node, parse_noting_irregular, parse_official_members,
    parse_with_keys_replacing, KeyAt, Read,
};
use crate::json_text::{
    output_json, priority_at, render, render_ordered, value_at, written_priority_at, Ordered,
    ParseError, Style,
};
use crate::listen::Listen;
use crate::namespace::route;
use crate::on_disconnect::Pending;
use crate::request::{self, Location, Output, Refusal, ShallowPage};

/// Where a request comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    /// A loopback address.
    Loopback,
    /// Any other host.
    Remote,
}

/// The refusal of a loopback-only route to another host, the same as Fireemu's Firestore and
/// Storage rules routes give.
pub const REMOTE_REFUSAL: &str = "this route answers loopback peers only: network.allowNonLoopbackHosts exposes the emulators, not the control API, rule loading, data clearing or App Check debug-token management";

/// An HTTP request as the REST layer sees it.
#[derive(Debug, Clone, Default)]
pub struct HttpRequest {
    /// The method.
    pub method: String,
    /// The path and query (`/a/b.json?ns=x`).
    pub target: String,
    /// The headers, `Host` included.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// An HTTP response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// The headers.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// One server-sent event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// The event name (`put`, `patch`, `keep-alive`).
    pub event: String,
    /// The data line.
    pub data: String,
}

impl SseEvent {
    /// The `keep-alive` event the server sends while nothing changes.
    pub fn keep_alive() -> Self {
        Self {
            event: "keep-alive".to_owned(),
            data: "null".to_owned(),
        }
    }

    /// The `cancel` event that ends a stream the rules no longer allow to read.
    pub fn cancel() -> Self {
        Self {
            event: "cancel".to_owned(),
            data: "Permission denied".to_owned(),
        }
    }

    /// Whether this is the `cancel` event, after which the stream ends.
    pub fn is_cancel(&self) -> bool {
        self.event == "cancel"
    }

    /// The event as stream text.
    pub fn to_text(&self) -> String {
        format!("event: {}\ndata: {}\n\n", self.event, self.data)
    }
}

/// What a request produced.
#[derive(Debug)]
pub enum Handled {
    /// A complete response, and the events it caused on open streams.
    Response {
        /// The response.
        response: HttpResponse,
        /// Events for open streams, by subscription id.
        events: Vec<(u64, SseEvent)>,
    },
    /// A new event stream.
    Stream {
        /// The subscription id.
        id: u64,
        /// The response head.
        response: HttpResponse,
        /// The first event.
        initial: SseEvent,
    },
}

/// How requests are authorized while no rules are loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RulesMode {
    /// Everything is allowed (emulator and strict, ledger 1471 Q4).
    #[default]
    AllowAll,
    /// Everything but the owner credential is denied (productionExact, ledger 1471 Q4).
    DenyAll,
}

/// The limits the served database writes with and imports are checked against.
pub const WRITE_LIMITS: Limits = Limits::PRODUCTION;

/// Options of the REST layer.
#[derive(Debug, Clone)]
pub struct RestOptions {
    /// The namespace of requests that name none (`fake-server` in the official emulator).
    pub default_namespace: String,
    /// Authorization without rules.
    pub rules: RulesMode,
    /// Write limits.
    pub limits: Limits,
    /// The longest realtime message, split frames joined (the SDKs' 16 MB write limit).
    pub realtime_message_bytes: usize,
    /// How credentials are read (the profile's administrators and ID-token checks).
    pub credentials: Credentials,
    /// Whether `/.inspect/databases.json` answers only the owner credential (strict and a
    /// locked database); the official emulator answers anyone.
    pub inspect_needs_owner: bool,
    /// The strict profile: where production was recorded answering otherwise than the
    /// official emulator (the `writeSizeLimit` refusal text, a malformed percent escape in the
    /// path), answer as production did. The emulator profile answers as the official emulator.
    pub production_shapes: bool,
}

impl Default for RestOptions {
    fn default() -> Self {
        Self {
            default_namespace: "fake-server".to_owned(),
            rules: RulesMode::AllowAll,
            limits: WRITE_LIMITS,
            realtime_message_bytes: 16 * 1024 * 1024,
            credentials: Credentials::default(),
            inspect_needs_owner: false,
            production_shapes: false,
        }
    }
}

const PARSE_ERROR: &str = "Invalid data; couldn't parse JSON object, array, or value.";
const PATCH_ERROR: &str =
    "Invalid data; couldn't parse JSON object. Are you sending a JSON object with valid key names?";
const ALLOWED_METHODS: &str = "OPTIONS,GET,POST,PUT,DELETE,PATCH";

#[derive(Debug)]
struct Namespace {
    tree: Tree,
}

/// An open event stream.
#[derive(Debug)]
struct Subscription {
    namespace: String,
    path: Path,
    query: Option<QueryParams>,
    /// Who opened it, for the rules when they change.
    access: Access,
    format: Format,
    /// The view last sent.
    last: Json,
}

/// A checked request, ready to execute.
struct Call<'a> {
    namespace: String,
    path: Path,
    output: Output,
    want_etag: bool,
    condition: Option<Condition<'a>>,
    context: ServerValueContext,
    access: Access,
    disable_triggers: bool,
}

/// A conditional request header.
#[derive(Clone, Copy)]
enum Condition<'a> {
    /// `if-match`: write only when the current `ETag` is this one.
    Match(&'a str),
    /// `if-none-match`: read or write only when the current `ETag` is another one.
    NoneMatch(&'a str),
}

/// One entry of a `PATCH` body.
struct PatchEntry {
    key: String,
    path: Path,
    value: Json,
}

/// What a write changed, for the event streams and the realtime listens.
pub(crate) enum Change {
    /// A value was replaced at a path.
    Put {
        /// The written path.
        path: Path,
        /// Whether the write counts for the realtime listens (see [`Database::effective`]).
        effective: bool,
    },
    /// A multipath update at a base path, its entries in the order they were sent.
    Patch {
        /// The base path.
        base: Path,
        /// The entries.
        entries: Vec<Patched>,
    },
}

impl Change {
    /// Whether any written path can affect the stream's stored view. SSE compares numeric
    /// forms even when a value is equal, so it must not use the realtime effective flag.
    fn overlaps_view(&self, location: &Path) -> bool {
        match self {
            Change::Put { path, .. } => location.contains(path) || path.contains(location),
            Change::Patch { base, entries } => {
                let Some(suffix) = location.keys().strip_prefix(base.keys()) else {
                    return !entries.is_empty() && location.contains(base);
                };
                entries.iter().any(|entry| {
                    let relative = entry.path.keys();
                    relative.starts_with(suffix) || suffix.starts_with(relative)
                })
            }
        }
    }

    /// Whether an effective part of the write lies at, above or below `location`.
    pub(crate) fn touches(&self, location: &Path) -> bool {
        let related = |path: &Path| location.contains(path) || path.contains(location);
        match self {
            Change::Put { path, effective } => *effective && related(path),
            Change::Patch { base, entries } => entries
                .iter()
                .any(|entry| entry.effective && related(&base.join(&entry.path))),
        }
    }
}

/// One entry of a multipath update.
pub(crate) struct Patched {
    /// The entry's path, relative to the base.
    pub path: Path,
    /// The entry's key as it was sent (`a/x`, or `/a/x` or `a//x`, which the server hashes as written).
    pub key: String,
    /// Whether the entry counts for the realtime listens.
    pub effective: bool,
}

/// The entries of a multi-path write in the order the official emulator hands them out (see
/// [`crate::scala_map`]), from the order they were sent in.
pub(crate) fn in_write_order(entries: Vec<Patched>) -> Vec<Patched> {
    let raw: Vec<String> = entries.iter().map(|entry| entry.key.clone()).collect();
    let paths: Vec<Vec<String>> = entries
        .iter()
        .map(|entry| entry.path.keys().to_vec())
        .collect();
    permute_entries(entries, crate::scala_map::write_order(&raw, &paths))
}

fn permute_entries(entries: Vec<Patched>, order: Vec<usize>) -> Vec<Patched> {
    let mut slots: Vec<Option<Patched>> = entries.into_iter().map(Some).collect();
    order
        .into_iter()
        .filter_map(|at| slots[at].take())
        .collect()
}

/// The namespaces a session owns, as a snapshot captured them: each namespace that held
/// data, and the ones an import filled (exported even while empty).
#[derive(Debug, Clone, Default)]
pub struct NamespacesSnapshot {
    trees: BTreeMap<String, Tree>,
    imported: BTreeSet<String>,
}

impl NamespacesSnapshot {
    /// A cheap, saturating estimate of the heap bytes the snapshot retains.
    pub fn retained_bytes(&self) -> u64 {
        let names = self.trees.keys().chain(&self.imported);
        names.fold(
            self.trees.values().fold(0u64, |bytes, tree| {
                bytes.saturating_add(tree.retained_bytes())
            }),
            |bytes, name| bytes.saturating_add(name.len() as u64),
        )
    }
}

/// Every namespace of one emulator.
#[derive(Debug)]
pub struct Database {
    options: RestOptions,
    change_sink: Option<std::sync::Arc<dyn crate::changes::ChangeSink>>,
    next_change: u64,
    /// One generator for the whole server, so push ids increase across namespaces.
    push_ids: PushIdGenerator,
    namespaces: BTreeMap<String, Namespace>,
    /// The namespaces filled by an import, exported even when they hold nothing.
    imported: std::collections::BTreeSet<String>,
    indexes: BTreeMap<String, BTreeMap<Path, BTreeSet<String>>>,
    subscriptions: BTreeMap<u64, Subscription>,
    next_subscription: u64,
    /// The listens of realtime connections, in the order they were made.
    listens: BTreeMap<u64, Listen>,
    next_listen: u64,
    /// Data messages for realtime connections, `(client, frame)`, not yet delivered.
    pushes: Vec<(u64, String)>,
    /// Realtime connections opened so far.
    clients: u64,
    /// Connection errors reported so far.
    errors: u64,
    /// The `SplitMix64` state realtime session ids are drawn from.
    session_rng: u64,
    /// Stream events caused outside a request (a reset), not yet delivered.
    events: Vec<(u64, SseEvent)>,
    /// Called when pushes or events wait outside a request, so the server delivers them.
    waker: Waker,
    clock: ServerClock,
    /// The writes each realtime connection registered for its end, with its namespace.
    on_disconnect: BTreeMap<u64, (String, Pending)>,
    deferred_disconnects: std::collections::VecDeque<DeferredDisconnect>,
    /// The rules loaded per namespace.
    rules: BTreeMap<String, LoadedRules>,
    /// Who each realtime connection is (anonymous until it authenticates).
    client_access: BTreeMap<u64, Access>,
}

#[derive(Debug)]
struct DeferredDisconnect {
    namespace: String,
    pending: Pending,
    access: Access,
}

/// The server's callback for messages that wait outside a request.
#[derive(Clone, Default)]
struct Waker(Option<std::sync::Arc<dyn Fn() + Send + Sync>>);

/// The server time for changes made outside a request (a session reset or restore): the
/// server's clock once it serves, the system clock before.
#[derive(Clone, Default)]
struct ServerClock(Option<std::sync::Arc<dyn Fn() -> i64 + Send + Sync>>);

impl ServerClock {
    fn now(&self) -> i64 {
        match &self.0 {
            Some(clock) => clock(),
            None => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
        }
    }
}

impl std::fmt::Debug for ServerClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "ServerClock(set)"
        } else {
            "ServerClock(system)"
        })
    }
}

impl std::fmt::Debug for Waker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "Waker(set)"
        } else {
            "Waker(none)"
        })
    }
}

impl Database {
    /// Reports retained namespaces, estimated tree bytes, and active SSE/realtime listeners
    /// for runtime resource diagnostics (`GET /v1/sessions/{s}/resources`).
    #[must_use]
    pub fn resources(
        &self,
        owns_namespace: impl Fn(&str) -> bool,
        budget: fireemu_core_types::resources::RootBudget,
    ) -> fireemu_core_types::resources::ServiceResources {
        use fireemu_core_types::resources::{
            Gauge, Measure, RetentionRoot, ServiceResources, Unit,
        };
        let mut namespace_count = 0_u64;
        let mut retained_bytes = 0_u64;
        for (name, namespace) in &self.namespaces {
            if !owns_namespace(name) {
                continue;
            }
            namespace_count = namespace_count.saturating_add(1);
            retained_bytes = retained_bytes
                .saturating_add(namespace.tree.retained_bytes())
                .saturating_add(u64::try_from(name.len()).unwrap_or(u64::MAX));
        }
        let mut roots = Vec::new();
        let mut sse_count = 0_u64;
        for (id, sub) in &self.subscriptions {
            if !owns_namespace(&sub.namespace) {
                continue;
            }
            sse_count = sse_count.saturating_add(1);
            roots.push(RetentionRoot {
                kind: "sse_subscription".to_owned(),
                id: format!("{}:{id}", sub.namespace),
                count: 1,
                bytes: 0,
                outstanding: true,
            });
        }
        let mut listen_count = 0_u64;
        for (id, listen) in &self.listens {
            if !owns_namespace(&listen.namespace) {
                continue;
            }
            listen_count = listen_count.saturating_add(1);
            roots.push(RetentionRoot {
                kind: "realtime_listen".to_owned(),
                id: format!("{}:{id}", listen.namespace),
                count: 1,
                bytes: 0,
                outstanding: true,
            });
        }
        ServiceResources {
            service: "database".to_owned(),
            gauges: vec![
                Gauge::logical("namespaces", Unit::Count, namespace_count, None),
                Gauge {
                    id: "retained.bytes".to_owned(),
                    measure: Measure::Estimate,
                    unit: Unit::Bytes,
                    current: retained_bytes,
                    limit: None,
                    reclaimable: 0,
                },
                Gauge::logical("sse.subscriptions", Unit::Count, sse_count, None),
                Gauge::logical("realtime.listens", Unit::Count, listen_count, None),
            ],
            refusals: Vec::new(),
            roots: budget.bound(roots),
        }
    }

    /// An empty database; push ids draw their randomness from `seed`.
    pub fn new(options: RestOptions, seed: u64) -> Self {
        Self {
            options,
            change_sink: None,
            next_change: 1,
            push_ids: PushIdGenerator::new(seed),
            namespaces: BTreeMap::new(),
            imported: std::collections::BTreeSet::new(),
            indexes: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            next_subscription: 1,
            listens: BTreeMap::new(),
            next_listen: 1,
            pushes: Vec::new(),
            clients: 0,
            errors: 0,
            session_rng: seed ^ 0x5EED_5E55_1011_D5ED,
            events: Vec::new(),
            waker: Waker::default(),
            clock: ServerClock::default(),
            on_disconnect: BTreeMap::new(),
            deferred_disconnects: std::collections::VecDeque::new(),
            rules: BTreeMap::new(),
            client_access: BTreeMap::new(),
        }
    }

    /// Installs the coupled Functions event sink before serving writes.
    pub fn set_change_sink(&mut self, sink: std::sync::Arc<dyn crate::changes::ChangeSink>) {
        self.change_sink = Some(sink);
    }

    pub(crate) fn commit_set(
        &mut self,
        namespace: &str,
        path: &Path,
        value: &Json,
        context: ServerValueContext,
        principal: crate::changes::Principal,
    ) -> Result<Option<Node>, crate::changes::ChangeError> {
        self.commit_change(namespace, path, context, principal, |tree| {
            tree.set(path, value, context)
        })
    }

    pub(crate) fn commit_update(
        &mut self,
        namespace: &str,
        path: &Path,
        entries: &[(String, Json)],
        context: ServerValueContext,
        principal: crate::changes::Principal,
    ) -> Result<(), crate::changes::ChangeError> {
        self.commit_change(namespace, path, context, principal, |tree| {
            tree.update(path, entries, context)
        })
    }

    /// Applies `operation`, a set or an update at `path`, coupling it to the change sink when
    /// the sink watches what it can change.
    fn commit_change<R>(
        &mut self,
        namespace: &str,
        path: &Path,
        context: ServerValueContext,
        principal: crate::changes::Principal,
        operation: impl FnOnce(&mut Tree) -> Result<R, DatabaseError>,
    ) -> Result<R, crate::changes::ChangeError> {
        // A `.priority` path sets the priority of its parent.
        let scope = if path.is_priority() {
            path.parent().unwrap_or_default()
        } else {
            path.clone()
        };
        let sink = self
            .change_sink
            .clone()
            .filter(|sink| sink.interested(namespace) && sink.affects(namespace, &scope));
        if sink.is_none() {
            return operation(self.tree_mut(namespace))
                .map_err(crate::changes::ChangeError::Database);
        }
        let next = self.next_change.checked_add(1).ok_or_else(|| {
            crate::changes::ChangeError::Admission(
                fireemu_core_types::admission::EventAdmissionError::Unavailable(
                    "RTDB event source sequence exhausted".to_owned(),
                ),
            )
        })?;
        let change = crate::changes::ChangeContext {
            namespace: namespace.to_owned(),
            sequence: self.next_change,
            now_millis: context.now_millis,
            principal,
        };
        let tree = self.tree_mut(namespace);
        let (result, candidate) =
            crate::changes::prepare_within(tree, &scope, change, sink.as_deref(), operation)?;
        candidate.commit();
        self.next_change = next;
        Ok(result)
    }

    /// The tree of `namespace`, if it was ever used.
    pub fn tree(&self, namespace: &str) -> Option<&Tree> {
        self.namespaces.get(namespace).map(|ns| &ns.tree)
    }

    /// Declares the index `.indexOn: spec` at `path` of `namespace` (a child path, or
    /// `.value`). The rules (RTDB-03) will declare them; tests declare them directly.
    pub fn declare_index(&mut self, namespace: &str, path: &Path, spec: &str) {
        self.indexes
            .entry(namespace.to_owned())
            .or_default()
            .entry(path.clone())
            .or_default()
            .insert(spec.to_owned());
    }

    /// Closes an event stream.
    pub fn unsubscribe(&mut self, id: u64) {
        self.subscriptions.remove(&id);
    }

    /// `/.settings/rules.json`: an administrator reads or loads the rules of the namespace.
    /// Who a request is. The strict profile refuses a credential that names no one, as a
    /// denial.
    fn access(
        &self,
        request: &HttpRequest,
        params: &BTreeMap<String, String>,
        namespace: &str,
        streaming: bool,
        data_read: bool,
        now_millis: i64,
    ) -> Result<Access, Refusal> {
        let authorization = request.header("Authorization");
        let credentials = &self.options.credentials;
        Access::from_rest(authorization, params, credentials, namespace, now_millis).or_else(|_| {
            // What production answered in the G10 recording, for a data read that is not an
            // event stream and only under the strict profile. An opaque `auth=` token names no
            // one: the request is unauthenticated, so the Rules decide (a public path is read,
            // a protected one is refused) and no identity is granted. An access token other than
            // the owner's is an unauthorized request.
            if credentials.strict && data_read && !streaming {
                if Access::is_unauthorized_token(authorization, params, credentials) {
                    return Err(Refusal::new(401, "Unauthorized request."));
                }
                if Access::is_opaque_auth(authorization, params) {
                    return Ok(Access::Anonymous);
                }
            }
            Err(read_refused(streaming))
        })
    }

    fn settings(
        &mut self,
        raw_path: &str,
        method: &str,
        namespace: &str,
        access: &Access,
        request: &HttpRequest,
        now_millis: i64,
    ) -> Result<Handled, Refusal> {
        let administrator = match access {
            Access::Owner => true,
            Access::Admin => self.options.rules == RulesMode::AllowAll,
            _ => false,
        };
        if !administrator || raw_path.trim_matches('/') != ".settings/rules.json" {
            return Err(Refusal::new(403, "Permission denied."));
        }
        match method {
            "GET" => Ok(respond(HttpResponse {
                status: 200,
                headers: json_headers(),
                body: self.rules_text(namespace).into_bytes(),
            })),
            "PUT" => {
                let ParsedRules { text, compiled } =
                    parse_rules_text(String::from_utf8_lossy(&request.body).into_owned());
                match compiled {
                    Ok(rules) => Ok(self.finish_rules_put(namespace, &text, rules, now_millis)),
                    Err(detail) => Err(Refusal::bad(detail)),
                }
            }
            _ => Err(Refusal::new(405, "Unsupported request type")),
        }
    }

    /// Checks peer, routing, and administrator authorization for a `PUT /.settings/rules.json`
    /// request while holding the database lock, returning the resolved namespace on success so
    /// the caller can drop the lock before compiling the rules file.
    pub(crate) fn authorize_rules_put(
        &mut self,
        request: &HttpRequest,
        now_millis: i64,
        peer: Peer,
    ) -> Result<String, HttpResponse> {
        let (raw_path, params) = request::split_target(&request.target);
        if peer == Peer::Remote {
            return Err(refusal_response(&Refusal::new(403, REMOTE_REFUSAL)));
        }
        if !fireemu_core_types::codec::percent_escapes_are_well_formed(&request.target) {
            return Err(malformed_escape(
                &request.target,
                self.options.production_shapes,
            ));
        }
        let authorization_count = request
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
            .count();
        if let Err(refusal) = request::check_ambiguity(&request.target, authorization_count) {
            return Err(refusal_response(&refusal));
        }
        let namespace = route(
            params.get("ns").map(String::as_str),
            request.header("Host"),
            &self.options.default_namespace,
        )
        .map_err(|_| refusal_response(&Refusal::new(403, "Invalid Firebase database name")))?;
        let streaming = request
            .header("Accept")
            .is_some_and(|v| v.contains("text/event-stream"));
        let access = self
            .access(request, &params, &namespace, streaming, false, now_millis)
            .map_err(|refusal| refusal_response(&refusal))?;
        let location = request::location(raw_path, true, &self.options.limits)
            .map_err(|refusal| refusal_response(&refusal))?;
        if !matches!(location, Location::Settings) {
            return Err(refusal_response(&Refusal::new(403, "Permission denied.")));
        }
        let administrator = match access {
            Access::Owner => true,
            Access::Admin => self.options.rules == RulesMode::AllowAll,
            _ => false,
        };
        if !administrator || raw_path.trim_matches('/') != ".settings/rules.json" {
            return Err(refusal_response(&Refusal::new(403, "Permission denied.")));
        }
        Ok(namespace)
    }

    /// Installs rules compiled outside the database lock and builds the `PUT /.settings/rules.json`
    /// response with any stream revocation events.
    pub(crate) fn finish_rules_put(
        &mut self,
        namespace: &str,
        text: &str,
        rules: fireemu_core_database::rules::Rules,
        now_millis: i64,
    ) -> Handled {
        let events = self.install_compiled_rules(namespace, text, rules, now_millis);
        Handled::Response {
            response: HttpResponse {
                status: 200,
                headers: json_headers(),
                body: br#"{"status":"ok"}"#.to_vec(),
            },
            events,
        }
    }

    pub(crate) fn loaded_rules(&self, namespace: &str) -> Option<&LoadedRules> {
        self.rules.get(namespace)
    }

    pub(crate) fn store_rules(&mut self, namespace: &str, loaded: LoadedRules) {
        self.rules.insert(namespace.to_owned(), loaded);
    }

    pub(crate) fn store_client_access(&mut self, client: u64, access: Access) {
        self.client_access.insert(client, access);
    }

    /// Who a realtime connection is.
    pub(crate) fn client_access(&self, client: u64) -> Access {
        self.client_access
            .get(&client)
            .cloned()
            .unwrap_or(Access::Anonymous)
    }

    /// The realtime listens of `namespace`: id, connection, location and query.
    pub(crate) fn listen_entries(
        &self,
        namespace: &str,
    ) -> Vec<(u64, u64, Path, Option<QueryParams>)> {
        self.listens
            .iter()
            .filter(|(_, l)| l.namespace == namespace)
            .map(|(id, l)| (*id, l.client, l.path.clone(), l.query.clone()))
            .collect()
    }

    pub(crate) fn drop_listen(&mut self, id: u64) {
        self.listens.remove(&id);
    }

    /// Queues a data message for a realtime connection.
    pub(crate) fn push_raw(&mut self, client: u64, frame: String) {
        self.pushes.push((client, frame));
    }

    /// The event streams of `namespace`: id, location, query and who opened them.
    pub(crate) fn subscription_entries(
        &self,
        namespace: &str,
    ) -> Vec<(u64, Path, Option<QueryParams>, Access)> {
        self.subscriptions
            .iter()
            .filter(|(_, s)| s.namespace == namespace)
            .map(|(id, s)| (*id, s.path.clone(), s.query.clone(), s.access.clone()))
            .collect()
    }

    /// Asks the server to deliver what waits outside a request.
    pub(crate) fn wake(&self) {
        if let Some(waker) = &self.waker.0 {
            waker();
        }
    }

    /// The number of open event streams.
    pub fn subscription_count(&self) -> usize {
        self.subscriptions.len()
    }

    /// Handles one request at the server time `now_millis`.
    pub fn handle(&mut self, request: &HttpRequest, now_millis: i64) -> Handled {
        self.handle_parsed(ParsedRequest::new(request), now_millis)
    }

    /// Handles one request whose body was parsed beforehand with [`ParsedRequest::new`], so
    /// the parse can run outside the database lock.
    pub fn handle_parsed(&mut self, request: ParsedRequest<'_>, now_millis: i64) -> Handled {
        self.handle_from(request, now_millis, Peer::Loopback)
    }

    /// [`Database::handle_parsed`] for a request from `peer`: the rules route answers
    /// loopback peers only (ruling 17).
    pub fn handle_from(
        &mut self,
        parsed_request: ParsedRequest<'_>,
        now_millis: i64,
        peer: Peer,
    ) -> Handled {
        let request = parsed_request.request;
        let refused = (peer == Peer::Remote)
            .then(|| request::split_target(&request.target).0)
            .filter(|path| request::names_settings(path));
        if refused.is_some() {
            return Handled::Response {
                response: refusal_response(&Refusal::new(403, REMOTE_REFUSAL)),
                events: Vec::new(),
            };
        }
        if !fireemu_core_types::codec::percent_escapes_are_well_formed(&request.target) {
            return Handled::Response {
                response: malformed_escape(&request.target, self.options.production_shapes),
                events: Vec::new(),
            };
        }
        match self.dispatch(parsed_request, now_millis) {
            Ok(handled) => handled,
            Err(refusal) => Handled::Response {
                response: refusal_response(&refusal),
                events: Vec::new(),
            },
        }
    }

    // One request's path through the checks, in the official emulator's order.
    #[allow(clippy::too_many_lines)]
    fn dispatch(
        &mut self,
        parsed_request: ParsedRequest<'_>,
        now_millis: i64,
    ) -> Result<Handled, Refusal> {
        let ParsedRequest {
            request,
            body: parsed,
            source,
        } = parsed_request;
        let authorization_count = request
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
            .count();
        request::check_ambiguity(&request.target, authorization_count)?;
        let method = request
            .header("X-HTTP-Method-Override")
            .unwrap_or(&request.method)
            .to_ascii_uppercase();
        let (raw_path, params) = request::split_target(&request.target);
        let namespace = route(
            params.get("ns").map(String::as_str),
            request.header("Host"),
            &self.options.default_namespace,
        )
        .map_err(|_| Refusal::new(403, "Invalid Firebase database name"))?;
        if method == "OPTIONS" {
            return Ok(respond(options_response()));
        }
        if !matches!(method.as_str(), "GET" | "PUT" | "POST" | "PATCH" | "DELETE") {
            return Err(Refusal::new(405, "Unsupported request type"));
        }
        let writing = method != "GET";
        let streaming = request
            .header("Accept")
            .is_some_and(|v| v.contains("text/event-stream"));
        // The G10 answers cover a data read that is no event stream in any spelling of the media
        // type (`streaming` itself keeps its case-sensitive reading).
        let event_stream_any_case = request
            .header("Accept")
            .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"));
        let data_read = !writing
            && !event_stream_any_case
            && matches!(
                request::location(raw_path, false, &self.options.limits),
                Ok(Location::Data(_))
            );
        let access = self.access(
            request, &params, &namespace, streaming, data_read, now_millis,
        )?;
        let path = match request::location(raw_path, writing, &self.options.limits)? {
            Location::Data(path) => path,
            Location::Settings => {
                return self.settings(raw_path, &method, &namespace, &access, request, now_millis);
            }
            Location::Inspect(name) => return self.inspect(&method, &name, &namespace, &access),
        };
        if writing {
            request::check_write_size_limit(&params, self.options.production_shapes)?;
        }
        request::check_disable_triggers(&params, writing, request.header("Authorization"))?;
        let condition = condition(request, &method)?;
        let output = request::output(&params, writing)?;
        let read_shape = !writing && (output.shallow || request::has_query(&params));
        // A silent PUT with if-none-match is answered (204, or 412 with the value); a silent
        // read or if-match write is refused, as by the official emulator.
        let silent_refused = output.silent
            && !(method == "PUT" && matches!(condition, Some(Condition::NoneMatch(_))));
        if condition.is_some() && (silent_refused || read_shape) {
            return Err(Refusal::bad(
                "Mixing 'shallow', querying parameters or 'print=silent' and if-match or if-none-match requests is not supported",
            ));
        }
        if writing && request::has_query(&params) {
            return Err(Refusal::bad(
                "Querying related parameters not supported on this request type",
            ));
        }
        let page = if !writing && output.shallow {
            request::shallow_page(&params)?
        } else {
            None
        };
        let query = if writing || output.shallow {
            None
        } else {
            // A conditional read is refused with a query above and ignores `timeout`.
            request::query(
                &params,
                condition.is_none(),
                !self.options.production_shapes,
            )?
        };
        // An event stream whose query only orders loads all the data, and the official
        // emulator follows it as a plain stream: judged without the query, needing no index.
        let query = query.filter(|q| !(streaming && loads_all_data(q)));
        // The rules come before the index (the official emulator's order, review S6).
        let (kind, judged) = read_kind(streaming, output.shallow, query.as_ref());
        if !writing && !self.may_read(&namespace, &path, judged, kind, &access, now_millis) {
            return Err(read_refused(streaming));
        }
        if let Some(query) = &query {
            self.check_index(&namespace, &path, query)?;
        }
        let want_etag = request
            .header("X-Firebase-ETag")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if method == "GET" && streaming {
            return Ok(self.subscribe(namespace, path, query, &output, access));
        }
        let call = Call {
            namespace,
            path,
            output,
            want_etag,
            condition,
            context: ServerValueContext { now_millis },
            access,
            disable_triggers: params
                .get("disableTriggers")
                .is_some_and(|value| value == "true"),
        };
        match method.as_str() {
            "GET" => {
                let tree = &self.namespace(&call.namespace).tree;
                let etag = if let Some(Condition::NoneMatch(tag)) = call.condition {
                    let current = tag_at(tree, &call.path);
                    if current == tag {
                        return Ok(respond(not_modified(
                            &call.output,
                            call.want_etag.then_some(current),
                        )));
                    }
                    Some(current)
                } else {
                    call.want_etag.then(|| tag_at(tree, &call.path))
                };
                Ok(respond(read(
                    tree,
                    &call.path,
                    query.as_ref(),
                    page.as_ref(),
                    &call.output,
                    etag,
                )))
            }
            "PUT" => self.put(
                &call,
                body(request, parsed, self.options.production_shapes)?,
                source,
            ),
            "DELETE" => self.put(
                &call,
                Body {
                    refused_key: None,
                    json: Ok(Json::Null),
                    order: Vec::new(),
                    measured: None,
                },
                source,
            ),
            // The official emulator refuses a push below `.priority` before it validates
            // the body (even an empty one) or reads the rules (review 2026-12-06 M4), and so
            // does production (RTDB-PRIORITY-20261207-01, rows `pp-*`).
            "POST" if call.path.is_priority() => Err(Refusal::bad("Invalid path")),
            "POST" => self.post(
                &call,
                body(request, parsed, self.options.production_shapes)?,
            ),
            _ => self.patch(
                &call,
                body(request, parsed, self.options.production_shapes)?,
            ),
        }
    }

    fn put(
        &mut self,
        call: &Call<'_>,
        body: Body,
        source: RequestSource,
    ) -> Result<Handled, Refusal> {
        let written_paths = [call.path.clone()];
        let before = self.before_write(&call.namespace, &written_paths);
        // A conditional write answers with the value it compares, so it needs the read as
        // well as the write, both checked before the comparison, as the official emulator
        // does (review M1).
        if call.condition.is_some() {
            let now = call.context.now_millis;
            let writable = body.json.as_ref().map_or(true, |value| {
                let op = WriteOp::Set(&call.path, value);
                self.may_write(&call.namespace, &op, &call.access, now)
            });
            if !writable
                || !self.may_read(
                    &call.namespace,
                    &call.path,
                    None,
                    ReadKind::Check,
                    &call.access,
                    now,
                )
            {
                return Err(Refusal::new(401, "Permission denied"));
            }
        }
        let tree = &mut self.namespace(&call.namespace).tree;
        let current = tree.get(&call.path);
        match call.condition {
            Some(Condition::Match(tag)) if tag_at(tree, &call.path) != tag => {
                return Ok(respond(precondition_failed(current, &call.output, true)));
            }
            Some(Condition::NoneMatch(tag)) if tag_at(tree, &call.path) == tag => {
                // The ETag only when asked (X-Firebase-ETag), as the official emulator.
                return Ok(respond(precondition_failed(
                    current,
                    &call.output,
                    call.want_etag,
                )));
            }
            _ => {}
        }
        let value = body.json.map_err(|_| Refusal::bad(PARSE_ERROR))?;
        let op = WriteOp::Set(&call.path, &value);
        if !self.may_write(&call.namespace, &op, &call.access, call.context.now_millis) {
            return Err(Refusal::new(401, "Permission denied"));
        }
        // A root PUT counts the leading slash for direct keys (RTDB-OBS-20261215).
        // Imports must still restore a full-length key written through the URL.
        if let (RequestSource::Http, Json::Object(members)) = (source, &value) {
            if call.path.is_root()
                && members.keys().any(|key| {
                    !key.starts_with('.') && key.len() >= self.options.limits.max_path_bytes
                })
            {
                return Err(Refusal::bad(PARSE_ERROR));
            }
        }
        let node = if call.disable_triggers {
            self.tree_mut(&call.namespace)
                .set(&call.path, &value, call.context)
                .map_err(crate::changes::ChangeError::Database)
        } else {
            self.commit_set(
                &call.namespace,
                &call.path,
                &value,
                call.context,
                call.access.principal(),
            )
        }
        .map_err(|err| change_refusal(&err, || key_refusal(body.refused_key)))?;
        let tree = &self.namespace(&call.namespace).tree;
        // A write that passed if-none-match answers its ETag, as the official emulator and
        // production (RTDB-REST-20261104-01 etag-inm-put) do.
        let want_etag = call.want_etag || matches!(call.condition, Some(Condition::NoneMatch(_)));
        let response = written(
            tree,
            &call.path,
            &value,
            node.as_ref(),
            &call.output,
            want_etag,
        );
        let [path] = written_paths;
        let effective = self.effective(&call.namespace, std::slice::from_ref(&path), before)[0];
        Ok(self.after_write(
            &call.namespace,
            response,
            &Change::Put { path, effective },
            call.context.now_millis,
        ))
    }

    fn post(&mut self, call: &Call<'_>, body: Body) -> Result<Handled, Refusal> {
        let measured = body.measured;
        let value = body.json.map_err(|_| Refusal::bad(PARSE_ERROR))?;
        let id = self
            .push_ids
            .next(u64::try_from(call.context.now_millis).unwrap_or(0));
        let child = call.path.child(&id);
        // The push child is longer than the parsed path: a body the official emulator finds
        // too long there is refused as data before the rules (review 2026-12-06 L6), and so
        // does production (RTDB-PRIORITY-20261207-01, rows `lg-*`), a branch that a repeated
        // key replaces included.
        if !push_fits(&value, &child, &self.options.limits)
            || measured.is_some_and(|measured| !push_fits(&measured, &child, &self.options.limits))
        {
            return Err(Refusal::bad(PARSE_ERROR));
        }
        let op = WriteOp::Set(&child, &value);
        if !self.may_write(&call.namespace, &op, &call.access, call.context.now_millis) {
            return Err(Refusal::new(401, "Permission denied"));
        }
        if call.disable_triggers {
            self.tree_mut(&call.namespace)
                .set(&child, &value, call.context)
                .map_err(crate::changes::ChangeError::Database)
        } else {
            self.commit_set(
                &call.namespace,
                &child,
                &value,
                call.context,
                call.access.principal(),
            )
        }
        .map_err(|err| {
            // Both production (RTDB-OBS-20261215, 2 rounds) and the official emulator (v4.11.2)
            // answer a POST with a forbidden key using the generic parse text.
            change_refusal(&err, || Refusal::bad(PARSE_ERROR))
        })?;
        let name = Json::object([("name", Json::String(id))]);
        // Asked for, the ETag is the new child's (the official emulator).
        let tag = call
            .want_etag
            .then(|| tag_at(&self.namespace(&call.namespace).tree, &child));
        let response = json_response(&name, &call.output, tag);
        // A new child: the write always changes something.
        let change = Change::Put {
            path: child,
            effective: true,
        };
        Ok(self.after_write(&call.namespace, response, &change, call.context.now_millis))
    }

    fn patch(&mut self, call: &Call<'_>, body: Body) -> Result<Handled, Refusal> {
        let entries = patch_entries(body.json, &body.order, &self.options.limits)?;
        let absolute: Vec<Path> = entries.iter().map(|e| call.path.join(&e.path)).collect();
        let before = self.before_write(&call.namespace, &absolute);
        let wire: Vec<(String, Json)> = entries
            .iter()
            .map(|entry| (entry.key.clone(), entry.value.clone()))
            .collect();
        let op = WriteOp::Update(&call.path, &wire);
        if !self.may_write(&call.namespace, &op, &call.access, call.context.now_millis) {
            return Err(Refusal::new(401, "Permission denied"));
        }
        let tree = &mut self.namespace(&call.namespace).tree;
        // The answer echoes the request with its placeholders resolved, read before the
        // update changes what they resolve against.
        let echo =
            (!call.output.silent).then(|| patch_echo(tree, &call.path, &entries, call.context));
        if call.disable_triggers {
            self.tree_mut(&call.namespace)
                .update(&call.path, &wire, call.context)
                .map_err(crate::changes::ChangeError::Database)
        } else {
            self.commit_update(
                &call.namespace,
                &call.path,
                &wire,
                call.context,
                call.access.principal(),
            )
        }
        .map_err(|err| change_refusal(&err, || Refusal::bad(PATCH_ERROR)))?;
        let effective = self.effective(&call.namespace, &absolute, before);
        let entries = entries
            .into_iter()
            .zip(effective)
            .map(|(entry, effective)| Patched {
                path: entry.path,
                key: entry.key,
                effective,
            })
            .collect();
        let (entries, response) = match echo {
            Some(echo) => {
                let response = ordered_response(&echo.ordered(), &call.output, None);
                (permute_entries(entries, echo.order), response)
            }
            None => (
                in_write_order(entries),
                json_response(&Json::Null, &call.output, None),
            ),
        };
        let change = Change::Patch {
            base: call.path.clone(),
            entries,
        };
        Ok(self.after_write(&call.namespace, response, &change, call.context.now_millis))
    }

    fn namespace(&mut self, name: &str) -> &mut Namespace {
        let limits = self.options.limits;
        self.namespaces
            .entry(name.to_owned())
            .or_insert_with(|| Namespace {
                tree: Tree::new(limits),
            })
    }

    fn check_index(
        &self,
        namespace: &str,
        path: &Path,
        query: &QueryParams,
    ) -> Result<(), Refusal> {
        let Some(spec) = request::required_index(&query.order_by) else {
            return Ok(());
        };
        // Loaded rules declare the indexes; without them, what tests declared directly.
        let declared = match self.rules.get(namespace) {
            Some(loaded) => loaded.rules.index_on(path).contains(&spec),
            None => self
                .indexes
                .get(namespace)
                .and_then(|by_path| by_path.get(path))
                .is_some_and(|specs| specs.contains(&spec)),
        };
        if declared {
            return Ok(());
        }
        Err(Refusal::bad(format!(
            "Index not defined, add \".indexOn\": \"{spec}\", for path \"{path}\", to the rules"
        )))
    }

    fn subscribe(
        &mut self,
        namespace: String,
        path: Path,
        query: Option<QueryParams>,
        output: &Output,
        access: Access,
    ) -> Handled {
        let format = if output.export {
            Format::Export
        } else {
            Format::Plain
        };
        let tree = &self.namespace(&namespace).tree;
        let view = view(tree, &path, query.as_ref(), format);
        let initial = put_event(&Path::root(), &view);
        let id = self.next_subscription;
        self.next_subscription += 1;
        self.subscriptions.insert(
            id,
            Subscription {
                namespace,
                path,
                query,
                access,
                format,
                last: view,
            },
        );
        let mut headers = vec![
            header("Content-Type", "text/event-stream; charset=utf-8"),
            header("Cache-Control", "no-cache"),
            header("Access-Control-Allow-Origin", "*"),
        ];
        // Headers precede the eventual cancel. The stream remains live until its existing sender
        // is dropped; then the HTTP connection closes after the complete chunked entity.
        if self.options.credentials.strict {
            headers.push(header("Connection", "close"));
        }
        let response = HttpResponse {
            status: 200,
            headers,
            body: Vec::new(),
        };
        Handled::Stream {
            id,
            response,
            initial,
        }
    }

    fn after_write(
        &mut self,
        namespace: &str,
        response: HttpResponse,
        change: &Change,
        now: i64,
    ) -> Handled {
        let events = self.notify(namespace, change, now);
        Handled::Response { response, events }
    }

    /// The events a committed change in `namespace` causes: first the listens and event
    /// streams whose read the rules no longer allow are cancelled (the official emulator
    /// sends the cancellation instead of the change, review M2), then the others hear it.
    pub(crate) fn notify(
        &mut self,
        namespace: &str,
        change: &Change,
        now: i64,
    ) -> Vec<(u64, SseEvent)> {
        let mut events = if self.loaded_rules(namespace).is_some() {
            self.revoke(namespace, None, now)
        } else {
            Vec::new()
        };
        events.extend(self.notify_views(namespace, change));
        events
    }

    /// `/.inspect/<name>`: `databases.json` lists every namespace a request reached, the one
    /// asked about included, by name (the official emulator's order is its own). Any other
    /// name is not found. With [`RestOptions::inspect_needs_owner`] a request without the
    /// owner credential is refused as a denied read is, before the namespace is created.
    fn inspect(
        &mut self,
        method: &str,
        name: &str,
        namespace: &str,
        access: &Access,
    ) -> Result<Handled, Refusal> {
        if method != "GET" {
            return Err(Refusal::new(405, "Unsupported request type"));
        }
        if !matches!(name, "databases.json" | "coverage.json" | "coverage") {
            return Err(Refusal::new(404, "404 Not Found"));
        }
        if self.options.inspect_needs_owner && *access != Access::Owner {
            return Err(Refusal::new(401, "Permission denied"));
        }
        self.namespace(namespace);
        if name == "coverage.json" {
            let report = render(&self.rules_coverage(namespace), Style::Compact);
            return Ok(respond(HttpResponse {
                status: 200,
                headers: json_headers(),
                body: render(&Json::String(report), Style::Compact).into_bytes(),
            }));
        }
        if name == "coverage" {
            return Ok(respond(HttpResponse {
                status: 200,
                headers: vec![(
                    "Content-Type".to_owned(),
                    "text/html; charset=UTF-8".to_owned(),
                )],
                body: coverage_html(&self.rules_coverage(namespace)).into_bytes(),
            }));
        }
        let names: Vec<Json> = self
            .namespaces
            .keys()
            .map(|name| Json::object([("name", Json::String(name.clone()))]))
            .collect();
        Ok(respond(HttpResponse {
            status: 200,
            headers: json_headers(),
            body: render(&Json::Array(names), Style::Compact).into_bytes(),
        }))
    }

    /// The export of every namespace that holds data or was imported, by name: what
    /// `GET /.json?format=export` answers for it, as firebase-tools writes it to
    /// `database_export/<namespace>.json`.
    pub fn export_texts(&self) -> Vec<(String, String)> {
        self.namespaces
            .iter()
            .filter_map(|(name, namespace)| {
                let root = namespace.tree.get(&Path::root());
                (root.is_some() || self.imported.contains(name)).then(|| {
                    let json = output_json(root, Format::Export);
                    (name.clone(), render(&json, Style::Compact))
                })
            })
            .collect()
    }

    /// Imports `text` into `namespace` as firebase-tools does: `PUT /.json` as the owner with
    /// `disableTriggers=true&writeSizeLimit=unlimited`. Imports accept full-length root keys from URL writes.
    pub fn import_text(&mut self, namespace: &str, text: &str, now: i64) -> Result<(), String> {
        let parsed = (!text.is_empty()).then(|| {
            parse_ordered(
                text,
                Reading {
                    values_from: 0,
                    pushed: false,
                },
            )
        });
        self.import_parsed(namespace, parsed, now)
    }

    fn import_parsed(
        &mut self,
        namespace: &str,
        parsed: Option<ParsedBody>,
        now: i64,
    ) -> Result<(), String> {
        // A valid name needs no escaping in the query; the server keeps it lowercased.
        let namespace = &route(Some(namespace), None, namespace)
            .map_err(|_| "Invalid Firebase database name".to_owned())?;
        let request = HttpRequest {
            method: "PUT".to_owned(),
            target: format!("/.json?ns={namespace}&disableTriggers=true&writeSizeLimit=unlimited"),
            headers: vec![(
                "Authorization".to_owned(),
                format!("Bearer {}", crate::access::OWNER),
            )],
            body: Vec::new(),
        };
        let response = match self.handle_parsed(
            ParsedRequest {
                request: &request,
                body: parsed,
                source: RequestSource::Import,
            },
            now,
        ) {
            Handled::Response { response, .. } => response,
            Handled::Stream { .. } => return Err("unexpected stream".to_owned()),
        };
        if response.status == 200 {
            self.imported.insert(namespace.to_owned());
            return Ok(());
        }
        let body = String::from_utf8_lossy(&response.body).into_owned();
        Err(match crate::json_parse::parse(&body) {
            Ok(Json::Object(map)) => match map.get("error") {
                Some(Json::String(message)) => message.clone(),
                _ => body,
            },
            _ => body,
        })
    }

    /// Installs an import [`prepare_import`] checked, as [`Database::import_text`] would
    /// write its text: the tree replaces the namespace's data (an equal value keeps the
    /// stored form), listeners hear the change, and the namespace counts as imported. A file
    /// with server values is written now, so they resolve against this time and the data.
    pub fn install_import(&mut self, import: PreparedImport, now: i64) -> Result<(), String> {
        let (root, limits) = match import.content {
            ImportContent::Deferred { parsed, .. } => {
                return self.import_parsed(&import.namespace, parsed, now);
            }
            ImportContent::Built { root, limits } => (root, limits),
        };
        if limits != self.options.limits {
            return Err("the import was checked against other write limits".to_owned());
        }
        let paths = [Path::root()];
        let before = self.before_write(&import.namespace, &paths);
        self.namespace(&import.namespace).tree.replace_root(root);
        let effective = self.effective(&import.namespace, &paths, before)[0];
        let [path] = paths;
        // The import request's own stream events: `import_text` leaves them unread too.
        let _ = self.notify(&import.namespace, &Change::Put { path, effective }, now);
        self.imported.insert(import.namespace);
        Ok(())
    }

    /// The events a change in `namespace` causes on the open streams.
    fn notify_views(&mut self, namespace: &str, change: &Change) -> Vec<(u64, SseEvent)> {
        let Some(ns) = self.namespaces.get(namespace) else {
            return Vec::new();
        };
        let mut events = Vec::new();
        for (id, subscription) in &mut self.subscriptions {
            if subscription.namespace != namespace || !change.overlaps_view(&subscription.path) {
                continue;
            }
            let fresh = view(
                &ns.tree,
                &subscription.path,
                subscription.query.as_ref(),
                subscription.format,
            );
            let event = match patch_listing(&ns.tree, subscription, change) {
                Listing::Entries(event) => event,
                // Views compare by form: a number rewritten as 1.0 inside a larger write
                // is an event, as on the official emulator.
                Listing::Whole { counts } => (counts || !fresh.same_form(&subscription.last))
                    .then(|| stream_event(&ns.tree, subscription, change, &fresh)),
            };
            subscription.last = fresh;
            if let Some(event) = event {
                events.push((*id, event));
            }
        }
        // Plain listens go first: an SDK holding the whole location (a query served without
        // its index) then sees each write there before the windows built from it, as the
        // official emulator's order gives it in the cases observed.
        let (plain, windows): (Vec<&mut Listen>, Vec<&mut Listen>) = self
            .listens
            .values_mut()
            .partition(|listen| listen.window.is_none());
        let plain = in_hearing_order(plain, change);
        for listen in plain.into_iter().chain(windows) {
            // A write that touches neither the location nor anything above it sends nothing;
            // its view is not rebuilt either.
            if listen.namespace != namespace || !change.touches(&listen.path) {
                continue;
            }
            let frames = listen.apply_change(&ns.tree, change);
            self.pushes
                .extend(frames.into_iter().map(|frame| (listen.client, frame)));
        }
        events
    }

    /// What `paths` hold before a write, so that [`Database::effective`] can tell afterwards
    /// which of them the write changed; `None`, saving the copies, when no realtime
    /// connection listens to `namespace`.
    pub(crate) fn before_write(&self, namespace: &str, paths: &[Path]) -> Option<Vec<Json>> {
        if !self
            .listens
            .values()
            .any(|listen| listen.namespace == namespace)
            && !self
                .subscriptions
                .values()
                .any(|subscription| subscription.namespace == namespace)
        {
            return None;
        }
        let tree = self.namespaces.get(namespace).map(|ns| &ns.tree);
        Some(
            paths
                .iter()
                .map(|path| tree.map_or(Json::Null, |tree| value_at(tree, path)))
                .collect(),
        )
    }

    /// Which writes to `paths` count for the realtime listens: the official emulator
    /// notifies a write of null always, and any other write only when it changed the value
    /// (numbers compare by value, so 1.0 rewrites 1 without effect).
    pub(crate) fn effective(
        &self,
        namespace: &str,
        paths: &[Path],
        before: Option<Vec<Json>>,
    ) -> Vec<bool> {
        let (Some(before), Some(ns)) = (before, self.namespaces.get(namespace)) else {
            return vec![true; paths.len()];
        };
        paths
            .iter()
            .zip(before)
            .map(|(path, old)| {
                let new = value_at(&ns.tree, path);
                new == Json::Null || new != old
            })
            .collect()
    }

    /// Adds a realtime listen, replacing the client's listen with the same location and
    /// tag. The current value is queued for the client unless `hash` matches it.
    pub(crate) fn add_listen(&mut self, mut listen: Listen, hash: &str) {
        self.remove_listen(listen.client, &listen.path, listen.tag);
        let tree = self.tree_mut(&listen.namespace.clone());
        let (view, current_hash) = listen.initial_view(tree);
        if current_hash != hash {
            self.pushes.push((listen.client, listen.snapshot(&view)));
        }
        if listen.window.is_some() {
            listen.last = view;
        }
        self.listens.insert(self.next_listen, listen);
        self.next_listen += 1;
    }

    /// Removes the client's listen at `path` registered under `tag`.
    pub(crate) fn remove_listen(&mut self, client: u64, path: &Path, tag: Option<i64>) {
        self.listens.retain(|_, listen| {
            !(listen.client == client && listen.path == *path && listen.tag == tag)
        });
    }

    /// Sets what to call when messages wait outside a request (the server delivers them).
    pub fn set_waker(&mut self, waker: std::sync::Arc<dyn Fn() + Send + Sync>) {
        self.waker = Waker(Some(waker));
    }

    /// Sets the server time used for changes made outside a request.
    pub fn set_clock(&mut self, clock: std::sync::Arc<dyn Fn() -> i64 + Send + Sync>) {
        self.clock = ServerClock(Some(clock));
    }

    /// Empties every namespace `cleared` accepts, as a session reset does: their streams and
    /// listens see the data go, through the waker, and the onDisconnect writes registered for
    /// them are dropped, so a connection from before the reset never writes into the new
    /// session when it ends.
    pub fn clear_namespaces_where(&mut self, cleared: impl Fn(&str) -> bool) {
        self.on_disconnect
            .retain(|_, (namespace, _)| !cleared(namespace));
        self.deferred_disconnects
            .retain(|job| !cleared(&job.namespace));
        // A reset session was never imported into, so an export leaves its empty namespaces out.
        self.imported.retain(|namespace| !cleared(namespace));
        let names: Vec<String> = self
            .namespaces
            .keys()
            .filter(|name| cleared(name))
            .cloned()
            .collect();
        if names.is_empty() {
            return;
        }
        let now = self.clock.now();
        for name in names {
            let limits = self.options.limits;
            self.namespace(&name).tree = Tree::new(limits);
            let change = Change::Put {
                path: Path::root(),
                effective: true,
            };
            // As a write would: the reads the rules no longer allow are cancelled first
            // (review r9 M27).
            let events = self.notify(&name, &change, now);
            self.events.extend(events);
        }
        if let Some(waker) = &self.waker.0 {
            waker();
        }
    }

    pub(crate) fn queue_events(&mut self, events: Vec<(u64, SseEvent)>) {
        self.events.extend(events);
        self.wake();
    }

    /// Copies the namespaces `owned` accepts that hold data or were imported, for a session
    /// snapshot. Listens, streams and onDisconnect writes belong to connections, not to the
    /// session's data, and are not captured.
    pub fn capture_namespaces_where(&self, owned: impl Fn(&str) -> bool) -> NamespacesSnapshot {
        let trees = self
            .namespaces
            .iter()
            .filter(|(name, namespace)| owned(name) && namespace.tree.root().is_some())
            .map(|(name, namespace)| (name.clone(), namespace.tree.clone()))
            .collect();
        let imported = self
            .imported
            .iter()
            .filter(|name| owned(name))
            .cloned()
            .collect();
        NamespacesSnapshot { trees, imported }
    }

    /// Puts `snapshot` back for the namespaces `owned` accepts, as a reset followed by an
    /// import would: an owned namespace the snapshot does not hold is emptied, open streams and
    /// listens see the restored values through the waker, and the onDisconnect writes
    /// registered for owned namespaces are dropped. Other namespaces are left as they are.
    pub fn restore_namespaces_where(
        &mut self,
        owned: impl Fn(&str) -> bool,
        snapshot: &NamespacesSnapshot,
    ) {
        self.on_disconnect
            .retain(|_, (namespace, _)| !owned(namespace));
        self.deferred_disconnects
            .retain(|job| !owned(&job.namespace));
        self.imported.retain(|namespace| !owned(namespace));
        self.imported
            .extend(snapshot.imported.iter().filter(|name| owned(name)).cloned());
        let mut names: BTreeSet<String> = self
            .namespaces
            .keys()
            .filter(|name| owned(name))
            .cloned()
            .collect();
        names.extend(snapshot.trees.keys().filter(|name| owned(name)).cloned());
        let now = self.clock.now();
        for name in names {
            let limits = self.options.limits;
            self.namespace(&name).tree = snapshot
                .trees
                .get(&name)
                .cloned()
                .unwrap_or_else(|| Tree::new(limits));
            let change = Change::Put {
                path: Path::root(),
                effective: true,
            };
            // As a write would: the reads the rules no longer allow are cancelled before the
            // restored data reaches the others (review r9 M27).
            let events = self.notify(&name, &change, now);
            self.events.extend(events);
        }
        if let Some(waker) = &self.waker.0 {
            waker();
        }
    }

    /// Takes the stream events caused outside a request, in order.
    pub fn drain_events(&mut self) -> Vec<(u64, SseEvent)> {
        self.retry_disconnects(self.clock.now());
        std::mem::take(&mut self.events)
    }

    /// Takes the queued data messages of every realtime connection, in order.
    pub fn drain_pushes(&mut self) -> Vec<(u64, String)> {
        std::mem::take(&mut self.pushes)
    }

    /// Takes the queued data messages of one realtime connection, in order.
    pub(crate) fn take_pushes(&mut self, client: u64) -> Vec<String> {
        let (own, others) = std::mem::take(&mut self.pushes)
            .into_iter()
            .partition(|(to, _)| *to == client);
        self.pushes = others;
        own.into_iter().map(|(_, frame)| frame).collect()
    }

    /// Ends a realtime connection at `now_millis`: its listens and undelivered messages go,
    /// then the writes it registered for its end are applied as one update at the root (a
    /// value registered at the root is written as a put there). An update the tree refuses
    /// (a priority for a node that is not there) writes nothing, as on the official
    /// emulator. What the writes cause waits for the server, which the waker calls.
    pub fn close_realtime(&mut self, client: u64, now_millis: i64) {
        self.listens.retain(|_, listen| listen.client != client);
        self.pushes.retain(|(to, _)| *to != client);
        // The writes are made as the connection was at its end, under the rules then.
        let access = self
            .client_access
            .remove(&client)
            .unwrap_or(Access::Anonymous);
        let Some((namespace, pending)) = self.on_disconnect.remove(&client) else {
            return;
        };
        self.deferred_disconnects.push_back(DeferredDisconnect {
            namespace,
            pending,
            access,
        });
        self.retry_disconnects(now_millis);
        self.wake();
    }

    fn retry_disconnects(&mut self, now_millis: i64) {
        while let Some(job) = self.deferred_disconnects.pop_front() {
            // A payload refusal is final (the write can never be admitted): the job is dropped.
            if matches!(
                self.apply_disconnect(&job, now_millis),
                Err(crate::changes::ChangeError::Admission(
                    EventAdmissionError::Capacity(_)
                        | EventAdmissionError::Unavailable(_)
                        | EventAdmissionError::InvalidEvent(_)
                ))
            ) {
                // Retry at the server's next flush; never spin on unavailable capacity.
                self.deferred_disconnects.push_front(job);
                break;
            }
        }
    }

    fn apply_disconnect(
        &mut self,
        job: &DeferredDisconnect,
        now_millis: i64,
    ) -> Result<(), crate::changes::ChangeError> {
        let namespace = &job.namespace;
        // Recheck current Rules and resolve server values at the actual commit time.
        let entries =
            self.on_disconnect_writes(namespace, job.pending.entries(), &job.access, now_millis);
        if entries.is_empty() {
            return Ok(());
        }
        let context = ServerValueContext { now_millis };
        let root_value = match entries.as_slice() {
            [(keys, value)] if keys.is_empty() => Some(value.clone()),
            _ => None,
        };
        let change = if let Some(value) = root_value {
            let paths = [Path::root()];
            let before = self.before_write(namespace, &paths);
            self.commit_set(
                namespace,
                &paths[0],
                &value,
                context,
                job.access.principal(),
            )?;
            let effective = self.effective(namespace, &paths, before)[0];
            let [path] = paths;
            Change::Put { path, effective }
        } else {
            let paths: Vec<Path> = entries
                .iter()
                .map(|(keys, _)| Path::from_keys(keys.iter().cloned()))
                .collect();
            let wire: Vec<(String, Json)> = entries
                .into_iter()
                .map(|(keys, value)| (keys.join("/"), value))
                .collect();
            let before = self.before_write(namespace, &paths);
            self.commit_update(
                namespace,
                &Path::root(),
                &wire,
                context,
                job.access.principal(),
            )?;
            let effective = self.effective(namespace, &paths, before);
            Change::Patch {
                base: Path::root(),
                entries: paths
                    .into_iter()
                    .zip(effective)
                    .map(|(path, effective)| Patched {
                        key: path.keys().join("/"),
                        path,
                        effective,
                    })
                    .collect(),
            }
        };
        let events = self.notify(namespace, &change, now_millis);
        self.events.extend(events);
        Ok(())
    }

    /// Registers `value` to be written at `path` when `client`'s connection ends.
    pub(crate) fn remember_on_disconnect(
        &mut self,
        client: u64,
        namespace: &str,
        path: &Path,
        value: Json,
    ) {
        self.on_disconnect
            .entry(client)
            .or_insert_with(|| (namespace.to_owned(), Pending::default()))
            .1
            .remember(path.keys(), value);
    }

    /// Cancels what `client` registered at and below `path`.
    pub(crate) fn forget_on_disconnect(&mut self, client: u64, path: &Path) {
        if let Some((_, pending)) = self.on_disconnect.get_mut(&client) {
            pending.forget(path.keys());
        }
    }

    /// The number of realtime listens.
    pub fn listen_count(&self) -> usize {
        self.listens.len()
    }

    /// The tree of `namespace`, created empty on first use.
    pub(crate) fn tree_mut(&mut self, namespace: &str) -> &mut Tree {
        &mut self.namespace(namespace).tree
    }

    /// The longest realtime message.
    pub fn realtime_message_bytes(&self) -> usize {
        self.options.realtime_message_bytes
    }

    /// The options in force.
    pub(crate) fn options(&self) -> &RestOptions {
        &self.options
    }

    /// The refusal for a query whose order needs an index that is not declared.
    pub(crate) fn index_refusal(
        &self,
        namespace: &str,
        path: &Path,
        query: &QueryParams,
    ) -> Option<String> {
        self.check_index(namespace, path, query)
            .err()
            .map(|refusal| refusal.message)
    }

    /// The next realtime client number and session id.
    pub(crate) fn next_client(&mut self) -> (u64, String) {
        self.clients += 1;
        (self.clients, self.token(32))
    }

    /// `length` letters and digits drawn from the session generator.
    fn token(&mut self, length: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        (0..length)
            .map(|_| {
                self.session_rng = self.session_rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.session_rng;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                // 62 letters and digits; the modulo bias is irrelevant for a session id.
                char::from(ALPHABET[usize::try_from(z % 62).unwrap_or(0)])
            })
            .collect()
    }

    /// The next number of a connection error, counted across connections.
    pub(crate) fn next_error(&mut self) -> u64 {
        self.errors += 1;
        self.errors
    }
}

fn respond(response: HttpResponse) -> Handled {
    Handled::Response {
        response,
        events: Vec::new(),
    }
}

/// The conditional header of a request, refused on the methods the official emulator
/// refuses it on.
fn condition<'a>(request: &'a HttpRequest, method: &str) -> Result<Option<Condition<'a>>, Refusal> {
    let if_match = request.header("if-match");
    if if_match.is_some() && matches!(method, "GET" | "PATCH" | "POST") {
        return Err(Refusal::bad(
            "The 'if-match' header is not supported with GET, PATCH or POST requests",
        ));
    }
    let if_none_match = request.header("if-none-match");
    if if_none_match.is_some() && matches!(method, "DELETE" | "PATCH" | "POST") {
        return Err(Refusal::bad(
            "The 'if-none-match' header is not supported with PUT, POST, PATCH or DELETE requests",
        ));
    }
    Ok(match (if_match, if_none_match) {
        (Some(tag), _) => Some(Condition::Match(tag)),
        (None, Some(tag)) => Some(Condition::NoneMatch(tag)),
        (None, None) => None,
    })
}

/// A request and the parse of its body, made before the database lock by [`ParsedRequest::new`]
/// and handed to [`Database::handle_parsed`]. The parse is made from the request it travels
/// with, so the database never reads the parse of another request.
#[derive(Debug)]
pub struct ParsedRequest<'a> {
    request: &'a HttpRequest,
    body: Option<ParsedBody>,
    source: RequestSource,
}

#[derive(Clone, Copy, Debug)]
enum RequestSource {
    Http,
    Import,
}

/// A rules PUT body compiled (or diagnosed) outside the database lock.
#[derive(Debug)]
struct ParsedRules {
    text: String,
    compiled: Result<fireemu_core_database::rules::Rules, String>,
}

impl<'a> ParsedRequest<'a> {
    /// Parses the body of `request`, if it has one. Call it before taking the database lock.
    /// A body that is not UTF-8 is decoded as the official emulator decodes it and parsed here
    /// too, so the emulator profile reads it without decoding or parsing under the lock; the
    /// strict profile refuses it there without reading it. A `PUT /.settings/rules.json` body is
    /// skipped here so unauthorized or remote requests never trigger rules compilation; the HTTP
    /// server authorizes it first and then compiles it outside the lock.
    pub fn new(request: &'a HttpRequest) -> Self {
        if is_rules_put(request) {
            return Self {
                request,
                body: None,
                source: RequestSource::Http,
            };
        }
        Self {
            request,
            body: parse_body(request),
            source: RequestSource::Http,
        }
    }

    /// The request.
    pub fn request(&self) -> &'a HttpRequest {
        self.request
    }

    /// Whether the body was parsed: every data request with a body has it parsed.
    pub fn body_is_parsed(&self) -> bool {
        self.body.is_some()
    }
}

pub(crate) fn is_rules_put(request: &HttpRequest) -> bool {
    let method = request
        .header("X-HTTP-Method-Override")
        .unwrap_or(&request.method);
    if !method.eq_ignore_ascii_case("PUT") {
        return false;
    }
    let (raw_path, _) = request::split_target(&request.target);
    raw_path.trim_start_matches('/') == ".settings/rules.json"
}

/// Compiles (and diagnoses on failure) an authorized `PUT /.settings/rules.json` body outside the
/// database lock.
pub(crate) fn compile_rules_put(
    body: &[u8],
) -> Result<(String, fireemu_core_database::rules::Rules), HttpResponse> {
    let ParsedRules { text, compiled } =
        parse_rules_text(String::from_utf8_lossy(body).into_owned());
    match compiled {
        Ok(rules) => Ok((text, rules)),
        Err(detail) => Err(refusal_response(&Refusal::bad(detail))),
    }
}

#[cfg(test)]
thread_local! {
    static RULES_COMPILE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn rules_compile_calls() -> usize {
    RULES_COMPILE_CALLS.with(std::cell::Cell::get)
}

fn parse_rules_text(text: String) -> ParsedRules {
    #[cfg(test)]
    RULES_COMPILE_CALLS.with(|c| c.set(c.get() + 1));
    let compiled = match crate::rules_file::compile(&text) {
        Ok(rules) => Ok(rules),
        Err(error) => {
            let detail = crate::rules_file::diagnostics(&text).ok().map_or_else(
                || format!("{error}\n"),
                |(errors, truncated)| {
                    let mut out = if errors.is_empty() {
                        format!("{error}\n")
                    } else {
                        use std::fmt::Write as _;
                        let mut out = String::new();
                        for diagnostic in &errors {
                            writeln!(out, "{diagnostic}").expect("writing to a string cannot fail");
                        }
                        out
                    };
                    if truncated {
                        out.push_str("Additional diagnostics were truncated.\n");
                    }
                    out
                },
            );
            Err(detail)
        }
    };
    ParsedRules { text, compiled }
}

/// A request body parsed ahead of the database lock.
#[derive(Debug)]
struct ParsedBody {
    json: Result<Json, ParseError>,
    /// Whether a lone surrogate escape in a value was read as `?`. The emulator profile answers as the
    /// official emulator does; the strict profile refuses the body (production has not answered).
    replaced_lone_surrogate: bool,
    /// The members of an object body in the order they were sent.
    order: Vec<String>,
    /// The official emulator's reading of a body that repeats a key, mixes `.value` or `.sv`
    /// with other members or holds a null `.value`; `None` for every other body, which it
    /// reads as `json`.
    official: Option<OfficialReading>,
    /// Whether the body is UTF-8. One that is not was decoded as the official emulator decodes
    /// it ([`decode_as_official`]) and parsed above.
    utf8: bool,
    /// The line and column of the first key a write refuses (see [`key_refusal`]), located here
    /// so a refused write does not parse its body again under the lock.
    refused_key: Option<(usize, usize)>,
}

/// How the official emulator's REST parser reads an irregular body. Both the emulator profile
/// and the strict profile answer with it: production answered every recorded member-order,
/// path-length (RTDB-PRIORITY-20261207-01), and lone `{".value":null}` (RTDB-OBS-20261215) row
/// the same way.
#[derive(Debug)]
struct OfficialReading {
    /// The value it stores, or the refusal of the body.
    stored: Result<Json, ParseError>,
    /// Every member it read, replaced ones included: what its path-length limit measures. Only a
    /// `POST` measures it (the push child), so it is computed for a `POST` only.
    measured: Option<Json>,
}

/// Parses the body of `request`, if it has one (see [`ParsedRequest::new`]).
fn parse_body(request: &HttpRequest) -> Option<ParsedBody> {
    if request.body.is_empty() {
        return None;
    }
    let text = decode_as_official(&request.body);
    let mut parsed = parse_ordered(&text, reading(request));
    parsed.utf8 = matches!(text, Cow::Borrowed(_));
    Some(parsed)
}

/// How the body of `request` is read, by the method it is handled as (`X-HTTP-Method-Override`).
#[derive(Clone, Copy)]
struct Reading {
    /// The depth at which the written values begin. The members of a PATCH body are the paths
    /// it writes; the values below them are read as any other value.
    values_from: usize,
    /// Whether the body is pushed (`POST`), so its replaced members are measured.
    pushed: bool,
}

fn reading(request: &HttpRequest) -> Reading {
    let method = request
        .header("X-HTTP-Method-Override")
        .unwrap_or(&request.method);
    Reading {
        values_from: usize::from(method.eq_ignore_ascii_case("PATCH")),
        pushed: method.eq_ignore_ascii_case("POST"),
    }
}

/// Parses a body and, for an object, notes the order of its members: a `PATCH` notifies
/// its entries in that order.
fn parse_ordered(text: &str, reading: Reading) -> ParsedBody {
    // Keys are recorded wherever an object can be: the order of a PATCH's members and the
    // position of a refused key.
    let record_keys = text.trim_start().starts_with(['{', '[']);
    match parse_noting_irregular(text, Some('?'), record_keys) {
        Ok(read) => ParsedBody {
            official: read
                .irregular
                .then(|| {
                    // The union of repeated members is computed only where it is measured.
                    let measured = if reading.pushed {
                        Some(parse_member_union(text, '?').ok()?)
                    } else {
                        None
                    };
                    Some(OfficialReading {
                        stored: parse_official_members(text, '?', reading.values_from),
                        measured,
                    })
                })
                .flatten(),
            utf8: true,
            refused_key: first_refused_key(&read.keys),
            json: Ok(read.json),
            replaced_lone_surrogate: read.replaced,
            order: read
                .keys
                .into_iter()
                .filter(|at| at.depth == 0)
                .map(|at| at.key)
                .collect(),
        },
        Err(err) => ParsedBody {
            json: Err(err),
            replaced_lone_surrogate: false,
            order: Vec::new(),
            official: None,
            utf8: true,
            refused_key: None,
        },
    }
}

/// The kind of a REST read and the query its rules see, as the official emulator judges it
/// (review r11 M37, M38): an event stream is a stream with the query it follows (none when
/// its query only orders); a `shallow` GET has no ordering; any other GET is a GET with its
/// query.
fn read_kind(
    streaming: bool,
    shallow: bool,
    query: Option<&QueryParams>,
) -> (ReadKind, Option<&QueryParams>) {
    if streaming {
        (ReadKind::Stream, query)
    } else if shallow {
        (ReadKind::Check, query)
    } else {
        (ReadKind::Get, query)
    }
}

/// Whether a query selects every child: no bound and no limit.
fn loads_all_data(query: &QueryParams) -> bool {
    query.start.is_none() && query.end.is_none() && query.limit.is_none()
}

/// A database file checked for import by [`prepare_import`], ready for
/// [`Database::install_import`].
#[derive(Debug)]
pub struct PreparedImport {
    /// The namespace, lowercased as the server keeps it.
    namespace: String,
    content: ImportContent,
}

#[derive(Debug)]
enum ImportContent {
    /// The data the file describes, built against `limits`.
    Built { root: Option<Node>, limits: Limits },
    /// A file with server values or irregular members, parsed ahead of the lock and installed
    /// without re-parsing or copying the raw text under the lock.
    Deferred {
        parsed: Option<ParsedBody>,
        retained_bytes: u64,
    },
}

fn json_heap_bytes(json: &Json) -> u64 {
    match json {
        Json::Null | Json::Bool(_) | Json::Number(_) => 0,
        Json::String(s) => s.capacity() as u64,
        Json::Array(items) => {
            let slots =
                (items.capacity() as u64).saturating_mul(std::mem::size_of::<Json>() as u64);
            items
                .iter()
                .fold(slots, |acc, item| acc.saturating_add(json_heap_bytes(item)))
        }
        Json::Object(map) => {
            // Rust std BTreeMap uses B = 6 (11 key-value slots per leaf node, 12 child pointers
            // per internal node, and at least B - 1 = 5 entries per non-root node). Count a
            // conservative upper bound on leaf and internal nodes across all levels.
            const BTREE_CAPACITY: usize = 11;
            const BTREE_MIN_ENTRIES: usize = 5;
            const BTREE_CHILDREN: usize = 12;
            if map.is_empty() {
                return 0;
            }
            let leaf_nodes = if map.len() <= BTREE_CAPACITY {
                1u64
            } else {
                map.len().div_ceil(BTREE_MIN_ENTRIES) as u64
            };
            let mut internal_nodes = 0u64;
            let mut level = leaf_nodes;
            while level > 1 {
                level = level.div_ceil(BTREE_MIN_ENTRIES as u64 + 1);
                internal_nodes = internal_nodes.saturating_add(level);
            }
            let slot_bytes = (std::mem::size_of::<String>() + std::mem::size_of::<Json>()) as u64;
            let leaf_node_bytes = (BTREE_CAPACITY as u64)
                .saturating_mul(slot_bytes)
                .saturating_add(32);
            let internal_node_bytes = leaf_node_bytes.saturating_add(
                (BTREE_CHILDREN as u64).saturating_mul(std::mem::size_of::<usize>() as u64),
            );
            let nodes_total = leaf_nodes
                .saturating_mul(leaf_node_bytes)
                .saturating_add(internal_nodes.saturating_mul(internal_node_bytes));
            map.iter().fold(nodes_total, |acc, (k, v)| {
                acc.saturating_add(k.capacity() as u64)
                    .saturating_add(json_heap_bytes(v))
            })
        }
    }
}

fn parsed_body_retained_bytes(parsed: Option<&ParsedBody>) -> u64 {
    let Some(parsed) = parsed else {
        return 0;
    };
    let mut total = std::mem::size_of::<ParsedBody>() as u64;
    if let Ok(json) = &parsed.json {
        total = total.saturating_add(json_heap_bytes(json));
    }
    if let Some(official) = &parsed.official {
        if let Ok(stored) = &official.stored {
            total = total.saturating_add(json_heap_bytes(stored));
        }
        if let Some(measured) = &official.measured {
            total = total.saturating_add(json_heap_bytes(measured));
        }
    }
    total = total.saturating_add(
        (parsed.order.capacity() as u64).saturating_mul(std::mem::size_of::<String>() as u64),
    );
    for key in &parsed.order {
        total = total.saturating_add(key.capacity() as u64);
    }
    total
}

impl PreparedImport {
    /// The namespace the import fills.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// An estimate of the heap bytes held until it is installed (see
    /// [`Node::retained_bytes`]), or the pre-parsed body's retained size for a deferred import.
    pub fn retained_bytes(&self) -> u64 {
        match &self.content {
            ImportContent::Built { root, .. } => root.as_ref().map_or(0, Node::retained_bytes),
            ImportContent::Deferred { retained_bytes, .. } => *retained_bytes,
        }
    }
}

/// Checks the file `text` for `namespace` as `PUT /.json` as the owner checks it, with the
/// same refusals as [`Database::import_text`], and builds its data once: the parsed value is
/// consumed as the tree is built, so the file is never held three times.
#[allow(clippy::needless_pass_by_value)]
pub fn prepare_import(
    namespace: &str,
    text: String,
    limits: &Limits,
) -> Result<PreparedImport, String> {
    prepare_import_reading(namespace, &text, limits, false, true)
}

/// [`prepare_import`], where `lone_surrogate_values` says whether a lone surrogate escape in a value is `?`, as
/// the official emulator stores it (the emulator profile), or refuses the file before anything is installed (the
/// strict profile, production has not answered it). A key that holds one is refused either way.
///
/// A file that repeats a key, mixes `.value` or `.sv` with other members, or holds a lone
/// `{".value":null}` is read member by member as the official emulator reads it, in both
/// profiles (observed in production by RTDB-PRIORITY-20261207-01 and RTDB-OBS-20261215), as a
/// `PUT /.json` of it is. [`prepare_import`] reads such a file the same way.
#[allow(clippy::needless_pass_by_value)]
pub fn prepare_import_as(
    namespace: &str,
    text: String,
    limits: &Limits,
    lone_surrogate_values: bool,
) -> Result<PreparedImport, String> {
    prepare_import_reading(
        namespace,
        &text,
        limits,
        lone_surrogate_values,
        lone_surrogate_values,
    )
}

fn prepare_import_reading(
    namespace: &str,
    text: &str,
    limits: &Limits,
    lone_surrogate_values: bool,
    official_members: bool,
) -> Result<PreparedImport, String> {
    let namespace = route(Some(namespace), None, namespace)
        .map_err(|_| "Invalid Firebase database name".to_owned())?;
    if text.is_empty() {
        return Err("No data supplied.".to_owned());
    }
    // The file is read straight into its tree, so the parsed value is never held next to it. A file that
    // reading declines (server values, a refusal to report) is read again the long way below, where the
    // text is still held.
    match parse_node(text, limits, lone_surrogate_values.then_some('?')) {
        Ok(Read::Tree(root)) => {
            return Ok(PreparedImport {
                namespace,
                content: ImportContent::Built {
                    root,
                    limits: *limits,
                },
            });
        }
        Ok(Read::Declined) => {}
        Err(_) => return Err(PARSE_ERROR.to_owned()),
    }
    let read = parse_noting_irregular(text, lone_surrogate_values.then_some('?'), false)
        .map_err(|_| PARSE_ERROR.to_owned())?;
    let json = read.json;
    // A server value is resolved, and a body the official emulator's member-by-member reading
    // can differ on is read, by the import request itself under the profile's own reading, so
    // the file installs what a `PUT /.json` of it stores.
    if has_server_value(&json) || read.irregular {
        drop(json);
        let options = RestOptions {
            limits: *limits,
            production_shapes: !official_members,
            ..RestOptions::default()
        };
        Database::new(options, 0).import_text(&namespace, text, 0)?;
        let parsed = (!text.is_empty()).then(|| {
            let mut parsed = parse_ordered(
                text,
                Reading {
                    values_from: 0,
                    pushed: false,
                },
            );
            // PUT does not use the root key order, and when the official reading stands for the
            // profile, the duplicate standard JSON tree is not needed either.
            parsed.order.clear();
            parsed.order.shrink_to_fit();
            if parsed.official.is_some() {
                parsed.json = Err(ParseError);
            }
            parsed
        });
        let retained_bytes = parsed_body_retained_bytes(parsed.as_ref());
        return Ok(PreparedImport {
            namespace,
            content: ImportContent::Deferred {
                parsed,
                retained_bytes,
            },
        });
    }
    let root = Node::from_json_owned(json, &Path::root(), limits)
        .map_err(|err| write_refusal(&err, || data_refusal(text)).message)?;
    Ok(PreparedImport {
        namespace,
        content: ImportContent::Built {
            root,
            limits: *limits,
        },
    })
}

/// A write body: its parsed value and the position of the first key a write refuses.
struct Body {
    refused_key: Option<(usize, usize)>,
    json: Result<Json, ParseError>,
    order: Vec<String>,
    /// What the official emulator measures for its path-length limit when that is more than
    /// `json` (see [`OfficialReading::measured`]).
    measured: Option<Json>,
}

/// The body of `request`, parsed by [`ParsedRequest::new`] (`None` when it has none). `strict` is
/// the strict profile, which refuses a value holding a lone surrogate escape (production has not
/// answered it) where the emulator profile stores `?` for it, as the official emulator does. It
/// refuses a body that is not UTF-8 too, where the emulator profile reads it as the official
/// emulator decodes it ([`decode_as_official`]): a malformed sequence inside a string is stored as
/// U+FFFD, one elsewhere breaks the JSON.
fn body(request: &HttpRequest, parsed: Option<ParsedBody>, strict: bool) -> Result<Body, Refusal> {
    let Some(parsed) = parsed else {
        return Err(Refusal::bad("No data supplied."));
    };
    // A PATCH answers every body it refuses with the PATCH text, one that is not UTF-8 included
    // (the official emulator, measured on loopback, 2026-12-07).
    if strict && !parsed.utf8 {
        return Err(Refusal::bad(if reading(request).values_from > 0 {
            PATCH_ERROR
        } else {
            PARSE_ERROR
        }));
    }
    let (json, measured) = match parsed.official {
        _ if strict && parsed.replaced_lone_surrogate => (Err(ParseError), None),
        Some(official) => (official.stored, official.measured),
        _ => (parsed.json, None),
    };
    Ok(Body {
        refused_key: parsed.refused_key,
        json,
        order: parsed.order,
        measured,
    })
}

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

fn json_headers() -> Vec<(String, String)> {
    vec![
        header("Content-Type", "application/json; charset=utf-8"),
        header("Access-Control-Allow-Origin", "*"),
        header("Cache-Control", "no-cache"),
    ]
}

pub(crate) fn refusal_response(refusal: &Refusal) -> HttpResponse {
    if refusal.plain {
        return HttpResponse {
            status: refusal.status,
            headers: vec![
                header("Content-Type", "text/plain"),
                header("Access-Control-Allow-Origin", "*"),
            ],
            body: refusal.message.clone().into_bytes(),
        };
    }
    let body = Json::object([("error", Json::String(refusal.message.clone()))]);
    HttpResponse {
        status: refusal.status,
        headers: json_headers(),
        body: pretty_text(&body).into_bytes(),
    }
}

/// The answer to a target holding a malformed percent escape, before anything else is read.
/// In the path, the strict profile answers as production (RTDB-REST-20261104-01
/// malformed-zz: an octet-stream body indented by four, no CORS or cache header); otherwise
/// the official emulator's JSON answer, without a cache header.
fn malformed_escape(target: &str, production_shapes: bool) -> HttpResponse {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    if production_shapes && !fireemu_core_types::codec::percent_escapes_are_well_formed(path) {
        return HttpResponse {
            status: 400,
            headers: vec![header("Content-Type", "application/octet-stream")],
            body: b"{\n    \"error\" : \"Bad request.\"\n}\n".to_vec(),
        };
    }
    let body = Json::object([("error", Json::String("Bad Request".to_owned()))]);
    HttpResponse {
        status: 400,
        headers: vec![
            header("Content-Type", "application/json; charset=utf-8"),
            header("Access-Control-Allow-Origin", "*"),
        ],
        body: pretty_text(&body).into_bytes(),
    }
}

/// Pretty text as the server writes it: Jackson's layout and a final newline.
fn pretty_text(json: &Json) -> String {
    let mut text = render(json, Style::Pretty);
    text.push('\n');
    text
}

fn options_response() -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: vec![
            header("Allow", ALLOWED_METHODS),
            header("Access-Control-Allow-Methods", ALLOWED_METHODS),
            header("Access-Control-Allow-Origin", "*"),
        ],
        body: Vec::new(),
    }
}

/// A JSON answer with the output options applied; `etag` adds the `ETag` header.
fn json_response(json: &Json, output: &Output, etag: Option<String>) -> HttpResponse {
    ordered_response(&Ordered::Value(json), output, etag)
}

/// [`json_response`] for members in a given order.
fn ordered_response(json: &Ordered<'_>, output: &Output, etag: Option<String>) -> HttpResponse {
    let mut headers = output_headers(output);
    if output.callback.is_some() {
        headers.push(header("X-Content-Type-Options", "nosniff"));
    }
    if let Some(etag) = etag {
        headers.push(header("Access-Control-Expose-Headers", "ETag"));
        headers.push(header("ETag", &etag));
    }
    if output.silent {
        return HttpResponse {
            status: 204,
            headers,
            body: Vec::new(),
        };
    }
    let mut body = render_ordered(json, output.style);
    if output.style == Style::Pretty {
        body.push('\n');
    }
    if let Some(callback) = &output.callback {
        body = format!("/**/ {callback}({body});");
    }
    HttpResponse {
        status: 200,
        headers,
        body: body.into_bytes(),
    }
}

/// The JSON headers with the content type (and attachment name) the output options choose.
fn output_headers(output: &Output) -> Vec<(String, String)> {
    let mut headers = json_headers();
    if output.callback.is_some() {
        headers[0] = header("Content-Type", "application/javascript; charset=utf-8");
    } else if let Some(name) = &output.download {
        headers[0] = header("Content-Type", "application/octet-stream; charset=utf-8");
        // The official emulator drops quotes and line breaks from the name; control
        // characters go too, so the header stays one parameter.
        let name: String = name
            .chars()
            .filter(|c| *c != '"' && !c.is_control())
            .collect();
        headers.push(header(
            "Content-Disposition",
            &format!("attachment; filename=\"{name}\""),
        ));
    }
    headers
}

fn read(
    tree: &Tree,
    path: &Path,
    query: Option<&QueryParams>,
    page: Option<&ShallowPage>,
    output: &Output,
    etag: Option<String>,
) -> HttpResponse {
    let format = if output.export {
        Format::Export
    } else {
        Format::Plain
    };
    let node = tree.get(path);
    if path.is_priority() {
        return json_response(&priority_at(tree, path), output, etag);
    }
    if output.shallow {
        return match shallow_keys(node, format, page) {
            // A page past the last key.
            Some(keys) if keys.is_empty() => json_response(&Json::Null, output, etag),
            Some(keys) => {
                let yes = Json::Bool(true);
                let members = keys
                    .into_iter()
                    .map(|key| (key, Ordered::Value(&yes)))
                    .collect();
                ordered_response(&Ordered::Members(members), output, etag)
            }
            None => json_response(&shallow(node, format), output, etag),
        };
    }
    if let Some(selected) = query.filter(|q| ranged(q)).map(|q| q.run(node)) {
        if !selected.is_empty() {
            let values: Vec<Json> = selected
                .iter()
                .map(|(_, child)| output_json(Some(child), format))
                .collect();
            let keys: Vec<&str> = selected.iter().map(|(key, _)| *key).collect();
            let members = crate::scala_map::scala_order(&keys, false)
                .into_iter()
                .map(|at| (keys[at].to_owned(), Ordered::Value(&values[at])))
                .collect();
            return ordered_response(&Ordered::Members(members), output, etag);
        }
        if matches!(node.map(|node| &node.content), Some(Content::Children(_))) {
            return json_response(&Json::Object(BTreeMap::new()), output, etag);
        }
    }
    json_response(&view(tree, path, query, format), output, etag)
}

/// Whether a query's answer comes in query order, as the official emulator's does (a Scala
/// map filled in that order): a range without a limit. A `startAt(null)` alone selects
/// everything and answers like a query that only orders; a limit answers in key order.
fn ranged(query: &QueryParams) -> bool {
    let everything = |bound: &fireemu_core_database::query::Bound| {
        bound.inclusive
            && bound.value == Json::Null
            && bound.key == fireemu_core_database::query::BoundKey::Min
    };
    query.limit.is_none()
        && (query.end.is_some() || query.start.as_ref().is_some_and(|b| !everything(b)))
}

/// The keys of a shallow read of an object, in the order the official emulator writes them
/// (a Scala map; RTDB-REST-20261104-01 shallow-limit for the page): the children in key
/// order, the export format's `.priority` first; a page sorts them as text, keeps those after
/// `startAfter` and the first `limitToFirst` (none past the last key). `None` for a leaf or a
/// missing location.
fn shallow_keys(
    node: Option<&Node>,
    format: Format,
    page: Option<&ShallowPage>,
) -> Option<Vec<String>> {
    let Some(Node {
        content: Content::Children(children),
        priority,
    }) = node
    else {
        return None;
    };
    let mut keys: Vec<&str> = children.keys().map(String::as_str).collect();
    let has_priority = format == Format::Export && priority.is_some();
    if let Some(page) = page {
        if has_priority {
            keys.push(PRIORITY_KEY);
        }
        if let Some(after) = &page.start_after {
            keys.retain(|key| fireemu_core_database::key::utf16_cmp(key, after).is_gt());
        }
        let by_text = |a: &&str, b: &&str| fireemu_core_database::key::utf16_cmp(a, b);
        if let Some(limit) = page.limit {
            let limit = usize::try_from(limit).unwrap_or(usize::MAX);
            if limit < keys.len() {
                keys.select_nth_unstable_by(limit, by_text);
                keys.truncate(limit);
            }
        }
        keys.sort_unstable_by(by_text);
    } else {
        keys.sort_by(|a, b| fireemu_core_database::key::name_compare(a, b));
        if has_priority {
            keys.insert(0, PRIORITY_KEY);
        }
    }
    let order = crate::scala_map::scala_order(&keys, false);
    Some(order.into_iter().map(|at| keys[at].to_owned()).collect())
}

/// The `ETag` of a location; for `<location>/.priority`, of its priority as a leaf (the
/// official emulator's answer).
fn tag_at(tree: &Tree, path: &Path) -> String {
    if path.is_priority() {
        let parent = path.parent().unwrap_or_default();
        return etag(stored_priority(tree.get(&parent)).as_ref());
    }
    etag(tree.get(path))
}

/// The `shallow=true` answer; the export format adds `.priority: true`.
fn shallow(node: Option<&Node>, format: Format) -> Json {
    let Some(node) = node else {
        return Json::Null;
    };
    match (node.shallow(), format, &node.priority) {
        (Json::Object(mut map), Format::Export, Some(_)) => {
            map.insert(PRIORITY_KEY.to_owned(), Json::Bool(true));
            Json::Object(map)
        }
        (json, _, _) => json,
    }
}

#[cfg(test)]
thread_local! {
    static SSE_VIEWS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The answer for a location, or the children a query selects there.
fn view(tree: &Tree, path: &Path, query: Option<&QueryParams>, format: Format) -> Json {
    #[cfg(test)]
    SSE_VIEWS_BUILT.with(|count| count.set(count.get() + 1));
    let node = tree.get(path);
    let (
        Some(query),
        Some(Node {
            content: Content::Children(_),
            ..
        }),
    ) = (query, node)
    else {
        return output_json(node, format);
    };
    let selected = query.run(node);
    crate::json_text::children_json(selected.iter().copied(), None, format)
}

/// The 412 answer: the current value, with its `ETag` for a failed `if-match`. A
/// conditional request is never silent, so the body is always sent.
fn precondition_failed(current: Option<&Node>, output: &Output, with_etag: bool) -> HttpResponse {
    let tag = with_etag.then(|| etag(current));
    // A silent PUT with if-none-match gets the value too (the official emulator).
    let spoken = Output {
        silent: false,
        ..output.clone()
    };
    let mut response = json_response(&output_json(current, Format::Plain), &spoken, tag);
    response.status = 412;
    response
}

/// The 304 answer: the output's content type, an explicit zero length (production and the
/// official emulator, RTDB-REST-20261104-01 etag-inm-match), `etag` when the request asked
/// for it (the official emulator), and no body.
fn not_modified(output: &Output, etag: Option<String>) -> HttpResponse {
    let mut headers = output_headers(output);
    if let Some(etag) = etag {
        headers.push(header("Access-Control-Expose-Headers", "ETag"));
        headers.push(header("ETag", &etag));
    }
    headers.push(header("Content-Length", "0"));
    HttpResponse {
        status: 304,
        headers,
        body: Vec::new(),
    }
}

/// The answer to a `PUT`: what was written, in the form it was written (the official
/// emulator answers `1.0` for 1.0 written over 1, which keeps 1); a value with server values
/// answers what they resolved to.
fn written(
    tree: &Tree,
    path: &Path,
    value: &Json,
    node: Option<&Node>,
    output: &Output,
    want_etag: bool,
) -> HttpResponse {
    if path.is_priority() {
        let json = match Priority::from_json(value) {
            Ok(Some(priority)) => priority.to_json(),
            _ => written_priority_at(tree, path),
        };
        let tag = want_etag.then(|| tag_at(tree, path));
        return json_response(&json, output, tag);
    }
    // The node as written, server values resolved: an equal value stays stored in its own
    // form, but the answer and its ETag are what was written, as the official emulator's.
    let tag = want_etag.then(|| etag(node));
    if output.silent {
        return json_response(&Json::Null, output, tag);
    }
    json_response(&output_json(node, Format::Export), output, tag)
}

/// The text of the 400 for a write whose trigger event is too large for a function (recorded 2026-11-08).
pub(crate) const PAYLOAD_TOO_LARGE: &str =
    "This request would cause a function payload exceeding the maximum size allowed.";

/// The refusal for a write the tree did not accept: the official emulator's own text for a
/// priority on an absent node, `otherwise` for anything else.
fn change_refusal(
    err: &crate::changes::ChangeError,
    otherwise: impl FnOnce() -> Refusal,
) -> Refusal {
    match err {
        crate::changes::ChangeError::Database(error) => write_refusal(error, otherwise),
        // Recorded 2026-11-08: a write whose trigger event is too large is refused with this 400.
        crate::changes::ChangeError::Admission(EventAdmissionError::PayloadTooLarge(_)) => {
            Refusal::bad(PAYLOAD_TOO_LARGE)
        }
        crate::changes::ChangeError::Admission(_) => {
            Refusal::new(503, "Functions event admission unavailable")
        }
    }
}

fn write_refusal(err: &DatabaseError, otherwise: impl FnOnce() -> Refusal) -> Refusal {
    if err.kind == ErrorKind::PriorityOnAbsentNode {
        return Refusal::bad("could not set priority on non-existent node");
    }
    otherwise()
}

/// Whether the official emulator (v4.11.2, measured) accepts a push of `value` at `child` for
/// its length, before the rules. Two measures hold, each against the path-length limit:
/// - for a value that is not null, every place it writes, separators counted, null and
///   empty members included ([`Node::within_path_limit`]);
/// - the child's keys summed without separators, plus the value's [`extra_key_bytes`]
///   (none for a null).
fn push_fits(value: &Json, child: &Path, limits: &Limits) -> bool {
    let key_bytes: usize = child.keys().iter().map(String::len).sum();
    key_bytes + extra_key_bytes(value).unwrap_or(0) <= limits.max_path_bytes
        && (matches!(value, Json::Null) || Node::within_path_limit(value, child, limits))
}

/// The key bytes the official emulator adds below a value's place, or `None` when the value
/// writes nothing (a null, or an object or array of nothing but such values). A leaf, a leaf
/// with `.value` and a server value add nothing. An object adds its longest key (`.priority`
/// counted as a key when present, even null) plus the largest addition of its children, the
/// two maxima taken separately even when they come from different children; an array adds the
/// digits of its length plus the largest addition of its items. Only children that write
/// something count (review 2026-12-06 L6; every rule checked against measured thresholds).
fn extra_key_bytes(json: &Json) -> Option<usize> {
    match json {
        Json::Null => None,
        Json::Object(map) if map.contains_key(SERVER_VALUE_KEY) || map.contains_key(VALUE_KEY) => {
            Some(0)
        }
        Json::Object(map) => {
            let written: Vec<(usize, usize)> = map
                .iter()
                .filter(|(key, _)| key.as_str() != PRIORITY_KEY)
                .filter_map(|(key, member)| extra_key_bytes(member).map(|below| (key.len(), below)))
                .collect();
            let deepest = written.iter().map(|&(_, below)| below).max()?;
            let longest = written.iter().map(|&(key, _)| key).max().unwrap_or(0);
            let priority = if map.contains_key(PRIORITY_KEY) {
                PRIORITY_KEY.len()
            } else {
                0
            };
            Some(longest.max(priority) + deepest)
        }
        Json::Array(items) => {
            let deepest = items.iter().filter_map(extra_key_bytes).max()?;
            Some(items.len().to_string().len() + deepest)
        }
        _ => Some(0),
    }
}

/// The refusal for data the tree did not accept: the position of the first key, in
/// document order, that is empty or holds a forbidden character when there is one; the
/// generic parse error otherwise.
fn data_refusal(body: &str) -> Refusal {
    let refused = parse_with_keys_replacing(body, '?')
        .ok()
        .and_then(|(_, keys, _)| first_refused_key(&keys));
    key_refusal(refused)
}

/// The line and column of the first key of `keys` that a write refuses.
fn first_refused_key(keys: &[KeyAt]) -> Option<(usize, usize)> {
    keys.iter()
        .find(|at| {
            let special = matches!(at.key.as_str(), PRIORITY_KEY | VALUE_KEY | SERVER_VALUE_KEY);
            !special && validate_key(&at.key).is_err()
        })
        .map(|at| (at.line, at.column))
}

/// The refusal of a write whose data the tree refused: the key at `refused` (line, column), or
/// the parse text when no key is refused.
fn key_refusal(refused: Option<(usize, usize)>) -> Refusal {
    match refused {
        Some((line, column)) => Refusal::bad(format!(
            "Invalid data; couldn't parse key beginning at {line}:{column}. Key value can't be empty or contain $ # [ ] / or ."
        )),
        None => Refusal::bad(PARSE_ERROR),
    }
}

/// The entries of a `PATCH` body.
fn patch_entries(
    body: Result<Json, ParseError>,
    order: &[String],
    limits: &Limits,
) -> Result<Vec<PatchEntry>, Refusal> {
    // The official emulator answers every PATCH body it refuses with the PATCH text, a body it
    // cannot parse included (measured on loopback, 2026-12-07); production answered a PATCH
    // array body and repeated paths with it.
    let value = body.map_err(|_| Refusal::bad(PATCH_ERROR))?;
    let Json::Object(mut map) = value else {
        return Err(Refusal::bad(PATCH_ERROR));
    };
    // The members in the order they were sent (a repeated key at its first place).
    let mut sent: Vec<(String, Json)> = Vec::with_capacity(map.len());
    for key in order {
        if let Some(value) = map.remove(key) {
            sent.push((key.clone(), value));
        }
    }
    sent.extend(map);
    sent.into_iter()
        .map(|(key, value)| {
            let path = Path::parse(&key, limits).map_err(|_| Refusal::bad(PATCH_ERROR))?;
            if path.is_root() || path.is_info() {
                return Err(Refusal::bad(PATCH_ERROR));
            }
            Ok(PatchEntry { key, path, value })
        })
        .collect()
}

/// The answer to a `PATCH`: each entry's value with its placeholders resolved (nulls kept),
/// and the tree the entries make.
struct PatchEcho {
    values: Vec<Json>,
    tree: crate::scala_map::WriteTree,
    order: Vec<usize>,
}

impl PatchEcho {
    /// The echo as the official emulator and production write it (RTDB-REST-20261104-01
    /// emptied-patch): the entries gathered by path in the order of a Scala map at each
    /// level, each value in the server's own order.
    fn ordered(&self) -> Ordered<'_> {
        fn node<'a>(tree: &crate::scala_map::WriteTree, values: &'a [Json]) -> Ordered<'a> {
            match tree.leaf {
                Some(at) => Ordered::Value(&values[at]),
                None => Ordered::Members(
                    tree.children
                        .iter()
                        .map(|(key, child)| (key.clone(), node(child, values)))
                        .collect(),
                ),
            }
        }
        node(&self.tree, &self.values)
    }
}

fn patch_echo(
    tree: &Tree,
    base: &Path,
    entries: &[PatchEntry],
    context: ServerValueContext,
) -> PatchEcho {
    let values = entries
        .iter()
        .map(|entry| {
            let target = base.join(&entry.path);
            let stored = if target.is_priority() {
                stored_priority(tree.get(&target.parent().unwrap_or_default()))
            } else {
                tree.get(&target).cloned()
            };
            resolve(&entry.value, stored.as_ref(), context).unwrap_or(Json::Null)
        })
        .collect();
    let raw: Vec<String> = entries.iter().map(|entry| entry.key.clone()).collect();
    let paths: Vec<Vec<String>> = entries.iter().map(|e| e.path.keys().to_vec()).collect();
    let (tree, order) = crate::scala_map::write_tree(&raw, &paths);
    PatchEcho {
        values,
        tree,
        order,
    }
}

fn put_event(relative: &Path, data: &Json) -> SseEvent {
    SseEvent {
        event: "put".to_owned(),
        data: event_data(relative, data),
    }
}

/// `{"path":...,"data":...}`, in that order as the server writes it.
fn event_data(relative: &Path, data: &Json) -> String {
    format!(
        "{{\"path\":{},\"data\":{}}}",
        render(&Json::String(relative.to_string()), Style::Compact),
        render(data, Style::Compact)
    )
}

/// The path of `inner` relative to `outer`, which contains it.
fn relative_to(outer: &Path, inner: &Path) -> Path {
    Path::from_keys(inner.keys()[outer.depth()..].iter().cloned())
}

/// How a change reaches a stream.
enum Listing {
    /// A patch event of the entries inside the streamed location, or nothing when none of
    /// them counts.
    Entries(Option<SseEvent>),
    /// The stream's event for the whole change, sent when the view changed or when
    /// `counts` (a write inside the location that counts even without changing it: null).
    Whole { counts: bool },
}

/// How `change` reaches `subscription`. The official emulator lists in a patch event only
/// the entries that count (see [`Database::effective`]), relative to the streamed location;
/// an entry at or above that location sends the whole value instead.
fn patch_listing(tree: &Tree, subscription: &Subscription, change: &Change) -> Listing {
    let location = &subscription.path;
    let (base, entries) = match change {
        Change::Put { path, effective } => {
            return Listing::Whole {
                counts: *effective && subscription.query.is_none() && location.contains(path),
            };
        }
        Change::Patch { base, entries } => (base, entries),
    };
    if subscription.query.is_some() {
        return Listing::Whole { counts: false };
    }
    let counting: Vec<(&Patched, Path)> = entries
        .iter()
        .filter(|entry| entry.effective)
        .map(|entry| (entry, base.join(&entry.path)))
        .collect();
    if counting.iter().any(|(_, target)| target.contains(location)) {
        return Listing::Whole { counts: false };
    }
    let mut data = BTreeMap::new();
    for (entry, target) in counting.iter().filter(|(_, t)| location.contains(t)) {
        let key = if location.contains(base) {
            entry.path.clone()
        } else {
            relative_to(location, target)
        };
        let value = if target.is_priority() {
            written_priority_at(tree, target)
        } else {
            output_json(tree.get(target), subscription.format)
        };
        data.insert(key.keys().join("/"), value);
    }
    if data.is_empty() {
        return Listing::Entries(None);
    }
    let path = if location.contains(base) {
        relative_to(location, base)
    } else {
        Path::root()
    };
    Listing::Entries(Some(SseEvent {
        event: "patch".to_owned(),
        data: event_data(&path, &Json::Object(data)),
    }))
}

/// The event a stream receives for a change that altered its view: the changed location
/// when it lies inside the streamed location, the whole view otherwise. A query stream gets
/// the changed location only while the change stays inside one child it already shows.
fn stream_event(
    tree: &Tree,
    subscription: &Subscription,
    change: &Change,
    fresh: &Json,
) -> SseEvent {
    let location = &subscription.path;
    match change {
        Change::Put { path, .. } if location.contains(path) && location != path => {
            let relative = relative_to(location, path);
            let inside_one_child = match (&subscription.query, &subscription.last, fresh) {
                (None, _, _) => true,
                (Some(_), Json::Object(before), Json::Object(after)) => {
                    // A put changes one child; while that child stays shown, the other
                    // children of the window cannot change either.
                    let first = &relative.keys()[0];
                    before.contains_key(first) && after.contains_key(first)
                }
                (Some(_), _, _) => false,
            };
            if inside_one_child {
                let data = if path.is_priority() {
                    written_priority_at(tree, path)
                } else {
                    output_json(tree.get(path), subscription.format)
                };
                return put_event(&relative, &data);
            }
            put_event(&Path::root(), fresh)
        }
        _ => put_event(&Path::root(), fresh),
    }
}

/// A refused read: an event stream is answered in plain text, as the official emulator does.
fn read_refused(streaming: bool) -> Refusal {
    if streaming {
        Refusal {
            status: 401,
            message: "Permission denied".to_owned(),
            plain: true,
        }
    } else {
        Refusal::new(401, "Permission denied")
    }
}

/// A self-contained diagnostic viewer; source and values are always inserted as text.
fn coverage_html(data: &Json) -> String {
    let data = render(data, Style::Compact)
        .replace('<', "\\u003c")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let mut html = String::from(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><title>Realtime Database Rules coverage</title>
<style>body{font:16px system-ui;margin:2rem;color:#202124}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:14px ui-monospace,monospace;line-height:1.7}.observed{background:#d8f2dc;text-decoration:underline dotted}.unrecorded{background:#eceff1}.expression:focus,.expression:hover{outline:2px solid #185abc}#details{min-height:4em;padding:1em;background:#f5f5f5}</style>
<h1>Realtime Database Rules coverage</h1><p>Hover or focus a highlighted expression to inspect its recorded results. Empty values can mean an unvisited expression or evaluation failure.</p><pre id="rules"></pre><pre id="details" aria-live="polite">Select an expression.</pre>
<script id="coverage-data" type="application/json">"#,
    );
    html.push_str(&data);
    html.push_str("</script><script>\nconst data = JSON.parse(document.getElementById('coverage-data').textContent)");
    html.push_str(COVERAGE_VIEWER_SCRIPT);
    html
}

const COVERAGE_VIEWER_SCRIPT: &str = r#";
const source = data.rules;
const ranges = [];
let cursor = 0;
function space() {
  for (;;) {
    while (/\s/.test(source[cursor] || '') && cursor < source.length) cursor++;
    if (source.slice(cursor,cursor+2) === '//') { while (cursor < source.length && source[cursor] !== '\n') cursor++; }
    else if (source.slice(cursor,cursor+2) === '/*') { const end=source.indexOf('*/',cursor+2); cursor=end<0?source.length:end+2; }
    else return;
  }
}
function quoted() {
  cursor++;
  const start=cursor, offsets=[], ends=[];
  let decoded='';
  while(cursor<source.length && source[cursor] !== '"') {
    const at=cursor;
    let character=source[cursor++];
    if(character === '\\') {
      const escape=source[cursor++];
      if(escape === 'u') { character=String.fromCharCode(parseInt(source.slice(cursor,cursor+4),16)); cursor+=4; }
      else character=({n:'\n',r:'\r',t:'\t',b:'\b',f:'\f'})[escape] ?? escape;
    }
    decoded+=character; offsets.push(at); ends.push(cursor);
  }
  cursor++;
  return {decoded,offsets,ends,start};
}
function position(index) {
  const lines=source.slice(0,index).split('\n');
  return [lines.length-1,lines[lines.length-1].length];
}
function relative(location,token) {
  const target=location.split(':').map(Number);
  let [row,column]=position(token.start);
  for(let i=0;i<token.decoded.length;i++) {
    if(row===target[0] && column===target[1]) return i;
    if(token.decoded[i]==='\n') { row++;column=0; } else column++;
  }
  return -1;
}
function expressions(node,token) {
  if(!node || typeof node.text !== 'string') return;
  const first=relative(node['location-start'],token),last=relative(node['location-end'],token);
  if(first>=0 && last>=first && token.ends[last]!==undefined) ranges.push({start:token.offsets[first],end:token.ends[last],node});
  for(const child of node.children || []) expressions(child,token);
}
function value(report,root=false) {
  space();
  if(source[cursor]==='{') {
    cursor++;space();
    while(cursor<source.length && source[cursor]!=='}') {
      const key=quoted().decoded;space();cursor++;
      const child=report && Object.hasOwn(report,key)?report[key]:undefined;
      value(root && key==='rules'?data.report:child);space();
      if(source[cursor]!==',') break;
      cursor++;space();
    }
    cursor++;return;
  }
  if(source[cursor]==='"') { const token=quoted();expressions(report,token);return; }
  if(source[cursor]==='[') {
    cursor++;space();
    while(cursor<source.length && source[cursor]!==']') { value(undefined);space();if(source[cursor]!==',')break;cursor++; }
    cursor++;return;
  }
  const start=cursor;
  while(cursor<source.length && !/[\s,}\]]/.test(source[cursor])) cursor++;
  const decoded=source.slice(start,cursor);
  expressions(report,{decoded,start,offsets:Array.from(decoded,(_,i)=>start+i),ends:Array.from(decoded,(_,i)=>start+i+1)});
}
value(undefined,true);
const boundaries=Array.from(new Set([0,source.length,...ranges.flatMap(range=>[range.start,range.end])])).sort((a,b)=>a-b);
const container=document.getElementById('rules'),details=document.getElementById('details');
function description(node) {
  const omitted=node['values-omitted']?'\n'+node['values-omitted']+' more result(s) with other values (not kept)':'';
  return node.text+'\n'+(node.values.length?node.values.map(item=>JSON.stringify(item.value)+' × '+item.count).join('\n'):'No recorded result')+omitted;
}
for(let i=0;i<boundaries.length-1;i++) {
  const start=boundaries[i],end=boundaries[i+1];
  const matches=ranges.filter(range=>range.start<=start && range.end>=end).sort((a,b)=>(a.end-a.start)-(b.end-b.start));
  if(!matches.length) { container.append(document.createTextNode(source.slice(start,end)));continue; }
  const node=matches[0].node,span=document.createElement('span');
  span.className='expression '+(node.values.length||node['values-omitted']?'observed':'unrecorded');
  span.textContent=source.slice(start,end);span.title=description(node);span.tabIndex=0;
  span.dataset.start=String(start);span.dataset.end=String(end);
  span.addEventListener('mouseenter',()=>{details.textContent=description(node);});
  span.addEventListener('focus',()=>{details.textContent=description(node);});
  container.append(span);
}
</script></html>"#;

/// The order in which the plain listens hear a multi-path write, as the official emulator does it
/// (probed with raw frames, one listen per path): a listen at or above the base of the write
/// hears first, in registration order. When a connection has one, its other listens follow in
/// path order, by the path's text (`q10` before `q9`, as the jar does, not in key order).
/// Otherwise each listen hears when its first entry comes up in the write's order, a listen above
/// an entry before the one at it. Other changes keep the registration order. This is one sort
/// over the listens of all connections, so the listens at or above the base of every connection
/// come before the others of any; each connection has its own queue of frames, so only the order
/// among one connection's frames can be seen, and that is the order above.
fn in_hearing_order<'a>(mut listens: Vec<&'a mut Listen>, change: &Change) -> Vec<&'a mut Listen> {
    let Change::Patch { base, entries } = change else {
        return listens;
    };
    let written: Vec<Path> = entries
        .iter()
        .filter(|entry| entry.effective)
        .map(|entry| base.join(&entry.path))
        .collect();
    let covered: BTreeSet<u64> = listens
        .iter()
        .filter(|listen| listen.path.contains(base))
        .map(|listen| listen.client)
        .collect();
    // Registration order is the tie-break: the sort is stable.
    listens.sort_by_cached_key(|listen| {
        if listen.path.contains(base) {
            (0, 0, Vec::new(), 0)
        } else if covered.contains(&listen.client) {
            (1, 0, listen.path.keys().to_vec(), 0)
        } else {
            let rank = written
                .iter()
                .position(|path| listen.path.contains(path) || path.contains(&listen.path))
                .unwrap_or(usize::MAX);
            (2, rank, Vec::new(), listen.path.depth())
        }
    });
    listens
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realtime::Opened;

    #[test]
    fn sse_views_skip_unrelated_writes_and_keep_numeric_form_changes() {
        let mut db = Database::new(RestOptions::default(), 1);
        let request = |method: &str, target: &str, body: &str| HttpRequest {
            method: method.to_owned(),
            target: target.to_owned(),
            headers: if method == "GET" {
                vec![("Accept".to_owned(), "text/event-stream".to_owned())]
            } else {
                Vec::new()
            },
            body: body.as_bytes().to_vec(),
        };
        let write = |db: &mut Database, method, path, body| {
            let Handled::Response { response, events } = db.handle(&request(method, path, body), 0)
            else {
                panic!("expected a write response");
            };
            assert_eq!(response.status, 200);
            events
        };
        write(&mut db, "PUT", "/watch.json", r#"{"n":1,"keep":true}"#);
        let Handled::Stream { id, initial, .. } = db.handle(&request("GET", "/watch.json", ""), 0)
        else {
            panic!("expected an SSE stream");
        };
        assert!(initial.data.contains(r#""n":1"#));
        let before = SSE_VIEWS_BUILT.with(std::cell::Cell::get);
        assert!(write(&mut db, "PUT", "/other.json", "1").is_empty());
        assert!(write(
            &mut db,
            "PATCH",
            "/.json",
            r#"{"other":2,"siblings/another":null}"#
        )
        .is_empty());
        assert_eq!(SSE_VIEWS_BUILT.with(std::cell::Cell::get), before);

        let events = write(
            &mut db,
            "PUT",
            "/.json",
            r#"{"watch":{"n":1.0,"keep":true},"different":3}"#,
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, id);
        assert!(events[0].1.data.contains(r#""n":1.0"#));
        let mixed = write(
            &mut db,
            "PATCH",
            "/.json",
            r#"{"other":2,"watch/keep":null}"#,
        );
        assert_eq!(mixed.len(), 1);
        assert_eq!(mixed[0].0, id);
        assert!(mixed[0].1.data.contains("keep"));
    }

    #[test]
    fn unrelated_writes_rebuild_no_view() {
        let mut db = Database::new(RestOptions::default(), 1);
        let big: BTreeMap<String, Json> =
            (0..50).map(|i| (format!("k{i}"), Json::int(i))).collect();
        db.tree_mut("u")
            .set(
                &Path::from_keys(["big"]),
                &Json::Object(big),
                ServerValueContext { now_millis: 0 },
            )
            .unwrap();
        let Ok(Opened::Session(mut session, _)) = db.open_realtime("/.ws?v=5&ns=u", Some("h"), 0)
        else {
            panic!("no session")
        };
        session.receive(
            &mut db,
            r#"{"t":"d","d":{"r":1,"a":"q","b":{"p":"/big","h":""}}}"#,
            0,
        );
        let before = crate::listen::views_built();
        for i in 0..10 {
            session.receive(
                &mut db,
                &format!(
                    r#"{{"t":"d","d":{{"r":{},"a":"p","b":{{"p":"/other","d":{i}}}}}}}"#,
                    i + 2
                ),
                0,
            );
        }
        assert_eq!(crate::listen::views_built(), before);
        let frames = session.receive(
            &mut db,
            r#"{"t":"d","d":{"r":20,"a":"p","b":{"p":"/big/k1","d":7}}}"#,
            0,
        );
        // Plain listeners emit the leaf update directly without rebuilding the full subtree view.
        assert_eq!(crate::listen::views_built(), before);
        assert!(
            frames
                .replies
                .iter()
                .any(|frame| frame.contains("big/k1") && frame.contains("\"d\":7")),
            "expected leaf push frame for /big/k1, got {:?}",
            frames.replies
        );
        // A write of what is stored changes nothing, so it rebuilds nothing either.
        session.receive(
            &mut db,
            r#"{"t":"d","d":{"r":21,"a":"p","b":{"p":"/big/k1","d":7.0}}}"#,
            0,
        );
        assert_eq!(crate::listen::views_built(), before);
        // Neither does a merge whose only entry there changes nothing.
        session.receive(
            &mut db,
            r#"{"t":"d","d":{"r":22,"a":"m","b":{"p":"/","d":{"other":99,"big/k1":7}}}}"#,
            0,
        );
        assert_eq!(crate::listen::views_built(), before);
    }

    #[test]
    fn deferred_import_pre_parses_body_outside_lock_and_skips_member_union() {
        let repeated = r#"{"a":{".p0":1},"a":{".p1":1},"a":0}"#.to_owned();
        let sv = r#"{"t":{".sv":"timestamp"}}"#.to_owned();
        for (text, expect_official) in [(repeated, true), (sv, false)] {
            let union_before = crate::json_parse::union_calls();
            let prepared = prepare_import("t1", text, &Limits::default()).unwrap();
            let ImportContent::Deferred {
                parsed,
                retained_bytes,
            } = &prepared.content
            else {
                panic!("expected ImportContent::Deferred");
            };
            assert!(*retained_bytes > 0);
            let parsed = parsed.as_ref().expect("deferred import must be pre-parsed");
            if expect_official {
                let official = parsed
                    .official
                    .as_ref()
                    .expect("irregular import must carry official reading");
                assert!(
                    official.measured.is_none(),
                    "import must not build the POST member union"
                );
            }
            let mut db = Database::new(RestOptions::default(), 1);
            db.install_import(prepared, 1_700_000_000_000).unwrap();
            let union_after = crate::json_parse::union_calls();
            assert_eq!(
                union_after, union_before,
                "prepare_import and install_import must never invoke parse_member_union"
            );
        }
    }

    #[test]
    fn rules_put_authorizes_before_compiling_outside_lock() {
        let mut db = Database::new(
            RestOptions {
                rules: RulesMode::DenyAll,
                ..RestOptions::default()
            },
            1,
        );
        let compiles_before = RULES_COMPILE_CALLS.with(std::cell::Cell::get);

        // Unauthorized and remote rules PUTs must never compile rules.
        let anon = HttpRequest {
            method: "PUT".to_owned(),
            target: "/.settings/rules.json?ns=t1".to_owned(),
            headers: Vec::new(),
            body: br#"{"rules":{".read":true}}"#.to_vec(),
        };
        assert!(ParsedRequest::new(&anon).body.is_none());
        let err = db
            .authorize_rules_put(&anon, 1_700_000_000_000, Peer::Loopback)
            .unwrap_err();
        assert_eq!(err.status, 403);

        let remote_owner = HttpRequest {
            method: "PUT".to_owned(),
            target: "/.settings/rules.json?ns=t1".to_owned(),
            headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
            body: br#"{"rules":{".read":true}}"#.to_vec(),
        };
        let err = db
            .authorize_rules_put(&remote_owner, 1_700_000_000_000, Peer::Remote)
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(
            RULES_COMPILE_CALLS.with(std::cell::Cell::get),
            compiles_before,
            "rejected rules PUT must never trigger rules compilation"
        );

        // Trailing slash and case-insensitive method checks.
        let trailing_slash = HttpRequest {
            method: "PUT".to_owned(),
            target: "/.settings/rules.json/?ns=t1".to_owned(),
            headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
            body: br#"{"rules":{".read":true}}"#.to_vec(),
        };
        assert!(
            !is_rules_put(&trailing_slash),
            "trailing slash must not enter the rules PUT fast path"
        );
        let err = db
            .authorize_rules_put(&trailing_slash, 1_700_000_000_000, Peer::Loopback)
            .unwrap_err();
        assert_eq!(err.status, 400);

        let lower_put = HttpRequest {
            method: "put".to_owned(),
            target: "/.settings/rules.json?ns=t1".to_owned(),
            headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
            body: br#"{"rules":{".read":true}}"#.to_vec(),
        };
        assert!(is_rules_put(&lower_put));

        // Duplicate Authorization header is refused with 400 before compiling.
        let dup_auth = HttpRequest {
            method: "PUT".to_owned(),
            target: "/.settings/rules.json?ns=t1".to_owned(),
            headers: vec![
                ("Authorization".to_owned(), "Bearer owner".to_owned()),
                ("authorization".to_owned(), "Bearer owner".to_owned()),
            ],
            body: br#"{"rules":{".read":true}}"#.to_vec(),
        };
        let err = db
            .authorize_rules_put(&dup_auth, 1_700_000_000_000, Peer::Loopback)
            .unwrap_err();
        assert_eq!(err.status, 400);

        assert_eq!(
            RULES_COMPILE_CALLS.with(std::cell::Cell::get),
            compiles_before,
            "rejected rules PUT must never trigger rules compilation"
        );
    }

    #[test]
    fn rules_put_invalid_stream_auth_matches_dispatch() {
        let mut strict_db = Database::new(
            RestOptions {
                rules: RulesMode::DenyAll,
                credentials: Credentials {
                    strict: true,
                    ..Credentials::default()
                },
                ..RestOptions::default()
            },
            1,
        );
        let compiles_before = RULES_COMPILE_CALLS.with(std::cell::Cell::get);
        let bad_stream_auth = HttpRequest {
            method: "PUT".to_owned(),
            target: "/.settings/rules.json?ns=t1&auth=a.b.c".to_owned(),
            headers: vec![("Accept".to_owned(), "text/event-stream".to_owned())],
            body: br#"{"rules":{".read":true}}"#.to_vec(),
        };
        let err = strict_db
            .authorize_rules_put(&bad_stream_auth, 1_700_000_000_000, Peer::Loopback)
            .unwrap_err();
        let Handled::Response {
            response: direct, ..
        } = strict_db.handle(&bad_stream_auth, 1_700_000_000_000)
        else {
            panic!("expected response");
        };
        assert_eq!(err.status, 401);
        assert_eq!(err.status, direct.status);
        assert_eq!(err.headers, direct.headers);
        assert_eq!(err.body, direct.body);
        assert_eq!(
            RULES_COMPILE_CALLS.with(std::cell::Cell::get),
            compiles_before,
            "invalid stream auth must never trigger rules compilation"
        );
    }

    #[test]
    fn rules_put_compiles_and_diagnoses_after_authorization() {
        let mut db = Database::new(
            RestOptions {
                rules: RulesMode::DenyAll,
                ..RestOptions::default()
            },
            1,
        );

        // Authorized loopback owner compiles outside the lock and installs on success.
        let valid = HttpRequest {
            method: "PUT".to_owned(),
            target: "/.settings/rules.json?ns=t1".to_owned(),
            headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
            body: br#"{"rules":{".read":true,".write":false}}"#.to_vec(),
        };
        assert!(is_rules_put(&valid));
        let namespace = db
            .authorize_rules_put(&valid, 1_700_000_000_000, Peer::Loopback)
            .unwrap();
        let (text, compiled) = compile_rules_put(&valid.body).unwrap();
        let Handled::Response { response, .. } =
            db.finish_rules_put(&namespace, &text, compiled, 1_700_000_000_000)
        else {
            panic!("expected response");
        };
        assert_eq!(response.status, 200);

        // Authorized invalid rules PUT produces diagnostics outside the lock.
        let override_invalid = HttpRequest {
            method: "POST".to_owned(),
            target: "/.settings/rules.json?ns=t1".to_owned(),
            headers: vec![
                ("Authorization".to_owned(), "Bearer owner".to_owned()),
                ("X-HTTP-Method-Override".to_owned(), "PUT".to_owned()),
            ],
            body: br#"{"rules":{".read":"unknownVar > 1"}}"#.to_vec(),
        };
        assert!(is_rules_put(&override_invalid));
        db.authorize_rules_put(&override_invalid, 1_700_000_000_000, Peer::Loopback)
            .unwrap();
        let err = compile_rules_put(&override_invalid.body).unwrap_err();
        assert_eq!(err.status, 400);
        assert!(!err.body.is_empty());
    }

    fn assert_pict_row_1214(profile: &str, method: &str, shape: &str, access: &str, wide: &str) {
        let strict = profile == "strict";
        let mut db = Database::new(
            RestOptions {
                production_shapes: strict,
                rules: RulesMode::DenyAll,
                ..RestOptions::default()
            },
            1,
        );
        let (http_method, target) = if method == "RULES_PUT" {
            ("PUT", "/.settings/rules.json?ns=t1")
        } else {
            (method, "/u.json?ns=t1")
        };
        let body = match shape {
            "valid" => r#"{"ok":1}"#.to_owned(),
            "forbidden_key_top" => r#"{"a.b":1}"#.to_owned(),
            "forbidden_key_nested" => r#"{"x":{"a$b":1}}"#.to_owned(),
            "repeated_dot_union" => wide.to_owned(),
            "valid_rules" => r#"{"rules":{".read":true,".write":false}}"#.to_owned(),
            "invalid_rules" => r#"{"rules":{".read":"unknownVar > 1"}}"#.to_owned(),
            other => panic!("unexpected shape {other}"),
        };
        let headers = if access == "owner" {
            vec![("Authorization".to_owned(), "Bearer owner".to_owned())]
        } else {
            Vec::new()
        };
        let req = HttpRequest {
            method: http_method.to_owned(),
            target: target.to_owned(),
            headers,
            body: body.into_bytes(),
        };
        let parsed = ParsedRequest::new(&req);
        assert_eq!(parsed.body.is_some(), method != "RULES_PUT");
        let Handled::Response { response, .. } = db.handle_parsed(parsed, 1_700_000_000_000) else {
            panic!("expected response");
        };
        let text = String::from_utf8_lossy(&response.body);
        match (method, shape, access) {
            ("RULES_PUT", _, "anonymous") => assert_eq!(response.status, 403, "{text}"),
            ("RULES_PUT", "valid_rules", "owner")
            | (_, "repeated_dot_union" | "valid", "owner") => {
                assert_eq!(response.status, 200, "{text}");
            }
            ("RULES_PUT", "invalid_rules", "owner")
            | ("PATCH", "forbidden_key_nested", "owner") => {
                assert_eq!(response.status, 400, "{text}");
            }
            ("POST", "forbidden_key_top" | "forbidden_key_nested", "owner") => {
                assert_eq!(response.status, 400, "{text}");
                assert!(
                    text.contains(PARSE_ERROR),
                    "POST forbidden key must return generic parse text in both profiles, got: {text}"
                );
            }
            ("PUT", "forbidden_key_top" | "forbidden_key_nested", "owner") => {
                assert_eq!(response.status, 400, "{text}");
                assert!(
                    text.contains("couldn't parse key beginning at"),
                    "PUT forbidden key must keep key text, got: {text}"
                );
            }
            ("POST" | "PUT" | "PATCH", _, "anonymous") => {
                assert!(
                    matches!(response.status, 400 | 401),
                    "anonymous write should be refused with 400 or 401, got {} {text}",
                    response.status
                );
            }
            other => panic!("unhandled case {other:?}: {} {text}", response.status),
        }
    }

    #[test]
    fn pict_table_recent_issues_1214() {
        // Every row of `.coverage-ledger/recent-issues-1214.pict.tsv` (21 rows, 58 pairs,
        // 10 required seed cases).
        let rows = [
            ("emulator", "POST", "forbidden_key_top", "owner"),
            ("emulator", "POST", "forbidden_key_nested", "owner"),
            ("strict", "POST", "forbidden_key_top", "owner"),
            ("emulator", "PUT", "forbidden_key_top", "owner"),
            ("emulator", "POST", "repeated_dot_union", "owner"),
            ("strict", "POST", "repeated_dot_union", "owner"),
            ("emulator", "RULES_PUT", "valid_rules", "owner"),
            ("emulator", "RULES_PUT", "invalid_rules", "owner"),
            ("strict", "RULES_PUT", "valid_rules", "owner"),
            ("emulator", "RULES_PUT", "invalid_rules", "anonymous"),
            ("strict", "PATCH", "valid", "anonymous"),
            ("strict", "PATCH", "forbidden_key_nested", "owner"),
            ("emulator", "POST", "valid", "owner"),
            ("strict", "PUT", "valid", "anonymous"),
            ("emulator", "PATCH", "repeated_dot_union", "anonymous"),
            ("emulator", "PATCH", "forbidden_key_top", "anonymous"),
            ("emulator", "POST", "forbidden_key_nested", "anonymous"),
            ("strict", "PUT", "repeated_dot_union", "owner"),
            ("strict", "RULES_PUT", "invalid_rules", "owner"),
            ("strict", "PUT", "forbidden_key_nested", "owner"),
            ("emulator", "RULES_PUT", "valid_rules", "anonymous"),
        ];

        let mut wide = String::from("{");
        for i in 0..1000 {
            use std::fmt::Write as _;
            write!(wide, r#""a":{{".p{i}":1}},"#).unwrap();
        }
        wide.push_str(r#""a":0}"#);

        for (profile, method, shape, access) in rows {
            assert_pict_row_1214(profile, method, shape, access, &wide);
        }
    }
}
