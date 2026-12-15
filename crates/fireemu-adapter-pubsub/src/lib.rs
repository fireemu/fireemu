//! gRPC surface for the Cloud Pub/Sub emulator.
//!
//! This adapter serves the `google.pubsub.v1` `Publisher` and `Subscriber` services over the
//! [`fireemu_core_pubsub`] state machine, mirroring the Firestore and Storage core/adapter
//! split. It is the wire protocol a real `@google-cloud/pubsub` or `firebase-admin` client
//! reaches through `PUBSUB_EMULATOR_HOST`.
//!
//! # Security posture
//!
//! The daemon binds the listener to loopback (`127.0.0.1`) only, exactly like the official
//! emulator and the other fireemu services. Missing credentials are accepted for SDK emulator
//! connections; strict rejects every presented credential without a trusted OAuth verifier. Message
//! sizes are bounded at the gRPC codec (10 MiB decode / encode), and the core state machine
//! bounds topics, subscriptions and retained messages so a client cannot exhaust memory.
//!
//! # Determinism
//!
//! Every time-dependent operation reads the shared [`VirtualClock`]; ack deadlines and
//! redelivery therefore advance only when the control API advances the clock, and message /
//! ack ids come from the daemon seed, so a run reproduces and `await-idle` stays deterministic.

mod ack_token;
mod admission;
mod authentication;
mod connection;
mod convert;
mod delivery_clock;
mod publisher;
mod push;
mod rest;
mod rest_json;
mod subscriber;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub use fireemu_core_pubsub::pagination::PagingPolicy;

use fireemu_core_pubsub::rest_negative_cache::{ConnectionId, RestNegativeCache};
use fireemu_core_pubsub::{
    DeadLetterForward, OrderedPullBatching, PubSubError, PubSubState, PubsubMessage,
    ReceivedMessage, StoredMessage, SubscriptionName, TopicName,
};
use fireemu_core_session::clock::VirtualClock;
use fireemu_core_types::determinism::Clock;
use fireemu_core_types::time::LogicalInstant;
use tokio::sync::Notify;

use fireemu_proto_pubsub::google::pubsub::v1::publisher_server::PublisherServer;
use fireemu_proto_pubsub::google::pubsub::v1::subscriber_server::SubscriberServer;

pub use publisher::PublisherService;
pub use subscriber::SubscriberService;

/// Maximum gRPC message size accepted or produced (10 MiB), matching Pub/Sub's message bound.
pub const MAX_MESSAGE_BYTES: usize = 10 * 1024 * 1024;
const MAX_PUSH_WORKERS: usize = 256;

struct PushDispatcherCancellationGuard(PubSubHandle);

impl Drop for PushDispatcherCancellationGuard {
    fn drop(&mut self) {
        self.0.cancel_push_dispatcher();
    }
}

#[derive(Debug, Clone)]
struct PushWork {
    subscription: fireemu_core_pubsub::SubscriptionName,
    generation: u64,
}

/// A test hook run inside a push quantum.
#[cfg(test)]
type QuantumPause = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug, Clone, Copy)]
enum PushQuantumResult {
    Continue,
    Stop,
    Defer(LogicalInstant),
}

/// How one batch of push deliveries ended, which is what decides the subscription's backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PushAttemptOutcome {
    /// Every message in the batch was delivered and acknowledged.
    Delivered,
    /// A push request failed, so it and every message behind it were nacked.
    Failed,
    /// The subscription's push generation changed; this worker owns nothing any more.
    Invalidated,
}

/// The subscription-level push backoff: how many push attempts have failed in a row and the
/// instant push delivery may resume. It is separate from the per-message retry policy, which
/// schedules one message, and it throttles the whole subscription.
#[derive(Debug, Clone, Copy)]
struct PushBackoff {
    consecutive_failures: u32,
    resume_at: LogicalInstant,
}

/// When push delivery may resume after a failed attempt. The subscription-level push backoff and
/// whatever the retry policy scheduled for the next message are separate waits, so the later one
/// decides. A subscription with nothing left to deliver owes only its backoff.
fn push_resume_after_failure(
    backoff_resume_at: LogicalInstant,
    next_delivery_at: Option<LogicalInstant>,
) -> LogicalInstant {
    next_delivery_at.map_or(backoff_resume_at, |next| next.max(backoff_resume_at))
}

#[derive(Debug, Default)]
struct PushDispatchState {
    ready: VecDeque<PushWork>,
    deferred: BTreeMap<String, (PushWork, LogicalInstant)>,
    queued: BTreeSet<String>,
    active: BTreeMap<String, u64>,
    generations: BTreeMap<String, u64>,
    /// Push backoff per subscription. Absent means the subscription's last push attempt
    /// succeeded, or it has not attempted one yet.
    backoff: BTreeMap<String, PushBackoff>,
    next_generation: u64,
    spawned: u64,
    shutting_down: bool,
}

#[derive(Debug, Default)]
struct PushDispatcherLifecycle {
    task: Option<tokio::task::JoinHandle<()>>,
    stopped: bool,
}

#[derive(Debug, Default)]
struct DeadLetterDispatcherLifecycle {
    task: Option<tokio::task::JoinHandle<()>>,
    stopped: bool,
}

impl PushDispatchState {
    fn generation_for(&mut self, key: &str) -> u64 {
        if let Some(generation) = self.generations.get(key) {
            return *generation;
        }
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        self.generations.insert(key.to_owned(), generation);
        generation
    }

    /// Makes a subscription's push work runnable, unless its push backoff is still in force. A
    /// new publication never shortens the backoff: while an endpoint is failing, every message on
    /// that subscription waits, exactly as the whole subscription is throttled in production.
    fn enqueue(
        &mut self,
        subscription: fireemu_core_pubsub::SubscriptionName,
        now: LogicalInstant,
    ) {
        if self.shutting_down {
            return;
        }
        let key = subscription.to_full();
        if let Some(resume_at) = self.backoff_resume_at(&key).filter(|resume| *resume > now) {
            if !self.queued.contains(&key) {
                let generation = self.generation_for(&key);
                self.deferred.insert(
                    key,
                    (
                        PushWork {
                            subscription,
                            generation,
                        },
                        resume_at,
                    ),
                );
            }
            return;
        }
        self.deferred.remove(&key);
        if self.queued.insert(key.clone()) {
            let generation = self.generation_for(&key);
            self.ready.push_back(PushWork {
                subscription,
                generation,
            });
        }
    }

    /// The instant a subscription's push delivery may resume, when a backoff is in force.
    fn backoff_resume_at(&self, key: &str) -> Option<LogicalInstant> {
        self.backoff.get(key).map(|backoff| backoff.resume_at)
    }

    /// Whether `generation` is still the incarnation this dispatcher serves for `key`. A worker
    /// that no longer owns its subscription must not touch any of its state.
    fn owns(&self, key: &str, generation: u64) -> bool {
        !self.shutting_down && self.generations.get(key).copied() == Some(generation)
    }

    /// Records one failed push attempt and returns the instant delivery may resume, or `None`
    /// when `generation` no longer owns the subscription. Consecutive failures lengthen the wait;
    /// the progression is [`push::push_backoff_after`].
    ///
    /// The ownership check and the update share this one borrow, which is the dispatch lock: a
    /// caller that checked first and updated afterwards would leave the window where the
    /// subscription is deleted and recreated in between.
    fn record_push_failure(
        &mut self,
        key: &str,
        generation: u64,
        now: LogicalInstant,
    ) -> Option<LogicalInstant> {
        if !self.owns(key, generation) {
            return None;
        }
        let consecutive_failures = self
            .backoff
            .get(key)
            .map_or(0, |backoff| backoff.consecutive_failures)
            .saturating_add(1);
        let resume_at = now
            .checked_add(push::push_backoff_after(consecutive_failures))
            .unwrap_or(LogicalInstant::MAX);
        self.backoff.insert(
            key.to_owned(),
            PushBackoff {
                consecutive_failures,
                resume_at,
            },
        );
        Some(resume_at)
    }

    /// Clears a subscription's push backoff after a successful delivery.
    /// Clears a subscription's push backoff after a delivery its endpoint accepted. Returns
    /// whether `generation` still owned the subscription; a stale worker changes nothing. The
    /// check and the removal share this borrow for the reason given on [`Self::record_push_failure`].
    fn clear_push_backoff(&mut self, key: &str, generation: u64) -> bool {
        if !self.owns(key, generation) {
            return false;
        }
        self.backoff.remove(key);
        true
    }

    fn claim(&mut self) -> Option<PushWork> {
        let candidates = self.ready.len();
        for _ in 0..candidates {
            let work = self.ready.pop_front()?;
            let key = work.subscription.to_full();
            if self.generations.get(&key).copied() != Some(work.generation) {
                self.queued.remove(&key);
                continue;
            }
            if self.active.get(&key).copied() == Some(work.generation) {
                self.ready.push_back(work);
                continue;
            }
            self.queued.remove(&key);
            self.active.insert(key, work.generation);
            self.spawned = self.spawned.saturating_add(1);
            return Some(work);
        }
        None
    }

    fn complete(&mut self, work: &PushWork, continue_delivery: bool) {
        let key = work.subscription.to_full();
        if self.active.get(&key).copied() == Some(work.generation) {
            self.active.remove(&key);
        }
        if continue_delivery
            && self.generations.get(&key).copied() == Some(work.generation)
            && self.queued.insert(key)
        {
            self.ready.push_back(work.clone());
        }
    }

    fn defer(&mut self, work: PushWork, eligible_at: LogicalInstant, now: LogicalInstant) {
        let key = work.subscription.to_full();
        if self.active.get(&key).copied() == Some(work.generation) {
            self.active.remove(&key);
        }
        if self.shutting_down || self.generations.get(&key).copied() != Some(work.generation) {
            return;
        }
        // A backoff counts only while it is still running. It is cleared by a successful delivery
        // or by invalidation, so an elapsed one can still be recorded here, and it must hold
        // nothing. `enqueue` and the delivery gate read it the same way.
        if let Some(resume_at) = self.backoff_resume_at(&key).filter(|resume| *resume > now) {
            // A live push backoff throttles the subscription itself. Work enqueued while the
            // failing attempt was in flight was admitted before the failure was known, so it
            // waits with the subscription instead of running at once.
            self.queued.remove(&key);
            self.ready
                .retain(|queued| queued.subscription.to_full() != key);
            self.deferred
                .insert(key, (work, eligible_at.max(resume_at)));
            return;
        }
        // No live backoff: a publication that arrived during the attempt is deliverable now, and
        // its queued work must not be turned back into a deferral.
        if self.queued.contains(&key) {
            return;
        }
        self.deferred.insert(key, (work, eligible_at));
    }

    /// The earliest instant deferred work becomes eligible, if any is deferred.
    fn next_deferred_at(&self) -> Option<LogicalInstant> {
        self.deferred
            .values()
            .map(|(_, eligible_at)| *eligible_at)
            .min()
    }

    fn promote_due(&mut self, now: LogicalInstant) {
        let due = self
            .deferred
            .iter()
            .filter(|(_, (_, eligible_at))| *eligible_at <= now)
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in due {
            let Some((work, _)) = self.deferred.remove(&key) else {
                continue;
            };
            if self.generations.get(&key).copied() == Some(work.generation)
                && self.queued.insert(key)
            {
                self.ready.push_back(work);
            }
        }
    }

    fn invalidate(&mut self, key: &str) {
        self.generations.remove(key);
        self.deferred.remove(key);
        self.queued.remove(key);
        self.active.remove(key);
        self.backoff.remove(key);
        self.ready.retain(|work| work.subscription.to_full() != key);
    }

    fn invalidate_all(&mut self) {
        self.generations.clear();
        self.deferred.clear();
        self.queued.clear();
        self.ready.clear();
        self.active.clear();
        self.backoff.clear();
    }

    fn invalidate_projects_where(&mut self, matches: impl Fn(&str) -> bool) {
        let keys = self
            .generations
            .keys()
            .filter_map(|key| {
                fireemu_core_pubsub::SubscriptionName::parse(key)
                    .ok()
                    .filter(|name| matches(name.project()))
                    .map(|_| key.clone())
            })
            .collect::<Vec<_>>();
        for key in keys {
            self.invalidate(&key);
        }
    }
}

/// A message handed to the functions bridge for topic-trigger delivery.
#[derive(Debug, Clone)]
pub struct BridgeMessage {
    /// The broker record shared with every subscription.
    pub message: Arc<fireemu_core_pubsub::StoredMessage>,
}

/// Why a topic-trigger admission failed before broker publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopicDeliveryError {
    /// The complete trigger fan-out would exceed the Functions retention bound.
    Capacity,
    /// The Functions runtime is shutting down or otherwise unavailable.
    Unavailable,
    /// A generated trigger event was invalid.
    InvalidEvent,
}

/// A reserved topic-trigger fan-out that becomes visible only after the broker publication is
/// committed.
pub trait TopicDeliveryReservation: Send {
    /// Commits every delivery admitted by the reservation.
    fn commit(self: Box<Self>);
}

/// Bridge to the Functions runtime: a message published on a topic is also delivered to any
/// Cloud Function subscribed to that topic (EVTINFRA-02). Admission is fallible and occurs before
/// the broker makes the publication visible.
pub trait TopicDelivery: Send + Sync {
    /// Reserves the complete topic-trigger fan-out for `messages` published on the canonical
    /// `projects/{project}/topics/{topic}` resource.
    fn reserve(
        &self,
        topic: &str,
        messages: &[BridgeMessage],
    ) -> Result<Box<dyn TopicDeliveryReservation>, TopicDeliveryError>;

    /// Reserves a Scheduler publication whose schedule handler is admitted separately. Ordinary
    /// topic subscribers still receive the message; bridges without schedules use normal admission.
    fn reserve_scheduler(
        &self,
        topic: &str,
        messages: &[BridgeMessage],
    ) -> Result<Box<dyn TopicDeliveryReservation>, TopicDeliveryError> {
        self.reserve(topic, messages)
    }

    /// Returns a notification raised when a failed capacity admission may succeed again.
    /// Implementations should notify it after releasing a reservation; adapters without a
    /// recoverable capacity signal leave the retry driver disabled.
    fn recovery_notify(&self) -> Option<Arc<Notify>> {
        None
    }
}

/// The shared state a Pub/Sub adapter serves: the core registry, the virtual clock and the
/// optional Functions bridge.
#[derive(Clone)]
pub struct PubSubHandle {
    paging_policy: PagingPolicy,
    local_bearer_token: Option<String>,
    /// Production's REST negative cache; `None` (the default) serves the steady state.
    rest_negative_cache: Option<Arc<Mutex<RestNegativeCache>>>,
    state: Arc<Mutex<PubSubState>>,
    delivery_notify: Arc<Notify>,
    delivery_revision: Arc<AtomicU64>,
    #[cfg(test)]
    stream_pull_checks: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    stream_output_budget_limit: usize,
    #[cfg(test)]
    stream_output_budgets: Arc<Mutex<BTreeMap<String, std::sync::Weak<subscriber::OutputBudget>>>>,
    delivery_observer: Arc<dyn Fn() + Send + Sync>,
    #[allow(dead_code)] // Keeps the clock's weak observer registered for the handle lifetime.
    clock_observer: Arc<fireemu_core_session::clock::ClockObserver>,
    clock: Arc<Mutex<VirtualClock>>,
    bridge: Option<Arc<dyn TopicDelivery>>,
    publication_gate: Arc<Mutex<()>>,
    dead_letter_gate: Arc<Mutex<()>>,
    /// Empty polls of waiting unary Pulls, so tests can act once a Pull is waiting.
    unary_empty_polls: Arc<AtomicU64>,
    push_dispatch: Arc<Mutex<PushDispatchState>>,
    push_dispatcher: Arc<Mutex<PushDispatcherLifecycle>>,
    dead_letter_dispatcher: Arc<Mutex<DeadLetterDispatcherLifecycle>>,
    push_ready_notify: Arc<Notify>,
    push_idle_notify: Arc<Notify>,
    push_state_version: Arc<AtomicU64>,
    push_cancel_notify: Arc<Notify>,
    push_clock_notify: Arc<Notify>,
    dead_letter_cancel_notify: Arc<Notify>,
    /// The time ack deadlines and backoff are kept in ([`delivery_clock`]).
    delivery_clock: Arc<Mutex<delivery_clock::DeliveryClock>>,
    /// Monotonic origin of the delivery clock's wall readings.
    wall_origin: std::time::Instant,
    /// Runs in a push quantum between its empty pull and its deadline lookup (tests only).
    #[cfg(test)]
    quantum_pause: Arc<Mutex<Option<QuantumPause>>>,
    /// Whether the hint that a push backoff waits on a still clock was printed.
    push_still_clock_hinted: Arc<std::sync::atomic::AtomicBool>,
    /// Wall time added to every reading, so a test can let wall time pass without sleeping.
    #[cfg(test)]
    wall_skew_nanos: Arc<AtomicU64>,
    /// Pins delivery and pull scheduling to the same wall instant in clock tests.
    #[cfg(test)]
    freeze_wall_at_origin: bool,
    /// Pins only the delivery clock's wall time; wakes keep following Tokio's clock, so an
    /// expired wake is rescheduled at the safety cadence rather than spinning, while lease
    /// deadlines stay exact.
    #[cfg(test)]
    freeze_delivery_wall: bool,
}

/// Bounded summary of a single Pub/Sub push subscription's settle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushSubscriptionSettle {
    /// Full subscription resource name (`projects/{p}/subscriptions/{s}`).
    pub subscription: String,
    /// Current dispatch state: `"in_flight"`, `"ready"`, or `"deferred"`.
    pub state: &'static str,
    /// Consecutive failed push attempts recorded in the subscription's backoff state.
    pub consecutive_failures: u32,
    /// Virtual-clock instant when the next push retry becomes eligible, when deferred.
    pub next_retry_at: Option<LogicalInstant>,
}

/// Bounded projection of the Pub/Sub push broker's settle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushSettleSnapshot {
    /// Push deliveries currently executing against an endpoint.
    pub in_flight: usize,
    /// Push subscriptions queued for immediate dispatch.
    pub ready: usize,
    /// Push subscriptions waiting on backoff or retry delay.
    pub deferred: usize,
    /// Earliest virtual-clock instant when any deferred push becomes eligible to retry.
    pub next_eligible_retry_at: Option<LogicalInstant>,
    /// Bounded list of active, ready, and deferred push subscriptions.
    pub subscriptions: Vec<PushSubscriptionSettle>,
    /// Number of subscriptions omitted because `subscriptions` hit the caller's bound.
    pub truncated: usize,
}

/// Effective per-attempt push delivery configuration read from the current subscription.
struct PushDeliveryTarget {
    endpoint: String,
    report_delivery_attempt: bool,
    ack_deadline: std::time::Duration,
}

/// Messages leased by one pull, with whether their delivery attempt is reported. The report is
/// read from the subscription's configuration under the same state lock that leases the
/// messages, so a dead-letter policy added or removed while a stream is open or a Pull waits
/// applies to the next delivery (production and the official emulator report deliveryAttempt
/// only with a policy).
#[derive(Debug)]
pub(crate) struct Pulled {
    pub(crate) received: Vec<ReceivedMessage>,
    pub(crate) report_attempt: bool,
}

impl Pulled {
    fn reports_attempt(state: &PubSubState, subscription: &SubscriptionName) -> bool {
        state
            .subscription_config(subscription)
            .is_ok_and(|config| config.dead_letter_policy.is_some())
    }
}

impl PubSubHandle {
    /// Builds a handle over shared state, the clock and an optional Functions bridge.
    #[must_use]
    pub fn new(
        state: Arc<Mutex<PubSubState>>,
        clock: Arc<Mutex<VirtualClock>>,
        bridge: Option<Arc<dyn TopicDelivery>>,
    ) -> Self {
        let delivery_notify = Arc::new(Notify::new());
        let delivery_revision = Arc::new(AtomicU64::new(0));
        let signal = delivery_notify.clone();
        let revision = delivery_revision.clone();
        let delivery_observer: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            revision.fetch_add(1, Ordering::Release);
            signal.notify_waiters();
        });
        state
            .lock()
            .expect("pubsub state lock")
            .observe_delivery(&delivery_observer);
        let signal = delivery_notify.clone();
        let revision = delivery_revision.clone();
        let clock_observer: Arc<fireemu_core_session::clock::ClockObserver> = Arc::new(move |_| {
            revision.fetch_add(1, Ordering::Release);
            signal.notify_waiters();
        });
        clock.lock().expect("clock lock").observe(&clock_observer);
        let (start, still) = {
            let clock = clock.lock().expect("clock lock");
            (clock.now(), !clock.is_following())
        };
        Self {
            delivery_clock: Arc::new(Mutex::new(delivery_clock::DeliveryClock::new(
                start, 0, still,
            ))),
            wall_origin: std::time::Instant::now(),
            push_still_clock_hinted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(test)]
            quantum_pause: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            wall_skew_nanos: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            freeze_wall_at_origin: false,
            #[cfg(test)]
            freeze_delivery_wall: false,
            paging_policy: PagingPolicy::Emulator,
            local_bearer_token: None,
            rest_negative_cache: None,
            state,
            delivery_notify,
            delivery_revision,
            #[cfg(test)]
            stream_pull_checks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            stream_output_budget_limit: 16 * 1024 * 1024,
            #[cfg(test)]
            stream_output_budgets: Arc::new(Mutex::new(BTreeMap::new())),
            delivery_observer,
            clock_observer,
            clock,
            bridge,
            publication_gate: Arc::new(Mutex::new(())),
            dead_letter_gate: Arc::new(Mutex::new(())),
            unary_empty_polls: Arc::new(AtomicU64::new(0)),
            push_dispatch: Arc::new(Mutex::new(PushDispatchState::default())),
            push_dispatcher: Arc::new(Mutex::new(PushDispatcherLifecycle::default())),
            dead_letter_dispatcher: Arc::new(Mutex::new(DeadLetterDispatcherLifecycle::default())),
            push_ready_notify: Arc::new(Notify::new()),
            push_idle_notify: Arc::new(Notify::new()),
            push_state_version: Arc::new(AtomicU64::new(0)),
            push_cancel_notify: Arc::new(Notify::new()),
            push_clock_notify: Arc::new(Notify::new()),
            dead_letter_cancel_notify: Arc::new(Notify::new()),
        }
    }

    /// Selects compatibility behavior for lists, unary delivery and dead-letter authority. The default follows the official emulator.
    #[must_use]
    pub fn with_paging_policy(mut self, policy: PagingPolicy) -> Self {
        self.state()
            .set_dead_letter_iam_enforcement(policy == PagingPolicy::Strict);
        self.paging_policy = policy;
        self
    }

    /// Whether strict dead-letter forwarding needs the resource grants production needs (the
    /// Pub/Sub service agent as subscriber on the source subscription and publisher on the
    /// dead-letter topic, with the project number configured). `false` forwards without them.
    #[must_use]
    pub fn with_dead_letter_grants_required(self, required: bool) -> Self {
        self.state().set_dead_letter_grants_required(required);
        self
    }

    /// Whether the REST frontend reproduces production's negative cache: a real 404 of a GET or
    /// PATCH of a subscription is repeated, on the same connection, for about 10 s even after the
    /// subscription exists, and GET, PATCH and DELETE of it are answered from that entry. Off by
    /// default, because it makes a test that creates a resource right after probing it fail; the
    /// `pubsub.restNegativeCache = "production"` setting (an explicit opt-in; `productionExact` does
    /// not select it) turns it on. gRPC, topics and snapshots are never affected. The rule is the one
    /// two production recordings settle.
    #[must_use]
    pub fn with_rest_negative_cache(mut self, enabled: bool) -> Self {
        self.rest_negative_cache =
            enabled.then(|| Arc::new(Mutex::new(RestNegativeCache::default())));
        self
    }

    /// The number of entries the REST negative cache holds (tests).
    #[doc(hidden)]
    #[must_use]
    pub fn rest_negative_cache_len(&self) -> usize {
        self.rest_negative_cache
            .as_ref()
            .map_or(0, |cache| cache.lock().expect("negative cache lock").len())
    }

    /// The number of empty polls waiting unary Pulls have made (tests): a test that changes the
    /// subscription while a Pull waits acts once this has moved, not after a fixed sleep.
    #[doc(hidden)]
    #[must_use]
    pub fn unary_empty_polls(&self) -> u64 {
        self.unary_empty_polls.load(Ordering::SeqCst)
    }

    /// Returns whether the REST negative cache is enabled.
    #[doc(hidden)]
    #[must_use]
    pub fn rest_negative_cache_enabled(&self) -> bool {
        self.rest_negative_cache.is_some()
    }

    /// Configures one exact local fixture Bearer for strict admission; emulator ignores it.
    /// This does not verify Google credentials or model an IAM principal.
    #[must_use]
    pub fn with_local_bearer_token(mut self, token: Option<String>) -> Self {
        self.local_bearer_token = token;
        self
    }

    /// The current virtual-clock instant.
    fn now(&self) -> LogicalInstant {
        self.clock.lock().expect("clock lock").now()
    }

    /// The delivery time ([`delivery_clock`]): what ack deadlines, retry backoff and push
    /// backoff are set and compared in. The logical clock is read first, as [`Self::now`] is.
    #[cfg(test)]
    pub(crate) fn delivery_now(&self) -> LogicalInstant {
        self.delivery_reading().0.delivery
    }

    /// The delivery time and how far it is ahead of the logical clock. The logical clock is
    /// read while the delivery clock is held, so readings are applied in the order they were
    /// taken (an older sample applied late would look like a rewind).
    fn delivery_reading(
        &self,
    ) -> (
        fireemu_core_pubsub::DeliveryTimes,
        fireemu_core_types::time::LogicalDuration,
    ) {
        let mut delivery = self.delivery_clock.lock().expect("delivery clock lock");
        let (logical, stands_still) = {
            let clock = self.clock.lock().expect("clock lock");
            (clock.now(), !clock.is_following())
        };
        #[allow(unused_mut)]
        let mut wall = self.wall_origin.elapsed().as_nanos();
        #[cfg(test)]
        {
            if self.freeze_wall_at_origin || self.freeze_delivery_wall {
                wall = 0;
            }
            wall += u128::from(self.wall_skew_nanos.load(Ordering::Acquire));
        }
        let at = delivery.observe(logical, wall, stands_still);
        (
            fireemu_core_pubsub::DeliveryTimes::new(logical, at),
            delivery.offset(),
        )
    }

    /// Lets `seconds` of wall time pass for the delivery clock, without sleeping.
    #[cfg(test)]
    pub(crate) fn pass_wall_time(&self, seconds: u64) {
        self.wall_skew_nanos
            .fetch_add(seconds * 1_000_000_000, Ordering::AcqRel);
    }

    /// Locks the core state.
    /// Returns `(topic_count, subscription_count)` for `project`.
    #[must_use]
    pub fn resource_counts(&self, project: &str) -> (usize, usize) {
        let state = self.state();
        (
            state.list_topics(project).len(),
            state.list_subscriptions(project).len(),
        )
    }

    fn state(&self) -> std::sync::MutexGuard<'_, PubSubState> {
        self.state.lock().expect("pubsub state lock")
    }

    /// Acquires the dead-letter serialization gate. When combining with `lock_publication()` and
    /// broker state locks, always acquire in order: dead-letter gate -> publication gate -> state.
    pub fn lock_dead_letter_gate(&self) -> Result<std::sync::MutexGuard<'_, ()>, String> {
        self.dead_letter_gate
            .lock()
            .map_err(|_| "the Pub/Sub dead-letter gate is poisoned".to_owned())
    }

    /// Locks the publication coordinator. Reset and snapshot restore paths use this same lock so
    /// a Functions reservation cannot be invalidated between admission and commit.
    ///
    /// # Errors
    ///
    /// Returns the refusal when the gate is poisoned. A panic here would be the second one:
    /// the gate is held across the control-plane transitions that publish and reset Pub/Sub
    /// state, so panicking on a poisoned gate turns one earlier failure into a permanent one
    /// for every caller that needs it.
    pub fn lock_publication(&self) -> Result<std::sync::MutexGuard<'_, ()>, String> {
        self.publication_gate
            .lock()
            .map_err(|_| "the Pub/Sub publication gate is poisoned".to_owned())
    }

    /// Shares the publication coordinator with session reset and snapshot hooks.
    #[must_use]
    pub fn publication_gate(&self) -> Arc<Mutex<()>> {
        self.publication_gate.clone()
    }

    /// The session's clock-advance hook: expires every lapsed lease, each on the clock it was
    /// written in, and wakes delivery. A logical-only `expire_all` would judge a pull lease on
    /// the logical clock and stamp its retry there.
    pub fn expire_lapsed_on_clock_advance(&self) {
        let times = self.lease_times();
        self.state().expire_all(times);
        self.on_clock_changed();
    }

    /// Wakes push workers after the shared virtual clock advances. The core state must be expired
    /// before this is called so a deadline-based redelivery is visible to the next pull.
    pub fn on_clock_changed(&self) {
        (self.delivery_observer)();
        self.push_state_version.fetch_add(1, Ordering::AcqRel);
        self.push_clock_notify.notify_waiters();
        self.push_ready_notify.notify_one();
        self.push_idle_notify.notify_waiters();
    }

    fn start_dead_letter_dispatcher(&self) {
        let Some(recovery_notify) = self
            .bridge
            .as_ref()
            .and_then(|bridge| bridge.recovery_notify())
        else {
            return;
        };
        let mut lifecycle = self
            .dead_letter_dispatcher
            .lock()
            .expect("dead-letter dispatcher lock");
        if lifecycle.stopped || lifecycle.task.is_some() {
            return;
        }
        let handle = self.clone();
        lifecycle.task = Some(tokio::spawn(async move {
            handle.run_dead_letter_dispatcher(recovery_notify).await;
        }));
    }

    /// Serializes dead-letter snapshots with destination publication and source completion. The
    /// gate is acquired before the state and publication locks so a pull cannot race a retry with
    /// a stale `ForwardPending` snapshot.
    fn lock_dead_letter(&self) -> std::sync::MutexGuard<'_, ()> {
        self.dead_letter_gate
            .lock()
            .expect("Pub/Sub dead-letter lock")
    }

    fn topic_delivery_error(error: TopicDeliveryError) -> PubSubError {
        match error {
            TopicDeliveryError::Capacity => {
                PubSubError::resource_exhausted("Functions topic-trigger admission was exhausted")
            }
            TopicDeliveryError::Unavailable => {
                PubSubError::failed_precondition("Functions topic-trigger runtime is unavailable")
            }
            TopicDeliveryError::InvalidEvent => {
                PubSubError::invalid_argument("Functions topic-trigger event is invalid")
            }
        }
    }

    /// Prepares and commits one publication through the broker and every configured topic
    /// delivery bridge. A bridge reservation is dropped automatically when broker admission
    /// fails, so neither side can observe a partial publication.
    fn publish_locked(
        &self,
        topic: &TopicName,
        messages: Vec<PubsubMessage>,
    ) -> Result<Vec<Arc<StoredMessage>>, PubSubError> {
        let now = self.now();
        let mut state = self.state();
        if self.paging_policy == PagingPolicy::Strict
            && messages.len() <= fireemu_core_pubsub::state::MAX_MESSAGES_PER_PUBLISH
            && state.topic_exists(topic)
        {
            // Preserve topic, count, and individual-message error precedence before batch validation.
            for message in &messages {
                message.validate()?;
            }
            if let Some(first) = messages.first() {
                if messages
                    .iter()
                    .any(|message| message.ordering_key != first.ordering_key)
                {
                    return Err(PubSubError::failed_precondition(
                        "In a single publish request, all messages must have no ordering key or they must all have the same ordering key. [code=539b]",
                    ));
                }
            }
        }
        let (published, bridge_reservation) =
            state.publish_shared_admitted(topic, messages, now, |prepared| {
                self.reserve_publication(topic, prepared, false)
            })?;
        drop(state);
        self.finish_publication(topic, bridge_reservation);
        Ok(published)
    }

    /// Admits and commits one publication that `prepare` builds against the locked state, at `now`, through the broker and
    /// every configured topic delivery bridge.
    fn publish_prepared(
        &self,
        topic: &TopicName,
        now: LogicalInstant,
        scheduler: bool,
        prepare: impl FnOnce(
            &mut PubSubState,
        ) -> Result<fireemu_core_pubsub::PreparedPublication, PubSubError>,
    ) -> Result<Vec<Arc<StoredMessage>>, PubSubError> {
        let mut state = self.state();
        let prepared = prepare(&mut state)?;
        let bridge_reservation =
            self.reserve_publication(topic, prepared.published_messages(), scheduler)?;
        let published = state.commit_prepared(prepared, now)?;
        drop(state);
        self.finish_publication(topic, bridge_reservation);
        Ok(published)
    }

    fn reserve_publication(
        &self,
        topic: &TopicName,
        published: &[Arc<StoredMessage>],
        scheduler: bool,
    ) -> Result<Option<Box<dyn TopicDeliveryReservation>>, PubSubError> {
        self.bridge
            .as_ref()
            .map(|bridge| {
                let bridge_messages = published
                    .iter()
                    .cloned()
                    .map(|message| BridgeMessage { message })
                    .collect::<Vec<_>>();
                let reservation = if scheduler {
                    bridge.reserve_scheduler(&topic.to_full(), &bridge_messages)
                } else {
                    bridge.reserve(&topic.to_full(), &bridge_messages)
                };
                reservation.map_err(Self::topic_delivery_error)
            })
            .transpose()
    }

    fn finish_publication(
        &self,
        topic: &TopicName,
        bridge_reservation: Option<Box<dyn TopicDeliveryReservation>>,
    ) {
        if let Some(reservation) = bridge_reservation {
            reservation.commit();
        }
        self.schedule_push(topic);
    }

    /// Publishes a batch through broker admission and every configured topic delivery bridge.
    /// The broker is unchanged when a bridge refuses the complete fan-out.
    pub fn publish(
        &self,
        topic: &TopicName,
        messages: Vec<PubsubMessage>,
    ) -> Result<Vec<Arc<StoredMessage>>, PubSubError> {
        let _publication = self.lock_publication();
        self.publish_locked(topic, messages)
    }

    /// Publishes messages that carry the identifier the caller chose, stamped with the publish time `at` (the instant of
    /// the occurrence that caused them), through the same admission and bridges as [`Self::publish`]. Cloud Scheduler's
    /// publish for a first-generation schedule is one: the message id and the publish time are the ones the handler's
    /// context reports.
    pub fn publish_with_message_ids(
        &self,
        topic: &TopicName,
        messages: Vec<(PubsubMessage, String)>,
        at: LogicalInstant,
    ) -> Result<Vec<Arc<StoredMessage>>, PubSubError> {
        let _publication = self.lock_publication();
        self.publish_prepared(topic, at, false, |state| {
            state.prepare_publish_with_message_ids(topic, messages, at)
        })
    }

    /// Publishes a Scheduler message after its schedule handler has been reserved separately.
    /// Broker subscribers and ordinary Functions topic subscribers retain the same admission and commit order.
    pub fn publish_scheduler_message(
        &self,
        topic: &TopicName,
        message: PubsubMessage,
        message_id: String,
        at: LogicalInstant,
    ) -> Result<Vec<Arc<StoredMessage>>, PubSubError> {
        let _publication = self.lock_publication();
        self.publish_prepared(topic, at, true, |state| {
            state.prepare_publish_with_message_ids(topic, vec![(message, message_id)], at)
        })
    }

    /// Pulls from the broker and routes exhausted messages through the same publication
    /// coordinator used by ordinary publishes. A destination admission failure leaves the source
    /// message pending for a later retry, while the source pull response remains successful.
    pub fn pull(
        &self,
        subscription: &SubscriptionName,
        max: usize,
    ) -> Result<Vec<ReceivedMessage>, PubSubError> {
        self.pull_batched(subscription, max, OrderedPullBatching::Mixed)
            .map(|pulled| pulled.received)
    }

    fn pull_batched(
        &self,
        subscription: &SubscriptionName,
        max: usize,
        batching: OrderedPullBatching,
    ) -> Result<Pulled, PubSubError> {
        let times = self.lease_times();
        let _dead_letter = self.lock_dead_letter();
        self.pull_batched_locked(subscription, max, batching, times)
    }

    /// A pull at `now`. Pull subscribers pull in delivery time; push delivery keeps the logical
    /// clock, whose backoff only an advance releases.
    fn pull_batched_locked(
        &self,
        subscription: &SubscriptionName,
        max: usize,
        batching: OrderedPullBatching,
        times: fireemu_core_pubsub::DeliveryTimes,
    ) -> Result<Pulled, PubSubError> {
        let (outcome, report_attempt) = {
            let mut state = self.state();
            let outcome =
                state.pull_with_dead_letters_batching(subscription, max, times, batching)?;
            (outcome, Pulled::reports_attempt(&state, subscription))
        };
        self.commit_dead_letters_locked(&outcome.dead_lettered);
        Ok(Pulled {
            received: outcome.received,
            report_attempt,
        })
    }

    /// Atomically admits adapter output storage between broker selection and delivery leases.
    /// `lease` is the stream's ack deadline; `None` leases for the subscription's.
    fn pull_admitted(
        &self,
        subscription: &SubscriptionName,
        max: usize,
        lease: Option<fireemu_core_types::time::LogicalDuration>,
        admit: impl FnOnce(&[&StoredMessage]) -> bool,
    ) -> Result<Pulled, PubSubError> {
        #[cfg(test)]
        self.stream_pull_checks.fetch_add(1, Ordering::Relaxed);
        let _dead_letter = self.lock_dead_letter();
        let times = self.lease_times();
        let (outcome, report_attempt) = {
            let mut state = self.state();
            let outcome = state.pull_with_dead_letters_admitted(
                subscription,
                max,
                times,
                OrderedPullBatching::Mixed,
                lease,
                admit,
            )?;
            (outcome, Pulled::reports_attempt(&state, subscription))
        };
        self.commit_dead_letters_locked(&outcome.dead_lettered);
        Ok(Pulled {
            received: outcome.received,
            report_attempt,
        })
    }

    /// Notifications drive delivery. A bounded safety recheck also handles a raw registry/clock
    /// replacement, which can discard observers. Wall time never advances the logical clock.
    fn pull_recheck_at(
        &self,
        subscription: &SubscriptionName,
        scheduled: &mut Option<(LogicalInstant, Option<LogicalInstant>, tokio::time::Instant)>,
    ) -> tokio::time::Instant {
        // The cache is keyed on the logical clock; deadlines are in delivery time, which moves
        // with wall time on a frozen clock, so the wake below is a real wait.
        let times = self.lease_times();
        let logical = times.logical;
        let (now, deadline) = {
            let state = self.state();
            let now = Self::lease_now(&state, subscription, times);
            (
                now,
                state.next_pull_deadline(subscription, times).ok().flatten(),
            )
        };
        let wall = tokio::time::Instant::now();
        #[cfg(test)]
        let wall = if self.freeze_wall_at_origin {
            tokio::time::Instant::from_std(self.wall_origin)
        } else {
            wall
        };
        let fallback = std::time::Duration::from_secs(1);
        if let Some((seen_now, seen_deadline, wake)) = scheduled {
            if *seen_now == logical && *seen_deadline == deadline {
                // A pinned virtual clock must not repeatedly fire a wall timer at an unchanged
                // near-future logical deadline. After checking it once, use the safety cadence.
                if *wake <= wall {
                    *wake = wall + fallback;
                }
                return *wake;
            }
        }
        let delay = deadline
            .and_then(|deadline| deadline.as_nanos().checked_sub(now.as_nanos()))
            .and_then(|nanos| u64::try_from(nanos).ok())
            .map_or(fallback, |nanos| {
                fallback.min(std::time::Duration::from_nanos(nanos))
            });
        let wake = wall + delay;
        *scheduled = Some((logical, deadline, wake));
        wake
    }

    /// Waits within this request for strict unary delivery, without retaining a broker lock.
    /// The twenty-second empty-response ceiling is a local bound, not a production timing claim.
    pub(crate) async fn pull_unary(
        &self,
        subscription: &SubscriptionName,
        max: usize,
        return_immediately: bool,
    ) -> Result<Pulled, PubSubError> {
        // Recorded production unary Pull separates unkeyed and keyed messages on ordered
        // subscriptions (H1 R11/N13). StreamingPull and push have no such evidence and stay mixed.
        let batching = if self.paging_policy == PagingPolicy::Strict {
            OrderedPullBatching::SeparateUnkeyed
        } else {
            OrderedPullBatching::Mixed
        };
        if return_immediately || self.paging_policy == PagingPolicy::Emulator {
            return self.pull_batched(subscription, max, batching);
        }
        let started = tokio::time::Instant::now();
        let deadline = started + std::time::Duration::from_secs(20);
        let cadence = std::time::Duration::from_millis(25);
        let mut ticks = tokio::time::interval_at(started + cadence, cadence);
        loop {
            let pulled = self.pull_batched(subscription, max, batching)?;
            if !pulled.received.is_empty() {
                return Ok(pulled);
            }
            self.unary_empty_polls.fetch_add(1, Ordering::SeqCst);
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => return Ok(pulled),
                _ = ticks.tick() => {}
            }
        }
    }

    fn commit_dead_letter(&self, forward: &DeadLetterForward) {
        let _publication = self.lock_publication();
        let now = self.now();
        let published = self.publish_prepared(&forward.dead_letter_topic, now, false, |state| {
            state.prepare_dead_letter_publication(forward, now)
        });
        if published.is_ok() {
            let mut state = self.state();
            let _ = state
                .complete_dead_letter(&forward.source_subscription, &forward.message.message_id);
        }
    }

    fn commit_dead_letters_locked(&self, forwards: &[DeadLetterForward]) {
        for forward in forwards {
            self.commit_dead_letter(forward);
        }
    }

    fn dead_letter_dispatcher_stopped(&self) -> bool {
        self.dead_letter_dispatcher
            .lock()
            .expect("dead-letter dispatcher lock")
            .stopped
    }

    fn has_pending_dead_letters(&self) -> bool {
        self.state().has_pending_dead_letters()
    }

    async fn run_dead_letter_dispatcher(&self, recovery_notify: Arc<Notify>) {
        loop {
            let notified = recovery_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let cancelled = self.dead_letter_cancel_notify.notified();
            tokio::pin!(cancelled);
            cancelled.as_mut().enable();
            if self.dead_letter_dispatcher_stopped() {
                return;
            }
            if self.has_pending_dead_letters() {
                self.retry_pending_dead_letters();
            }
            tokio::select! {
                () = &mut notified => {},
                () = &mut cancelled => return,
            }
        }
    }

    /// Retries dead-letter transfers that were retained after a destination admission failure.
    /// Callers invoke this after an acknowledgement or another operation that may reclaim
    /// destination retention capacity.
    pub(crate) fn retry_pending_dead_letters(&self) {
        let _dead_letter = self.lock_dead_letter();
        let pending = self.state().pending_dead_letters();
        self.commit_dead_letters_locked(&pending);
    }

    /// Seeks a subscription to a point in time.
    ///
    /// The seek is serialized with dead-letter forwarding: a transfer that has already published
    /// to the destination completes its source before the seek rewrites the delivery states, so a
    /// replay cannot duplicate a committed transfer. A seek also republishes the resulting backlog
    /// to an idle push subscriber, which would otherwise wait for an unrelated operation.
    pub fn seek_to_time(
        &self,
        subscription: &SubscriptionName,
        time: LogicalInstant,
    ) -> Result<(), PubSubError> {
        let now = self.now();
        self.seek_locked(subscription, |state| {
            state.seek_to_time(subscription, time, now)
        })
    }

    /// Seeks a subscription to a snapshot. See [`PubSubHandle::seek_to_time`] for the ordering
    /// guarantees this shares with dead-letter forwarding and push delivery.
    pub fn seek_to_snapshot(
        &self,
        subscription: &SubscriptionName,
        snapshot: &str,
    ) -> Result<(), PubSubError> {
        let now = self.now();
        self.seek_locked(subscription, |state| {
            state.seek_to_snapshot(subscription, snapshot, now)
        })
    }

    fn seek_locked(
        &self,
        subscription: &SubscriptionName,
        seek: impl FnOnce(&mut PubSubState) -> Result<(), PubSubError>,
    ) -> Result<(), PubSubError> {
        let topic = {
            let _dead_letter = self.lock_dead_letter();
            let mut state = self.state();
            seek(&mut state)?;
            state.subscription_config(subscription)?.topic.clone()
        };
        self.schedule_push(&topic);
        Ok(())
    }

    /// Applies one `StreamingPull` frame from a single clock sample: lapsed leases expire once
    /// (each on its own clock), then the acks, then each `(ack id, seconds)` deadline change, all
    /// under one broker lock.
    pub(crate) fn apply_stream_frame(
        &self,
        subscription: &SubscriptionName,
        ack_ids: &[String],
        changes: &[(String, u32)],
    ) -> Result<(), PubSubError> {
        if ack_ids.is_empty() && changes.is_empty() {
            return Ok(());
        }
        let times = self.lease_times();
        {
            let mut state = self.state();
            let now = Self::expire_lapsed_leases(&mut state, subscription, times)?;
            if !ack_ids.is_empty() {
                state.acknowledge(subscription, ack_ids)?;
            }
            state.modify_ack_deadlines(subscription, changes, now)?;
        }
        // An ack can make room for a pending dead-letter transfer; retrying is cheap and
        // idempotent, so every frame does it.
        self.retry_pending_dead_letters();
        Ok(())
    }

    /// `ModifyPushConfig`.
    pub(crate) fn update_push_config(
        &self,
        subscription: &SubscriptionName,
        push: fireemu_core_pubsub::PushConfig,
    ) -> Result<(), PubSubError> {
        self.changing_delivery_mode(subscription, |state| {
            state.update_push_config(subscription, push)
        })
    }

    /// Runs a configuration change under the broker lock. When it turns a pull subscription into
    /// a push one, retained retry times and lease deadlines move from delivery time to logical
    /// time (push waits on the logical clock), and back the other way.
    pub(crate) fn changing_delivery_mode<T>(
        &self,
        subscription: &SubscriptionName,
        change: impl FnOnce(&mut PubSubState) -> Result<T, PubSubError>,
    ) -> Result<T, PubSubError> {
        let times = self.lease_times();
        let mut state = self.state();
        state.subscription_config(subscription)?;
        let out = change(&mut state)?;
        // Each retained stamp still names its clock; converting keeps one clock per mode, so
        // the deadlines the dispatcher and the recheck timer read are on the mode's clock.
        if state.subscription_config(subscription).is_ok() {
            state.convert_to_lease_clock(subscription, times)?;
        }
        Ok(out)
    }

    /// Modifies the ack deadline of `ack_ids` (zero nacks) at delivery time.
    pub(crate) fn modify_ack_deadline(
        &self,
        subscription: &SubscriptionName,
        ack_ids: &[String],
        seconds: u32,
    ) -> Result<(), PubSubError> {
        let times = self.lease_times();
        let mut state = self.state();
        let now = Self::expire_lapsed_leases(&mut state, subscription, times)?;
        state.modify_ack_deadline(subscription, ack_ids, seconds, now)
    }

    /// One reading of both clocks, taken before the broker lock. Delivery state is always
    /// handed both: each retry and lease is stamped with the clock it was written in, and the
    /// broker judges it on that clock (`fireemu_core_pubsub::LeaseClock`).
    fn lease_times(&self) -> fireemu_core_pubsub::DeliveryTimes {
        self.delivery_reading().0
    }

    /// Expires the subscription's lapsed leases under the broker lock, each on its own clock.
    fn expire_lapsed_leases(
        state: &mut PubSubState,
        subscription: &SubscriptionName,
        times: fireemu_core_pubsub::DeliveryTimes,
    ) -> Result<fireemu_core_pubsub::DeliveryTimes, PubSubError> {
        state.expire_lapsed(subscription, times)?;
        Ok(times)
    }

    /// Now on the clock a subscription writes new leases and retries in: logical time while it
    /// has a push endpoint (push waits on the logical clock, also for a client pull on it),
    /// delivery time otherwise. The broker makes the same choice; this reading is for timers
    /// that wait for the deadlines it reports.
    fn lease_now(
        state: &PubSubState,
        subscription: &SubscriptionName,
        times: fireemu_core_pubsub::DeliveryTimes,
    ) -> LogicalInstant {
        if state
            .subscription_config(subscription)
            .is_ok_and(fireemu_core_pubsub::SubscriptionConfig::is_push)
        {
            times.logical
        } else {
            times.delivery
        }
    }

    /// Reconciles a stream's ack ids with the subscription's live leases, at its lease clock.
    pub(crate) fn retain_outstanding_ack_ids(
        &self,
        subscription: &SubscriptionName,
        ack_ids: &mut std::collections::BTreeSet<String>,
    ) -> Result<(), PubSubError> {
        let times = self.lease_times();
        self.state()
            .retain_outstanding_ack_ids(subscription, ack_ids, times)
    }

    /// A client's acknowledgement: lapsed leases expire first, so an ack that arrives after its
    /// lease lapsed (with nobody pulling since) does not remove the redelivered message.
    pub(crate) fn acknowledge(
        &self,
        subscription: &SubscriptionName,
        ack_ids: &[String],
    ) -> Result<usize, PubSubError> {
        let times = self.lease_times();
        let result = {
            let mut state = self.state();
            Self::expire_lapsed_leases(&mut state, subscription, times)
                .and_then(|_| state.acknowledge(subscription, ack_ids))
        };
        if result.is_ok() {
            self.retry_pending_dead_letters();
        }
        result
    }

    /// The push dispatcher's acknowledgement of a delivery its endpoint accepted. It is not a
    /// late client ack: the request completed while it held the lease, even if a clock move
    /// during the request lapsed that lease, so nothing expires first.
    fn acknowledge_pushed(
        &self,
        subscription: &SubscriptionName,
        ack_id: &str,
    ) -> Result<usize, PubSubError> {
        let result = self.state().acknowledge(subscription, &[ack_id.to_owned()]);
        if result.is_ok() {
            self.retry_pending_dead_letters();
        }
        result
    }

    fn is_current_push_generation(&self, subscription: &str, generation: u64) -> bool {
        let dispatch = self.push_dispatch.lock().expect("push dispatch lock");
        !dispatch.shutting_down
            && dispatch.generations.get(subscription).copied() == Some(generation)
    }

    /// Invalidates a worker for a deleted subscription incarnation. An update keeps the
    /// incarnation so a delivery that already crossed its start point may still acknowledge the
    /// message; the next message reads the updated endpoint immediately before it starts.
    pub(crate) fn invalidate_push_worker(
        &self,
        subscription: &fireemu_core_pubsub::SubscriptionName,
    ) {
        let key = subscription.to_full();
        self.push_dispatch
            .lock()
            .expect("push dispatch lock")
            .invalidate(&key);
        self.push_state_version.fetch_add(1, Ordering::AcqRel);
        self.push_cancel_notify.notify_waiters();
        self.push_ready_notify.notify_one();
        self.push_idle_notify.notify_waiters();
    }

    /// Invalidates all known workers before a project or session reset.
    pub fn invalidate_all_push_workers(&self) {
        self.push_dispatch
            .lock()
            .expect("push dispatch lock")
            .invalidate_all();
        self.push_state_version.fetch_add(1, Ordering::AcqRel);
        self.push_cancel_notify.notify_waiters();
        self.push_ready_notify.notify_one();
        self.push_idle_notify.notify_waiters();
    }

    /// Invalidates queued and active push work owned by matching subscription projects.
    pub fn invalidate_push_workers_where(
        &self,
        matches: impl Fn(&str) -> bool,
    ) -> Result<(), String> {
        self.push_dispatch
            .lock()
            .map_err(|_| "the Pub/Sub push dispatcher is poisoned".to_owned())?
            .invalidate_projects_where(matches);
        self.push_state_version.fetch_add(1, Ordering::AcqRel);
        self.push_cancel_notify.notify_waiters();
        self.push_ready_notify.notify_one();
        self.push_idle_notify.notify_waiters();
        Ok(())
    }

    /// Validates and restores the broker while holding its delivery gates. Invalidation and
    /// broker replacement share the same state guard, so a new cross-project edge or a push
    /// worker cannot reach the restored broker between validation and application.
    pub fn restore_snapshot_scope(
        &self,
        matches: impl Fn(&str) -> bool,
        snapshot: &fireemu_core_pubsub::state::PubSubScopeSnapshot,
    ) -> Result<(), String> {
        let _dead_letter = self.lock_dead_letter_gate()?;
        let _publication = self.lock_publication()?;
        let now = self.now();
        let mut dispatch = self
            .push_dispatch
            .lock()
            .map_err(|_| "the Pub/Sub push dispatcher is poisoned".to_owned())?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "the Pub/Sub state is poisoned".to_owned())?;
        state.validate_restore_scope(&matches, snapshot)?;
        dispatch.invalidate_projects_where(&matches);
        state.restore_scope(&matches, snapshot);
        for (subscription, endpoint) in state.all_push_subscriptions() {
            if matches(subscription.project()) && push::validate_endpoint(&endpoint).is_ok() {
                dispatch.enqueue(subscription, now);
            }
        }
        drop(state);
        drop(dispatch);
        self.push_state_version.fetch_add(1, Ordering::AcqRel);
        self.push_cancel_notify.notify_waiters();
        self.push_ready_notify.notify_one();
        self.push_idle_notify.notify_waiters();
        Ok(())
    }

    /// Starts at most one bounded push worker per subscription. Pull and push share the same
    /// core delivery state, so a successful push acknowledges the same record a pull would see.
    fn schedule_push(&self, topic: &fireemu_core_pubsub::TopicName) {
        let subscriptions = self.state().push_subscriptions(topic);
        let now = self.now();
        let mut dispatch = self.push_dispatch.lock().expect("push dispatch lock");
        for (subscription, endpoint) in subscriptions {
            if push::validate_endpoint(&endpoint).is_ok() {
                dispatch.enqueue(subscription, now);
            }
        }
        drop(dispatch);
        self.push_state_version.fetch_add(1, Ordering::AcqRel);
        self.push_ready_notify.notify_one();
    }

    fn next_push_delivery_at(
        &self,
        subscription: &fireemu_core_pubsub::SubscriptionName,
    ) -> Option<LogicalInstant> {
        self.state().next_delivery_at(subscription).ok().flatten()
    }

    fn start_push_dispatcher(&self) {
        let mut lifecycle = self.push_dispatcher.lock().expect("push dispatcher lock");
        if lifecycle.stopped || lifecycle.task.is_some() {
            return;
        }
        let handle = self.clone();
        lifecycle.task = Some(tokio::spawn(
            async move { handle.run_push_dispatcher().await },
        ));
    }

    async fn run_push_dispatcher(&self) {
        let mut workers = tokio::task::JoinSet::new();
        let mut work_by_task = HashMap::new();
        loop {
            let notified = self.push_ready_notify.notified();
            let clock_notified = self.push_clock_notify.notified();
            tokio::pin!(clock_notified);
            let shutting_down = self
                .push_dispatch
                .lock()
                .expect("push dispatch lock")
                .shutting_down;
            self.push_dispatch
                .lock()
                .expect("push dispatch lock")
                .promote_due(self.now());
            if shutting_down {
                workers.abort_all();
                while workers.join_next().await.is_some() {}
                let mut dispatch = self.push_dispatch.lock().expect("push dispatch lock");
                dispatch.active.clear();
                dispatch.deferred.clear();
                dispatch.ready.clear();
                dispatch.queued.clear();
                drop(dispatch);
                self.push_state_version.fetch_add(1, Ordering::AcqRel);
                self.push_idle_notify.notify_waiters();
                return;
            }
            while workers.len() < MAX_PUSH_WORKERS {
                let work = self
                    .push_dispatch
                    .lock()
                    .expect("push dispatch lock")
                    .claim();
                let Some(work) = work else { break };
                let handle = self.clone();
                let fallback = work.clone();
                let task = workers.spawn(async move {
                    let task_id = tokio::task::id();
                    let result = handle.run_push_quantum(&work).await;
                    (task_id, work, result)
                });
                work_by_task.insert(task.id(), fallback);
            }
            // Deferred work becomes eligible when the clock reaches it. A clock that follows real
            // time gets there with nobody to say so: sleep until then, as well as waiting for a
            // notification. A still clock moves only when told, and that notifies.
            let deferred_wake = tokio::time::sleep(self.deferred_push_wait());
            tokio::pin!(deferred_wake);
            if workers.is_empty() {
                tokio::select! {
                    () = notified => {},
                    () = &mut clock_notified => {},
                    () = &mut deferred_wake => {},
                }
                continue;
            }
            tokio::select! {
                () = notified => {},
                () = &mut clock_notified => {},
                () = &mut deferred_wake => {},
                completed = workers.join_next() => {
                    match completed {
                        Some(Ok((task_id, work, result))) => {
                            work_by_task.remove(&task_id);
                            // Read the clock before the dispatch lock, as every other caller does.
                            let now = self.now();
                            let mut dispatch =
                                self.push_dispatch.lock().expect("push dispatch lock");
                            match result {
                                PushQuantumResult::Continue => dispatch.complete(&work, true),
                                PushQuantumResult::Stop => dispatch.complete(&work, false),
                                PushQuantumResult::Defer(eligible_at) => {
                                    dispatch.defer(work, eligible_at, now);
                                }
                            }
                            drop(dispatch);
                            self.push_state_version.fetch_add(1, Ordering::AcqRel);
                            self.push_idle_notify.notify_waiters();
                        }
                        Some(Err(error)) => {
                            if let Some(work) = work_by_task.remove(&error.id()) {
                                self.push_dispatch
                                    .lock()
                                    .expect("push dispatch lock")
                                    .complete(&work, false);
                                self.push_state_version.fetch_add(1, Ordering::AcqRel);
                                self.push_idle_notify.notify_waiters();
                            }
                        }
                        None => {}
                    }
                }
            }
        }
    }

    /// How long the push dispatcher may sleep before deferred work could be due: the real time
    /// until the earliest deferral on a clock that follows real time (at least 1 ms, at most an
    /// hour), an hour otherwise.
    fn deferred_push_wait(&self) -> std::time::Duration {
        const IDLE: std::time::Duration = std::time::Duration::from_secs(3600);
        let next = self
            .push_dispatch
            .lock()
            .expect("push dispatch lock")
            .next_deferred_at();
        let (now, following) = {
            let clock = self.clock.lock().expect("clock lock");
            (clock.now(), clock.is_following())
        };
        match next {
            Some(next) if following => {
                let nanos = next
                    .as_nanos()
                    .saturating_sub(now.as_nanos())
                    .max(1_000_000);
                std::time::Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX)).min(IDLE)
            }
            _ => IDLE,
        }
    }

    async fn run_push_quantum(&self, work: &PushWork) -> PushQuantumResult {
        let key = work.subscription.to_full();
        if !self.is_current_push_generation(&key, work.generation) {
            return PushQuantumResult::Stop;
        }
        // The gate every delivering path passes: while the subscription owes a push backoff, no
        // request reaches its endpoint, however the work came to be claimed.
        let now = self.now();
        if let Some(resume_at) = self
            .push_backoff_for_key(&key)
            .filter(|resume| *resume > now)
        {
            return PushQuantumResult::Defer(push_resume_after_failure(
                resume_at,
                self.next_push_delivery_at(&work.subscription),
            ));
        }
        // One sample for the pull and for the lookup after it: a lease that lapses between them
        // is still ahead on this sample, so it defers the work instead of being dropped as due.
        let (times, received) = {
            let _dead_letter = self.lock_dead_letter();
            if !self.is_current_push_generation(&key, work.generation) {
                return PushQuantumResult::Stop;
            }
            let times = self.lease_times();
            let received = self
                .pull_batched_locked(&work.subscription, 100, OrderedPullBatching::Mixed, times)
                .map(|pulled| pulled.received)
                .unwrap_or_default();
            (times, received)
        };
        #[cfg(test)]
        {
            let pause = self
                .quantum_pause
                .lock()
                .expect("quantum pause lock")
                .clone();
            if let Some(pause) = pause {
                pause();
            }
        }
        if received.is_empty() {
            // Nothing is deliverable yet. The retry policy schedules the next message; whether it
            // or an elapsing backoff decides, the subscription is looked at again then.
            // A lease still outstanding (one taken before a switch from pull, or an in-flight
            // attempt of another worker) comes back when it lapses: look again then.
            let lease = self
                .state()
                .next_pull_deadline(&work.subscription, times)
                .ok()
                .flatten();
            let next = self
                .next_push_delivery_at(&work.subscription)
                .into_iter()
                .chain(lease)
                .min();
            return match next {
                Some(next) if next > now => PushQuantumResult::Defer(next),
                Some(_) => PushQuantumResult::Continue,
                None => PushQuantumResult::Stop,
            };
        }
        match self
            .deliver_push_messages(&work.subscription, &key, work.generation, received)
            .await
        {
            // The backoff belongs to the incarnation that delivered, not to the name. The
            // subscription may have been deleted and recreated while the endpoint was being
            // awaited, and then this worker owns nothing and stops without touching it.
            PushAttemptOutcome::Delivered => {
                if self.clear_push_backoff(&key, work.generation) {
                    PushQuantumResult::Continue
                } else {
                    PushQuantumResult::Stop
                }
            }
            // The endpoint failed, so the subscription owes its push backoff before the next
            // attempt. The retry policy may ask for longer, and then it decides.
            PushAttemptOutcome::Failed => match self.record_push_failure(&key, work.generation) {
                Some(resume_at) => PushQuantumResult::Defer(push_resume_after_failure(
                    resume_at,
                    self.next_push_delivery_at(&work.subscription),
                )),
                None => PushQuantumResult::Stop,
            },
            PushAttemptOutcome::Invalidated => PushQuantumResult::Stop,
        }
    }

    /// The instant this subscription's push delivery may resume, when a backoff is in force.
    fn push_backoff_for_key(&self, key: &str) -> Option<LogicalInstant> {
        self.push_dispatch
            .lock()
            .expect("push dispatch lock")
            .backoff_resume_at(key)
    }

    /// The instant push delivery may resume on a subscription its push backoff is holding, or
    /// `None` when its endpoint is not failing. Push delivery throttles the whole subscription
    /// after a failed attempt, independently of any per-message retry policy, so this is the
    /// observable state of that throttle.
    #[must_use]
    pub fn push_backoff_resume_at(
        &self,
        subscription: &fireemu_core_pubsub::SubscriptionName,
    ) -> Option<LogicalInstant> {
        self.push_backoff_for_key(&subscription.to_full())
    }

    fn subscription_project(key: &str) -> Option<&str> {
        let rest = key.strip_prefix("projects/")?;
        let (project, tail) = rest.split_once("/subscriptions/")?;
        (!project.is_empty() && !tail.is_empty()).then_some(project)
    }

    /// Monotonically increasing counter incremented on every push broker state transition.
    #[must_use]
    pub fn push_state_version(&self) -> u64 {
        self.push_state_version.load(Ordering::Acquire)
    }

    /// Whether the push broker has no outstanding work for subscriptions whose project
    /// satisfies `matches_project`. When `include_deferred` is false, subscriptions whose next
    /// retry is still in the future are excluded, while retries already due at the current
    /// virtual clock instant still count as runnable work.
    #[must_use]
    pub fn push_is_idle_where(
        &self,
        matches_project: impl Fn(&str) -> bool,
        include_deferred: bool,
    ) -> bool {
        let now = self.now();
        let dispatch = self.push_dispatch.lock().expect("push dispatch lock");
        let matches = |key: &str| Self::subscription_project(key).is_some_and(&matches_project);
        if dispatch.active.keys().any(|key| matches(key)) {
            return false;
        }
        if dispatch
            .ready
            .iter()
            .any(|work| matches(&work.subscription.to_full()))
        {
            return false;
        }
        !dispatch.deferred.iter().any(|(key, (_, eligible_at))| {
            matches(key) && (include_deferred || *eligible_at <= now)
        })
    }

    /// Notified whenever a push delivery completes, defers, or is invalidated.
    #[must_use]
    pub fn push_idle_notify(&self) -> Arc<Notify> {
        self.push_idle_notify.clone()
    }

    /// Returns a bounded snapshot of active, queued, and deferred push subscriptions whose
    /// project satisfies `matches_project`, allocating at most `max_entries` detail rows.
    #[must_use]
    pub fn push_settle_snapshot_where(
        &self,
        matches_project: impl Fn(&str) -> bool,
        max_entries: usize,
    ) -> PushSettleSnapshot {
        let dispatch = self.push_dispatch.lock().expect("push dispatch lock");
        let matches = |key: &str| Self::subscription_project(key).is_some_and(&matches_project);
        let mut in_flight = 0usize;
        let mut ready = 0usize;
        let mut deferred = 0usize;
        let mut next_eligible_retry_at: Option<LogicalInstant> = None;
        let mut subscriptions = Vec::with_capacity(max_entries.min(32));
        let mut truncated = 0usize;

        for key in dispatch.active.keys() {
            if !matches(key) {
                continue;
            }
            in_flight += 1;
            if subscriptions.len() < max_entries {
                let consecutive_failures = dispatch
                    .backoff
                    .get(key)
                    .map_or(0, |backoff| backoff.consecutive_failures);
                subscriptions.push(PushSubscriptionSettle {
                    subscription: key.clone(),
                    state: "in_flight",
                    consecutive_failures,
                    next_retry_at: None,
                });
            } else {
                truncated += 1;
            }
        }
        for work in &dispatch.ready {
            let key = work.subscription.to_full();
            if !matches(&key) {
                continue;
            }
            ready += 1;
            if dispatch.active.contains_key(&key) {
                continue;
            }
            if subscriptions.len() < max_entries {
                let consecutive_failures = dispatch
                    .backoff
                    .get(&key)
                    .map_or(0, |backoff| backoff.consecutive_failures);
                subscriptions.push(PushSubscriptionSettle {
                    subscription: key,
                    state: "ready",
                    consecutive_failures,
                    next_retry_at: None,
                });
            } else {
                truncated += 1;
            }
        }
        for (key, (_, eligible_at)) in &dispatch.deferred {
            if !matches(key) {
                continue;
            }
            deferred += 1;
            next_eligible_retry_at = Some(match next_eligible_retry_at {
                Some(current) => current.min(*eligible_at),
                None => *eligible_at,
            });
            if subscriptions.len() < max_entries {
                let consecutive_failures = dispatch
                    .backoff
                    .get(key)
                    .map_or(0, |backoff| backoff.consecutive_failures);
                subscriptions.push(PushSubscriptionSettle {
                    subscription: key.clone(),
                    state: "deferred",
                    consecutive_failures,
                    next_retry_at: Some(*eligible_at),
                });
            } else {
                truncated += 1;
            }
        }
        PushSettleSnapshot {
            in_flight,
            ready,
            deferred,
            next_eligible_retry_at,
            subscriptions,
            truncated,
        }
    }

    /// Records a failed push attempt on the virtual clock and returns when delivery may resume,
    /// or `None` when the delivering incarnation is no longer the current one.
    fn record_push_failure(&self, key: &str, generation: u64) -> Option<LogicalInstant> {
        let now = self.now();
        let resume_at = self
            .push_dispatch
            .lock()
            .expect("push dispatch lock")
            .record_push_failure(key, generation, now);
        if resume_at.is_some() {
            if let Some(hint) = self.push_still_clock_hint(key) {
                eprintln!("{hint}");
            }
        }
        resume_at
    }

    /// The one-time hint that a push backoff waits on the emulator clock, when that clock stands
    /// still: push delivery keeps its backoff on the emulator clock (pull subscriptions use the
    /// delivery clock), so only a clock move releases the next attempt. `None` on a clock that
    /// follows real time, and after the first time.
    fn push_still_clock_hint(&self, key: &str) -> Option<String> {
        if self.clock.lock().expect("clock lock").is_following()
            || self.push_still_clock_hinted.swap(true, Ordering::AcqRel)
        {
            return None;
        }
        Some(format!(
            "pubsub: the push endpoint of {key} failed; its retry waits for the emulator clock, which stands still, so advance it to release the next attempt (POST /v1/sessions/default/clock:advance, or the Runtime page). Shown once."
        ))
    }

    /// Releases a subscription's push backoff after a delivery the endpoint accepted. Returns
    /// whether the delivering incarnation still owned the subscription.
    fn clear_push_backoff(&self, key: &str, generation: u64) -> bool {
        self.push_dispatch
            .lock()
            .expect("push dispatch lock")
            .clear_push_backoff(key, generation)
    }

    async fn wait_until_push_invalidated(&self, key: &str, generation: u64) {
        loop {
            let notified = self.push_cancel_notify.notified();
            if !self.is_current_push_generation(key, generation) {
                return;
            }
            notified.await;
        }
    }

    /// Returns the current push endpoint, whether the subscription has a dead-letter policy,
    /// and the effective acknowledgment deadline for this delivery attempt.
    fn push_target_if_current(
        &self,
        subscription: &fireemu_core_pubsub::SubscriptionName,
        key: &str,
        generation: u64,
    ) -> Option<PushDeliveryTarget> {
        let dispatch = self.push_dispatch.lock().expect("push dispatch lock");
        if dispatch.shutting_down || dispatch.generations.get(key).copied() != Some(generation) {
            return None;
        }
        self.state()
            .subscription_config(subscription)
            .ok()
            .filter(|config| config.is_push())
            .map(|config| {
                let deadline_seconds = if config.ack_deadline_seconds == 0 {
                    fireemu_core_pubsub::subscription::DEFAULT_ACK_DEADLINE_SECONDS
                } else {
                    config.ack_deadline_seconds
                };
                PushDeliveryTarget {
                    endpoint: config.push_config.push_endpoint.clone(),
                    report_delivery_attempt: config.dead_letter_policy.is_some(),
                    ack_deadline: std::time::Duration::from_secs(u64::from(deadline_seconds)),
                }
            })
    }

    fn acknowledge_push_if_current(
        &self,
        subscription: &fireemu_core_pubsub::SubscriptionName,
        key: &str,
        generation: u64,
        ack_id: &str,
    ) -> bool {
        {
            let dispatch = self.push_dispatch.lock().expect("push dispatch lock");
            if dispatch.shutting_down || dispatch.generations.get(key).copied() != Some(generation)
            {
                return false;
            }
        }
        // Zero acknowledged means the lease lapsed while the request was in flight (a clock
        // move expired it): the message is back in the queue and is pushed again, as production
        // may redeliver. That is not an acknowledgement; the attempt itself still succeeded, and
        // the dispatcher goes on with the batch.
        // Only a failure of the broker means the delivery is no longer the dispatcher's.
        self.acknowledge_pushed(subscription, ack_id).is_ok()
    }

    fn nack_push_if_current(
        &self,
        subscription: &fireemu_core_pubsub::SubscriptionName,
        key: &str,
        generation: u64,
        messages: &[fireemu_core_pubsub::ReceivedMessage],
    ) -> bool {
        let dispatch = self.push_dispatch.lock().expect("push dispatch lock");
        if dispatch.shutting_down || dispatch.generations.get(key).copied() != Some(generation) {
            return false;
        }
        // Both clocks: if the subscription stopped pushing while the request was in flight, the
        // broker stamps the retry on the pull clock the subscription has now.
        let now = self.lease_times();
        let mut state = self.state();
        for message in messages {
            let _ = state.modify_ack_deadline(
                subscription,
                std::slice::from_ref(&message.ack_id),
                0,
                now,
            );
        }
        true
    }

    async fn deliver_push_messages(
        &self,
        subscription: &fireemu_core_pubsub::SubscriptionName,
        key: &str,
        generation: u64,
        received: Vec<fireemu_core_pubsub::ReceivedMessage>,
    ) -> PushAttemptOutcome {
        for (index, message) in received.iter().enumerate() {
            if !self.is_current_push_generation(key, generation) {
                return PushAttemptOutcome::Invalidated;
            }
            // One request per delivery attempt: a failed push is nacked rather than retried inside
            // the worker, so the attempt the endpoint sees, the attempt the retry policy schedules
            // and the attempt the dead-letter budget counts are the same attempt.
            let Some(target) = self.push_target_if_current(subscription, key, generation) else {
                return PushAttemptOutcome::Invalidated;
            };
            let ack_policy = if self.paging_policy == crate::PagingPolicy::Strict {
                push::PushAckPolicy::StrictDocumented
            } else {
                push::PushAckPolicy::Any2xx
            };
            let delivered = tokio::select! {
                result = push::deliver(
                    &target.endpoint,
                    subscription,
                    message,
                    target.report_delivery_attempt,
                    target.ack_deadline,
                    ack_policy,
                ) => {
                    result.is_ok()
                }
                () = self.wait_until_push_invalidated(key, generation) => {
                    return PushAttemptOutcome::Invalidated;
                }
            };
            if delivered {
                if !self.acknowledge_push_if_current(subscription, key, generation, &message.ack_id)
                {
                    return PushAttemptOutcome::Invalidated;
                }
                continue;
            }
            if !self.nack_push_if_current(subscription, key, generation, &received[index..]) {
                return PushAttemptOutcome::Invalidated;
            }
            // A batch that fails part-way through is a failed attempt: the endpoint is refusing
            // work, which is what the subscription-level backoff answers.
            return PushAttemptOutcome::Failed;
        }
        PushAttemptOutcome::Delivered
    }

    /// Cancels all dispatcher-owned push I/O and waits for every worker to finish.
    pub async fn shutdown_push_dispatcher(&self) {
        self.cancel_push_dispatcher();
        let push_task = {
            let mut lifecycle = self.push_dispatcher.lock().expect("push dispatcher lock");
            lifecycle.task.take()
        };
        let dead_letter_task = {
            let mut lifecycle = self
                .dead_letter_dispatcher
                .lock()
                .expect("dead-letter dispatcher lock");
            lifecycle.task.take()
        };
        if let Some(task) = push_task {
            let _ = task.await;
        }
        if let Some(task) = dead_letter_task {
            let _ = task.await;
        }
    }

    /// Signals dispatcher shutdown without waiting. Daemon and test owners should normally call
    /// [`Self::shutdown_push_dispatcher`] so the owned tasks are also joined.
    pub fn cancel_push_dispatcher(&self) {
        self.push_dispatcher
            .lock()
            .expect("push dispatcher lock")
            .stopped = true;
        {
            let mut dispatch = self.push_dispatch.lock().expect("push dispatch lock");
            dispatch.shutting_down = true;
            dispatch.invalidate_all();
        }
        self.dead_letter_dispatcher
            .lock()
            .expect("dead-letter dispatcher lock")
            .stopped = true;
        self.push_cancel_notify.notify_waiters();
        self.push_ready_notify.notify_one();
        self.dead_letter_cancel_notify.notify_waiters();
    }
}

/// Serves the Pub/Sub gRPC surface on an already-bound loopback listener until it is closed.
///
/// The daemon binds the `TcpListener` to `127.0.0.1`; this function never binds a socket itself.
pub async fn serve_pubsub(
    listener: tokio::net::TcpListener,
    handle: PubSubHandle,
) -> Result<(), tonic::transport::Error> {
    handle.start_push_dispatcher();
    handle.start_dead_letter_dispatcher();
    let _dispatcher_cancellation = PushDispatcherCancellationGuard(handle.clone());
    let publisher = PublisherServer::new(PublisherService::new(handle.clone()))
        .max_decoding_message_size(if handle.paging_policy == PagingPolicy::Strict {
            MAX_MESSAGE_BYTES + 1
        } else {
            MAX_MESSAGE_BYTES
        })
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    let subscriber = SubscriberServer::new(SubscriberService::new(handle.clone()))
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    let mut route_builder = tonic::service::Routes::builder();
    route_builder.add_service(publisher).add_service(subscriber);
    let routes = route_builder.routes();
    let rest_handle = handle.clone();
    let mut prepared_router = routes.into_axum_router().with_state(());
    prepared_router = prepared_router.fallback(move |request| {
        let handle = rest_handle.clone();
        async move { rest::handle(request, handle).await }
    });
    prepared_router = prepared_router.layer(axum::middleware::from_fn_with_state(
        (handle.paging_policy, handle.local_bearer_token.clone()),
        authentication::authenticate,
    ));
    if handle.paging_policy == PagingPolicy::Strict {
        prepared_router =
            prepared_router.layer(axum::middleware::from_fn(recorded_grpc_error_headers));
    }
    // Outermost, so a rebound page is refused before authentication or any route runs.
    prepared_router = prepared_router.layer(axum::middleware::from_fn(refuse_rebound_hosts));
    // Each accepted socket gets an id the REST negative cache keys on, and tells the cache when it closes.
    let cache = handle.rest_negative_cache.clone();
    let next_connection = AtomicU64::new(1);
    let incoming = tokio_stream::StreamExt::map(
        tokio_stream::wrappers::TcpListenerStream::new(listener),
        move |accepted| {
            accepted.map(|stream| {
                connection::TrackedStream::new(
                    stream,
                    ConnectionId::new(next_connection.fetch_add(1, Ordering::Relaxed)),
                    cache.clone(),
                )
            })
        },
    );
    let result = tonic::transport::Server::builder()
        .accept_http1(true)
        .serve_with_incoming(prepared_router, incoming)
        .await;
    handle.shutdown_push_dispatcher().await;
    result
}

#[cfg(test)]
mod dispatch_tests {
    use super::*;
    use fireemu_core_pubsub::{
        subscription::{
            DeadLetterPolicy, RetryPolicy, DEFAULT_ACK_DEADLINE_SECONDS, MIN_DEAD_LETTER_ATTEMPTS,
        },
        Filter, PubsubMessage, PushConfig, SubscriptionConfig, SubscriptionName, TopicName,
    };
    use fireemu_core_types::time::{LogicalDuration, LogicalInstant};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    /// The virtual instant the dispatch-queue tests enqueue at. These tests exercise the queue,
    /// not the push backoff, so any instant serves as long as it is the same one throughout.
    const TEST_NOW: LogicalInstant = LogicalInstant::UNIX_EPOCH;

    struct BlockingDeadLetterDelivery {
        destination: String,
        block_first_commit: Arc<AtomicBool>,
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
        destination_commits: Arc<AtomicUsize>,
    }

    struct BlockingDeadLetterReservation {
        block_commit: bool,
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
        destination_commits: Arc<AtomicUsize>,
    }

    impl TopicDelivery for BlockingDeadLetterDelivery {
        fn reserve(
            &self,
            topic: &str,
            _messages: &[BridgeMessage],
        ) -> Result<Box<dyn TopicDeliveryReservation>, TopicDeliveryError> {
            let block_commit = topic == self.destination
                && self
                    .block_first_commit
                    .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok();
            Ok(Box::new(BlockingDeadLetterReservation {
                block_commit,
                entered: self.entered.clone(),
                release: self.release.clone(),
                destination_commits: self.destination_commits.clone(),
            }))
        }
    }

    impl TopicDeliveryReservation for BlockingDeadLetterReservation {
        fn commit(self: Box<Self>) {
            if self.block_commit {
                self.entered.wait();
                self.release.wait();
            }
            self.destination_commits.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn subscription(index: usize, topic: &TopicName) -> SubscriptionName {
        let name = SubscriptionName::new("demo-project", format!("push-{index:04}"))
            .expect("valid subscription name");
        let _ = topic;
        name
    }

    /// Records a failed attempt the way the dispatcher does, for the incarnation the dispatcher
    /// currently serves, registering one when the subscription has none yet.
    fn record_failure_for_current(
        dispatch: &mut PushDispatchState,
        name: &SubscriptionName,
        now: LogicalInstant,
    ) -> LogicalInstant {
        let key = name.to_full();
        let generation = dispatch.generation_for(&key);
        dispatch
            .record_push_failure(&key, generation, now)
            .expect("the current incarnation records its own failure")
    }

    /// The push backoff doubles from the documented minimum and stops at the documented maximum.
    /// The curve between the two bounds is this emulator's choice; the bounds are production's.
    #[test]
    fn the_push_backoff_doubles_from_the_minimum_and_clamps_at_the_maximum() {
        assert_eq!(push::push_backoff_after(0), LogicalDuration::ZERO);
        for (failures, millis) in [
            (1_u32, 100_i64),
            (2, 200),
            (3, 400),
            (4, 800),
            (5, 1_600),
            (6, 3_200),
            (7, 6_400),
            (8, 12_800),
            (9, 25_600),
            (10, 51_200),
        ] {
            assert_eq!(
                push::push_backoff_after(failures),
                LogicalDuration::from_millis(millis),
                "{failures} consecutive failures"
            );
        }
        // The eleventh doubling would pass the ceiling, so every later failure owes the ceiling.
        for failures in [11_u32, 12, 64, u32::MAX] {
            assert_eq!(
                push::push_backoff_after(failures),
                LogicalDuration::from_millis(push::PUSH_BACKOFF_MAXIMUM_MILLIS),
                "{failures} consecutive failures"
            );
        }
        assert_eq!(
            push::push_backoff_after(1),
            LogicalDuration::from_millis(push::PUSH_BACKOFF_MINIMUM_MILLIS)
        );
    }

    /// The wait a failed attempt owes composes the two mechanisms at the failure point itself,
    /// rather than leaving the longer of the two to be discovered by a later empty pull.
    #[test]
    fn the_wait_after_a_failure_is_the_later_of_the_backoff_and_the_retry_policy() {
        let backoff = TEST_NOW
            .checked_add(LogicalDuration::from_millis(100))
            .unwrap();
        let retry_is_longer = TEST_NOW
            .checked_add(LogicalDuration::from_seconds(30))
            .unwrap();
        let retry_is_shorter = TEST_NOW
            .checked_add(LogicalDuration::from_millis(10))
            .unwrap();

        assert_eq!(
            push_resume_after_failure(backoff, Some(retry_is_longer)),
            retry_is_longer,
            "a retry policy longer than the backoff decides"
        );
        assert_eq!(
            push_resume_after_failure(backoff, Some(retry_is_shorter)),
            backoff,
            "a retry policy shorter than the backoff never shortens it"
        );
        assert_eq!(
            push_resume_after_failure(backoff, Some(backoff)),
            backoff,
            "equal waits leave one instant"
        );
        assert_eq!(
            push_resume_after_failure(backoff, None),
            backoff,
            "a subscription with nothing left to deliver owes only its backoff"
        );
    }

    /// Consecutive failures lengthen one subscription's wait, and a delivery the endpoint accepts
    /// puts it back to the minimum.
    #[test]
    fn recording_push_failures_lengthens_the_wait_until_a_success_clears_it() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let name = subscription(0, &topic);
        let key = name.to_full();
        let mut dispatch = PushDispatchState::default();
        assert_eq!(dispatch.backoff_resume_at(&key), None);

        for failures in 1..=3_u32 {
            let resume_at = record_failure_for_current(&mut dispatch, &name, TEST_NOW);
            assert_eq!(
                resume_at,
                TEST_NOW
                    .checked_add(push::push_backoff_after(failures))
                    .unwrap()
            );
            assert_eq!(dispatch.backoff_resume_at(&key), Some(resume_at));
        }

        let generation = dispatch.generation_for(&key);
        assert!(dispatch.clear_push_backoff(&key, generation));
        assert_eq!(dispatch.backoff_resume_at(&key), None);
        assert_eq!(
            record_failure_for_current(&mut dispatch, &name, TEST_NOW),
            TEST_NOW.checked_add(push::push_backoff_after(1)).unwrap(),
            "a success must reset the streak, not merely pause it"
        );
    }

    /// A worker delivers for one incarnation of a subscription. If that incarnation is deleted
    /// and a new one takes its name, the old worker's outcome must not reach the new one's
    /// backoff: a stale success would release a throttle the new incarnation just earned.
    #[test]
    fn a_stale_success_does_not_clear_the_backoff_of_a_recreated_subscription() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let name = subscription(0, &topic);
        let key = name.to_full();
        let mut dispatch = PushDispatchState::default();

        dispatch.enqueue(name.clone(), TEST_NOW);
        let first = dispatch.claim().expect("the first incarnation is claimed");

        // The subscription is deleted and recreated while that worker is still delivering.
        dispatch.invalidate(&key);
        dispatch.enqueue(name.clone(), TEST_NOW);
        let second = dispatch.claim().expect("the new incarnation is claimed");
        assert_ne!(first.generation, second.generation);
        let resume_at = dispatch.record_push_failure(&key, second.generation, TEST_NOW);
        assert!(resume_at.is_some(), "the new incarnation earned a backoff");

        // The stale worker's delivery completes only now.
        assert!(
            !dispatch.clear_push_backoff(&key, first.generation),
            "a stale worker owns nothing"
        );
        assert_eq!(
            dispatch.backoff_resume_at(&key),
            resume_at,
            "the new incarnation keeps the backoff it earned"
        );
    }

    /// The other direction: a stale failure must not throttle a healthy new incarnation.
    #[test]
    fn a_stale_failure_does_not_back_off_a_recreated_subscription() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let name = subscription(0, &topic);
        let key = name.to_full();
        let mut dispatch = PushDispatchState::default();

        dispatch.enqueue(name.clone(), TEST_NOW);
        let first = dispatch.claim().expect("the first incarnation is claimed");
        dispatch.invalidate(&key);
        dispatch.enqueue(name.clone(), TEST_NOW);
        let second = dispatch.claim().expect("the new incarnation is claimed");
        assert_ne!(first.generation, second.generation);

        assert_eq!(
            dispatch.record_push_failure(&key, first.generation, TEST_NOW),
            None,
            "a stale worker owns nothing"
        );
        assert_eq!(
            dispatch.backoff_resume_at(&key),
            None,
            "the healthy new incarnation must not inherit a throttle"
        );
    }

    /// The controls: the worker that owns the current incarnation does update the backoff.
    #[test]
    fn the_current_incarnation_clears_and_extends_its_own_backoff() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let name = subscription(0, &topic);
        let key = name.to_full();
        let mut dispatch = PushDispatchState::default();
        dispatch.enqueue(name, TEST_NOW);
        let work = dispatch.claim().expect("the incarnation is claimed");

        let first = dispatch
            .record_push_failure(&key, work.generation, TEST_NOW)
            .expect("the owner records its failure");
        let second = dispatch
            .record_push_failure(&key, work.generation, TEST_NOW)
            .expect("the owner records its second failure");
        assert!(second > first, "consecutive failures extend the wait");

        assert!(
            dispatch.clear_push_backoff(&key, work.generation),
            "the owner clears its own backoff"
        );
        assert_eq!(dispatch.backoff_resume_at(&key), None);
    }

    /// A failing subscription's backoff never reaches another subscription's queue.
    #[test]
    fn a_push_backoff_holds_only_its_own_subscription() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let failing = subscription(0, &topic);
        let healthy = subscription(1, &topic);
        let mut dispatch = PushDispatchState::default();
        let resume_at = record_failure_for_current(&mut dispatch, &failing, TEST_NOW);

        dispatch.enqueue(failing.clone(), TEST_NOW);
        dispatch.enqueue(healthy.clone(), TEST_NOW);

        // The healthy subscription is the only claimable work.
        let claimed = dispatch.claim().expect("the healthy subscription is ready");
        assert_eq!(claimed.subscription.to_full(), healthy.to_full());
        assert!(dispatch.claim().is_none());
        assert_eq!(
            dispatch.deferred.get(&failing.to_full()).map(|(_, at)| *at),
            Some(resume_at)
        );

        // It becomes claimable again only once the clock reaches the backoff.
        dispatch.promote_due(resume_at);
        let claimed = dispatch.claim().expect("the backoff has elapsed");
        assert_eq!(claimed.subscription.to_full(), failing.to_full());
    }

    /// A new publication must not shorten a backoff: it is the subscription that is throttled.
    #[test]
    fn a_new_publication_does_not_shorten_an_active_push_backoff() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let name = subscription(0, &topic);
        let key = name.to_full();
        let mut dispatch = PushDispatchState::default();
        let resume_at = record_failure_for_current(&mut dispatch, &name, TEST_NOW);

        for _ in 0..3 {
            dispatch.enqueue(name.clone(), TEST_NOW);
        }
        assert!(dispatch.claim().is_none(), "the subscription stays held");
        assert_eq!(
            dispatch.deferred.get(&key).map(|(_, at)| *at),
            Some(resume_at),
            "republishing must not move the backoff"
        );
    }

    /// A publication that arrives while a failing attempt is still in flight must not cancel the
    /// backoff that attempt is about to record. The enqueue happens before the failure is known,
    /// so the deferral has to win over the work it queued.
    #[test]
    fn a_publication_during_a_failing_attempt_does_not_reopen_the_immediate_loop() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let name = subscription(0, &topic);
        let key = name.to_full();
        let mut dispatch = PushDispatchState::default();

        dispatch.enqueue(name.clone(), TEST_NOW);
        let work = dispatch.claim().expect("the worker claims the work");
        // The endpoint is still being awaited, so no failure is recorded yet.
        dispatch.enqueue(name.clone(), TEST_NOW);
        let resume_at = dispatch
            .record_push_failure(&key, work.generation, TEST_NOW)
            .expect("the delivering incarnation records its failure");
        dispatch.defer(work, resume_at, TEST_NOW);

        assert!(
            dispatch.claim().is_none(),
            "the subscription owes a backoff until {resume_at}, so nothing may be claimable yet"
        );
        dispatch.promote_due(resume_at);
        assert!(
            dispatch.claim().is_some(),
            "the work returns once the backoff elapses"
        );
    }

    /// A backoff that has already elapsed must not hold anything. It is cleared only by a
    /// successful delivery or by invalidation, so an expired one can still be recorded when an
    /// unrelated retry-policy deferral arrives: that deferral must not withdraw work a
    /// publication made deliverable now and fold it into the retry instant.
    #[test]
    fn an_elapsed_backoff_does_not_fold_a_mid_attempt_publication_into_a_retry_deferral() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let name = subscription(0, &topic);
        let key = name.to_full();
        let mut dispatch = PushDispatchState::default();

        let resume_at = record_failure_for_current(&mut dispatch, &name, TEST_NOW);
        let now = resume_at
            .checked_add(LogicalDuration::from_millis(1))
            .unwrap();
        assert!(
            dispatch.backoff_resume_at(&key).is_some(),
            "the streak is still recorded after it elapses"
        );

        dispatch.enqueue(name.clone(), now);
        let work = dispatch.claim().expect("the worker claims the work");
        // A publication lands while the worker holds the key.
        dispatch.enqueue(name.clone(), now);
        // The worker found nothing deliverable and defers to what the retry policy scheduled.
        let retry_at = now.checked_add(LogicalDuration::from_seconds(30)).unwrap();
        dispatch.defer(work, retry_at, now);

        assert!(
            dispatch.claim().is_some(),
            "the elapsed backoff holds nothing, so the publication is deliverable now"
        );
    }

    /// Invalidating a subscription drops its backoff with the rest of its dispatch state, so a
    /// recreated subscription starts clean.
    #[test]
    fn invalidating_a_subscription_clears_its_push_backoff() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let name = subscription(0, &topic);
        let key = name.to_full();
        let mut dispatch = PushDispatchState::default();
        record_failure_for_current(&mut dispatch, &name, TEST_NOW);
        dispatch.enqueue(name.clone(), TEST_NOW);

        dispatch.invalidate(&key);
        assert_eq!(dispatch.backoff_resume_at(&key), None);

        dispatch.enqueue(name.clone(), TEST_NOW);
        assert!(dispatch.claim().is_some(), "a clean subscription is ready");

        record_failure_for_current(&mut dispatch, &name, TEST_NOW);
        dispatch.invalidate_all();
        assert_eq!(dispatch.backoff_resume_at(&key), None);
    }

    #[test]
    fn ready_queue_is_fifo_across_topics_after_worker_saturation() {
        let first_topic = TopicName::new("demo-project", "first").unwrap();
        let second_topic = TopicName::new("demo-project", "second").unwrap();
        let mut dispatch = PushDispatchState::default();
        for index in 0..MAX_PUSH_WORKERS {
            dispatch.enqueue(subscription(index, &first_topic), TEST_NOW);
        }
        let other_topic = subscription(MAX_PUSH_WORKERS, &second_topic);
        dispatch.enqueue(other_topic.clone(), TEST_NOW);

        let claimed = (0..MAX_PUSH_WORKERS)
            .map(|_| dispatch.claim().expect("worker capacity remains"))
            .collect::<Vec<_>>();
        dispatch.complete(&claimed[0], true);

        assert_eq!(
            dispatch
                .claim()
                .expect("queued cross-topic work")
                .subscription,
            other_topic
        );
    }

    #[test]
    fn ready_queue_deduplicates_active_and_queued_admission() {
        let topic = TopicName::new("demo-project", "topic").unwrap();
        let subscription = subscription(0, &topic);
        let mut dispatch = PushDispatchState::default();
        dispatch.enqueue(subscription.clone(), TEST_NOW);
        dispatch.enqueue(subscription.clone(), TEST_NOW);
        let active = dispatch.claim().unwrap();
        dispatch.enqueue(subscription.clone(), TEST_NOW);
        dispatch.enqueue(subscription, TEST_NOW);

        assert_eq!(dispatch.ready.len(), 1);
        dispatch.complete(&active, true);
        assert_eq!(dispatch.ready.len(), 1);
    }

    #[test]
    fn deferred_push_work_is_released_by_time_or_new_publication() {
        let topic = TopicName::new("demo-project", "topic").unwrap();
        let first = subscription(0, &topic);
        let second = subscription(1, &topic);
        let now = LogicalInstant::from_unix_seconds(100);
        let mut dispatch = PushDispatchState::default();
        dispatch.enqueue(first.clone(), TEST_NOW);
        let first_work = dispatch.claim().unwrap();
        dispatch.defer(
            first_work,
            now.checked_add(fireemu_core_types::time::LogicalDuration::from_seconds(10))
                .unwrap(),
            now,
        );
        assert!(dispatch.active.is_empty());
        assert!(dispatch.ready.is_empty());
        assert!(dispatch.deferred.contains_key(&first.to_full()));

        dispatch.enqueue(first.clone(), TEST_NOW);
        assert!(dispatch.deferred.is_empty());
        assert_eq!(dispatch.ready.len(), 1);
        let second_work = {
            dispatch.enqueue(second.clone(), TEST_NOW);
            dispatch.claim().unwrap()
        };
        dispatch.invalidate(&second.to_full());
        assert!(!dispatch.deferred.contains_key(&second.to_full()));
        dispatch.complete(&second_work, false);
    }

    #[test]
    fn unrelated_invalidation_does_not_remove_deferred_push_work() {
        let first_topic = TopicName::new("demo-project", "first").unwrap();
        let second_topic = TopicName::new("demo-project", "second").unwrap();
        let first = subscription(0, &first_topic);
        let second = subscription(1, &second_topic);
        let now = LogicalInstant::from_unix_seconds(100);
        let mut dispatch = PushDispatchState::default();
        dispatch.enqueue(first.clone(), TEST_NOW);
        dispatch.enqueue(second.clone(), TEST_NOW);
        let first_work = dispatch.claim().unwrap();
        let second_work = dispatch.claim().unwrap();
        dispatch.defer(
            first_work,
            now.checked_add(fireemu_core_types::time::LogicalDuration::from_seconds(10))
                .unwrap(),
            now,
        );
        dispatch.invalidate(&second.to_full());

        assert!(dispatch.deferred.contains_key(&first.to_full()));
        dispatch.promote_due(
            now.checked_add(fireemu_core_types::time::LogicalDuration::from_seconds(10))
                .unwrap(),
        );
        assert_eq!(dispatch.claim().unwrap().subscription, first);
        dispatch.complete(&second_work, false);
    }

    #[tokio::test]
    async fn an_empty_push_subscription_runs_one_worker_and_then_stays_idle() {
        let topic = TopicName::new("demo-project", "empty").unwrap();
        let subscription = SubscriptionName::new("demo-project", "empty-push").unwrap();
        let state = Arc::new(Mutex::new(PubSubState::new(42)));
        {
            let mut state = state.lock().unwrap();
            state.create_topic(topic.clone(), BTreeMap::new()).unwrap();
            state
                .create_subscription(SubscriptionConfig {
                    labels: std::collections::BTreeMap::new(),
                    expiration_policy: None,
                    retain_acked_messages: false,
                    message_retention_duration: None,
                    name: subscription,
                    topic: topic.clone(),
                    ack_deadline_seconds: 10,
                    enable_message_ordering: false,
                    filter: Filter::always(),
                    dead_letter_policy: None,
                    retry_policy: None,
                    push_config: PushConfig {
                        attributes: std::collections::BTreeMap::new(),
                        push_endpoint: "http://127.0.0.1:1/push".to_owned(),
                    },
                })
                .unwrap();
        }
        let clock = Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH)));
        let handle = PubSubHandle::new(state, clock, None);
        handle.start_push_dispatcher();
        handle.schedule_push(&topic);

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let converged = {
                    let dispatch = handle.push_dispatch.lock().unwrap();
                    dispatch.spawned == 1 && dispatch.active.is_empty()
                };
                if converged {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("empty worker must converge");
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        {
            let dispatch = handle.push_dispatch.lock().unwrap();
            assert_eq!(dispatch.spawned, 1);
            assert!(dispatch.active.is_empty());
            assert!(dispatch.ready.is_empty());
        }

        handle
            .state()
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"wake".to_vec(),
                    ..PubsubMessage::default()
                }],
                LogicalInstant::UNIX_EPOCH,
            )
            .unwrap();
        handle.schedule_push(&topic);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if handle.push_dispatch.lock().unwrap().spawned >= 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a new publication restarts delivery");

        handle.shutdown_push_dispatcher().await;
    }

    #[tokio::test]
    async fn ordered_backoff_enters_one_deferred_quantum_until_the_predecessor_is_ready() {
        let topic = TopicName::new("demo-project", "ordered-backoff").unwrap();
        let subscription =
            SubscriptionName::new("demo-project", "ordered-backoff-subscription").unwrap();
        let now = LogicalInstant::UNIX_EPOCH;
        let state = Arc::new(Mutex::new(PubSubState::new(42)));
        {
            let mut state = state.lock().unwrap();
            state.create_topic(topic.clone(), BTreeMap::new()).unwrap();
            state
                .create_subscription(SubscriptionConfig {
                    labels: std::collections::BTreeMap::new(),
                    expiration_policy: None,
                    retain_acked_messages: false,
                    message_retention_duration: None,
                    name: subscription.clone(),
                    topic: topic.clone(),
                    ack_deadline_seconds: 10,
                    enable_message_ordering: true,
                    filter: Filter::always(),
                    dead_letter_policy: None,
                    retry_policy: Some(RetryPolicy {
                        minimum_backoff: LogicalDuration::from_seconds(10),
                        maximum_backoff: LogicalDuration::from_seconds(10),
                    }),
                    push_config: PushConfig {
                        attributes: std::collections::BTreeMap::new(),
                        push_endpoint: "http://127.0.0.1:1/push".to_owned(),
                    },
                })
                .unwrap();
            state
                .publish(
                    &topic,
                    vec![
                        PubsubMessage {
                            data: b"first".to_vec(),
                            ordering_key: "key".to_owned(),
                            ..PubsubMessage::default()
                        },
                        PubsubMessage {
                            data: b"second".to_vec(),
                            ordering_key: "key".to_owned(),
                            ..PubsubMessage::default()
                        },
                    ],
                    now,
                )
                .unwrap();
            let first = state.pull(&subscription, 1, now).unwrap();
            state
                .modify_ack_deadline(&subscription, &[first[0].ack_id.clone()], 0, now)
                .unwrap();
        }
        let clock = Arc::new(Mutex::new(VirtualClock::new(now)));
        let handle = PubSubHandle::new(state, clock, None);
        handle.start_push_dispatcher();
        handle.schedule_push(&topic);

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let deferred = {
                    let dispatch = handle.push_dispatch.lock().unwrap();
                    dispatch.deferred.contains_key(&subscription.to_full())
                };
                if deferred {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("ordered predecessor backoff must be deferred");
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        {
            let dispatch = handle.push_dispatch.lock().unwrap();
            assert_eq!(dispatch.spawned, 1);
            assert!(dispatch.active.is_empty());
            assert!(dispatch.ready.is_empty());
        }

        handle.shutdown_push_dispatcher().await;
    }

    #[test]
    fn a_stale_generation_cannot_ack_a_reused_ack_id_after_reset() {
        let topic = TopicName::new("demo-project", "reset-topic").unwrap();
        let subscription = SubscriptionName::new("demo-project", "reset-subscription").unwrap();
        let config = || SubscriptionConfig {
            labels: std::collections::BTreeMap::new(),
            expiration_policy: None,
            retain_acked_messages: false,
            message_retention_duration: None,
            name: subscription.clone(),
            topic: topic.clone(),
            ack_deadline_seconds: 10,
            enable_message_ordering: false,
            filter: Filter::always(),
            dead_letter_policy: None,
            retry_policy: None,
            push_config: PushConfig {
                attributes: std::collections::BTreeMap::new(),
                push_endpoint: "http://127.0.0.1:1/push".to_owned(),
            },
        };
        let state = Arc::new(Mutex::new(PubSubState::new(42)));
        let clock = Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH)));
        let handle = PubSubHandle::new(state.clone(), clock, None);
        let publish_and_pull = |state: &mut PubSubState| {
            state.create_topic(topic.clone(), BTreeMap::new()).unwrap();
            state.create_subscription(config()).unwrap();
            state
                .publish(
                    &topic,
                    vec![PubsubMessage {
                        data: b"message".to_vec(),
                        ..PubsubMessage::default()
                    }],
                    LogicalInstant::UNIX_EPOCH,
                )
                .unwrap();
            state
                .pull(&subscription, 1, LogicalInstant::UNIX_EPOCH)
                .unwrap()
                .pop()
                .unwrap()
        };

        let old_message = publish_and_pull(&mut state.lock().unwrap());
        let old_work = {
            let mut dispatch = handle.push_dispatch.lock().unwrap();
            dispatch.enqueue(subscription.clone(), TEST_NOW);
            dispatch.claim().unwrap()
        };
        handle.invalidate_all_push_workers();
        *state.lock().unwrap() = PubSubState::new(42);
        let new_message = publish_and_pull(&mut state.lock().unwrap());
        assert_eq!(old_message.ack_id, new_message.ack_id);

        let new_work = {
            let mut dispatch = handle.push_dispatch.lock().unwrap();
            dispatch.enqueue(subscription.clone(), TEST_NOW);
            dispatch.claim().unwrap()
        };
        assert_ne!(old_work.generation, new_work.generation);
        assert!(!handle.acknowledge_push_if_current(
            &subscription,
            &subscription.to_full(),
            old_work.generation,
            &old_message.ack_id,
        ));
        assert_eq!(
            state
                .lock()
                .unwrap()
                .acknowledge(&subscription, &[new_message.ack_id]),
            Ok(1)
        );
    }

    #[test]
    fn project_scoped_invalidation_replaces_only_owned_push_generations() {
        let first = SubscriptionName::new("project-a", "push-sub").unwrap();
        let second = SubscriptionName::new("project-b", "push-sub").unwrap();
        let mut dispatch = PushDispatchState::default();
        dispatch.enqueue(first.clone(), TEST_NOW);
        dispatch.enqueue(second.clone(), TEST_NOW);
        let old_first = dispatch.claim().unwrap();
        let old_second = dispatch.claim().unwrap();

        dispatch.invalidate_projects_where(|project| project == "project-a");
        dispatch.enqueue(first.clone(), TEST_NOW);
        let new_first = dispatch.claim().unwrap();

        assert_ne!(old_first.generation, new_first.generation);
        assert_eq!(
            dispatch.generations.get(&second.to_full()),
            Some(&old_second.generation)
        );
        dispatch.complete(&old_first, false);
        assert_eq!(
            dispatch.active.get(&first.to_full()),
            Some(&new_first.generation)
        );
    }

    /// Builds a registry whose source subscription holds one exhausted message waiting for
    /// dead-letter destination admission. Returns the state, the destination topic, the source
    /// subscription and the instant the exhaustion happened at.
    fn pending_dead_letter_fixture() -> (
        Arc<Mutex<PubSubState>>,
        TopicName,
        SubscriptionName,
        LogicalInstant,
    ) {
        let source_topic = TopicName::new("demo-project", "source").unwrap();
        let destination_topic = TopicName::new("demo-project", "dead-letter").unwrap();
        let source_subscription =
            SubscriptionName::new("demo-project", "source-subscription").unwrap();
        let now = LogicalInstant::UNIX_EPOCH;
        let state = Arc::new(Mutex::new(PubSubState::new(42)));
        {
            let mut state = state.lock().unwrap();
            state
                .create_topic(source_topic.clone(), BTreeMap::new())
                .unwrap();
            state
                .create_topic(destination_topic.clone(), BTreeMap::new())
                .unwrap();
            state
                .create_subscription(SubscriptionConfig {
                    labels: std::collections::BTreeMap::new(),
                    expiration_policy: None,
                    retain_acked_messages: false,
                    message_retention_duration: None,
                    name: source_subscription.clone(),
                    topic: source_topic.clone(),
                    ack_deadline_seconds: DEFAULT_ACK_DEADLINE_SECONDS,
                    enable_message_ordering: false,
                    filter: Filter::always(),
                    dead_letter_policy: Some(DeadLetterPolicy {
                        dead_letter_topic: destination_topic.clone(),
                        max_delivery_attempts: MIN_DEAD_LETTER_ATTEMPTS,
                    }),
                    retry_policy: None,
                    push_config: PushConfig::default(),
                })
                .unwrap();
            state
                .publish(
                    &source_topic,
                    vec![PubsubMessage {
                        data: b"pending dead letter".to_vec(),
                        ..PubsubMessage::default()
                    }],
                    now,
                )
                .unwrap();

            let mut current = now;
            for _ in 0..MIN_DEAD_LETTER_ATTEMPTS {
                let outcome = state
                    .pull_with_dead_letters(&source_subscription, 1, current)
                    .unwrap();
                assert_eq!(outcome.received.len(), 1);
                current = current
                    .checked_add(fireemu_core_types::time::LogicalDuration::from_seconds(11))
                    .unwrap();
                state.expire_all(current);
            }
            let outcome = state
                .pull_with_dead_letters(&source_subscription, 1, current)
                .unwrap();
            assert_eq!(
                outcome.received,
                [] as [fireemu_core_pubsub::ReceivedMessage; 0]
            );
            assert_eq!(outcome.dead_lettered.len(), 1);
        }
        (state, destination_topic, source_subscription, now)
    }

    #[test]
    fn strict_pending_retry_rechecks_revoked_authority_and_restores_source_delivery() {
        let (state, destination, source, now) = pending_dead_letter_fixture();
        let member = "serviceAccount:service-123456789@gcp-sa-pubsub.iam.gserviceaccount.com";
        {
            let mut state = state.lock().unwrap();
            state
                .set_project_numbers(BTreeMap::from([(
                    "demo-project".to_owned(),
                    "123456789".to_owned(),
                )]))
                .unwrap();
            for (resource, role) in [
                (source.to_full(), "roles/pubsub.subscriber"),
                (destination.to_full(), "roles/pubsub.publisher"),
            ] {
                let policy = state.get_resource_policy(&resource).unwrap();
                state
                    .set_resource_policy(
                        &resource,
                        &policy.etag,
                        Some(3),
                        vec![fireemu_core_pubsub::PolicyBinding {
                            role: role.to_owned(),
                            members: vec![member.to_owned()],
                        }],
                    )
                    .unwrap();
            }
        }
        let handle = PubSubHandle::new(
            state.clone(),
            Arc::new(Mutex::new(VirtualClock::new(now))),
            None,
        )
        .with_paging_policy(PagingPolicy::Strict);
        let sink = SubscriptionName::new("demo-project", "sink").unwrap();
        {
            let mut state = state.lock().unwrap();
            let mut config = state.subscription_config(&source).unwrap().clone();
            config.name = sink.clone();
            config.topic = destination.clone();
            config.dead_letter_policy = None;
            state.create_subscription(config).unwrap();
            let before = state.get_resource_policy(&destination.to_full()).unwrap();
            state
                .set_resource_policy(&destination.to_full(), &before.etag, Some(1), Vec::new())
                .unwrap();
        }
        handle.retry_pending_dead_letters();
        assert_eq!(
            handle.pull(&sink, 1).unwrap(),
            [] as [fireemu_core_pubsub::ReceivedMessage; 0]
        );
        assert_eq!(handle.pull(&source, 1).unwrap()[0].delivery_attempt, 6);
    }

    #[test]
    fn concurrent_dead_letter_retries_forward_a_pending_message_once() {
        let (state, destination_topic, _source_subscription, now) = pending_dead_letter_fixture();

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let destination_commits = Arc::new(AtomicUsize::new(0));
        let handle = PubSubHandle::new(
            state.clone(),
            Arc::new(Mutex::new(VirtualClock::new(now))),
            Some(Arc::new(BlockingDeadLetterDelivery {
                destination: destination_topic.to_full(),
                block_first_commit: Arc::new(AtomicBool::new(true)),
                entered: entered.clone(),
                release: release.clone(),
                destination_commits: destination_commits.clone(),
            })),
        );

        let first_handle = handle.clone();
        let first = std::thread::spawn(move || first_handle.retry_pending_dead_letters());
        entered.wait();

        let second_handle = handle.clone();
        let (second_waiting_sender, second_waiting_receiver) = std::sync::mpsc::sync_channel(0);
        let second = std::thread::spawn(move || {
            loop {
                match second_handle.dead_letter_gate.try_lock() {
                    Ok(gate) => drop(gate),
                    Err(std::sync::TryLockError::WouldBlock) => break,
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        panic!("dead-letter gate was poisoned")
                    }
                }
                std::thread::yield_now();
            }
            second_waiting_sender.send(()).unwrap();
            second_handle.retry_pending_dead_letters();
        });
        second_waiting_receiver.recv().unwrap();
        release.wait();

        first.join().unwrap();
        second.join().unwrap();
        assert_eq!(destination_commits.load(Ordering::SeqCst), 1);
        assert!(state.lock().unwrap().pending_dead_letters().is_empty());
    }

    #[test]
    fn a_seek_cannot_interleave_with_an_in_flight_dead_letter_transfer() {
        let (state, destination_topic, source_subscription, now) = pending_dead_letter_fixture();

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let destination_commits = Arc::new(AtomicUsize::new(0));
        let handle = PubSubHandle::new(
            state.clone(),
            Arc::new(Mutex::new(VirtualClock::new(now))),
            Some(Arc::new(BlockingDeadLetterDelivery {
                destination: destination_topic.to_full(),
                block_first_commit: Arc::new(AtomicBool::new(true)),
                entered: entered.clone(),
                release: release.clone(),
                destination_commits: destination_commits.clone(),
            })),
        );

        // The transfer has published to the destination and has not completed its source yet.
        let transfer_handle = handle.clone();
        let transfer = std::thread::spawn(move || transfer_handle.retry_pending_dead_letters());
        entered.wait();

        let seek_handle = handle.clone();
        let seek_subscription = source_subscription.clone();
        let (finished_sender, finished_receiver) = std::sync::mpsc::channel();
        let seek = std::thread::spawn(move || {
            loop {
                match seek_handle.dead_letter_gate.try_lock() {
                    Ok(gate) => drop(gate),
                    Err(std::sync::TryLockError::WouldBlock) => break,
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        panic!("dead-letter gate was poisoned")
                    }
                }
                std::thread::yield_now();
            }
            seek_handle
                .seek_to_time(&seek_subscription, LogicalInstant::UNIX_EPOCH)
                .unwrap();
            finished_sender.send(()).unwrap();
        });

        // A seek that rewrote the delivery states here would strand the published transfer with
        // no source completion, so it waits for the transfer instead.
        assert!(
            matches!(
                finished_receiver.recv_timeout(std::time::Duration::from_millis(200)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "a seek must not run inside an in-flight dead-letter transfer"
        );

        release.wait();
        transfer.join().unwrap();
        seek.join().unwrap();
        finished_receiver.recv().unwrap();

        assert_eq!(destination_commits.load(Ordering::SeqCst), 1);
        let mut state = state.lock().unwrap();
        assert!(state.pending_dead_letters().is_empty());
        // The seek replayed the backlog, so the source holds one deliverable copy and the
        // destination still holds exactly the one message the completed transfer published.
        assert_eq!(state.pull(&source_subscription, 10, now).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn shutdown_state_refuses_to_resurrect_the_dispatcher() {
        let state = Arc::new(Mutex::new(PubSubState::new(42)));
        let clock = Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH)));
        let handle = PubSubHandle::new(state, clock, None);

        handle.cancel_push_dispatcher();
        handle.start_push_dispatcher();

        {
            let lifecycle = handle.push_dispatcher.lock().unwrap();
            assert!(lifecycle.stopped);
            assert!(lifecycle.task.is_none());
        }
        handle.shutdown_push_dispatcher().await;
    }
    fn unary_pull_fixture(policy: PagingPolicy) -> (PubSubHandle, SubscriptionName, TopicName) {
        let handle = PubSubHandle::new(
            Arc::new(Mutex::new(PubSubState::new(7))),
            Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH))),
            None,
        )
        .with_paging_policy(policy);
        let topic = TopicName::new("demo-app", "unary-bound").unwrap();
        let subscription = SubscriptionName::new("demo-app", "unary-bound").unwrap();
        let config = crate::convert::subscription_from_proto_with_policy(
            &fireemu_proto_pubsub::google::pubsub::v1::Subscription {
                name: subscription.to_full(),
                topic: topic.to_full(),
                ..Default::default()
            },
            policy,
        )
        .unwrap();
        handle
            .state()
            .create_topic(topic.clone(), BTreeMap::new())
            .unwrap();
        handle.state().create_subscription(config).unwrap();
        (handle, subscription, topic)
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(32))]
        #[test]
        fn unary_pull_waits_only_for_strict_non_immediate_requests(strict in proptest::bool::ANY, immediate in proptest::bool::ANY) {
            let policy = if strict { PagingPolicy::Strict } else { PagingPolicy::Emulator };
            let (handle, subscription, _) = unary_pull_fixture(policy);
            let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
            let ready = runtime.block_on(async {
                tokio::time::timeout(std::time::Duration::from_millis(2), handle.pull_unary(&subscription, 1, immediate)).await.is_ok()
            });
            proptest::prop_assert_eq!(ready, immediate || !strict);
        }
    }

    #[tokio::test]
    async fn strict_unary_pull_has_finite_local_empty_ceiling() {
        let (handle, subscription, _) = unary_pull_fixture(PagingPolicy::Strict);
        let started = tokio::time::Instant::now();
        let received = tokio::time::timeout(
            std::time::Duration::from_secs(25),
            handle.pull_unary(&subscription, 1, false),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            received.received,
            [] as [fireemu_core_pubsub::ReceivedMessage; 0]
        );
        assert!(started.elapsed() >= std::time::Duration::from_secs(20));
    }

    /// The empty response arrives at the twenty-second bound: not before it, and no later than
    /// one 25 ms cadence tick after it plus scheduling slack. The crate's tokio dev-dependency
    /// has no `test-util`, so this measures real time instead of a paused clock.
    #[tokio::test]
    async fn strict_unary_empty_pull_returns_at_its_twenty_second_bound() {
        let (handle, subscription, _) = unary_pull_fixture(PagingPolicy::Strict);
        let bound = std::time::Duration::from_secs(20);
        let started = tokio::time::Instant::now();
        let mut pull = Box::pin(handle.pull_unary(&subscription, 1, false));
        assert!(
            tokio::time::timeout_at(
                started + bound - std::time::Duration::from_millis(500),
                &mut pull
            )
            .await
            .is_err(),
            "an empty strict unary pull returned before its bound"
        );
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), pull)
            .await
            .expect("an empty strict unary pull outlived its bound")
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(
            received.received,
            [] as [fireemu_core_pubsub::ReceivedMessage; 0]
        );
        assert!(elapsed >= bound, "returned after {elapsed:?}");
        assert!(
            elapsed <= bound + std::time::Duration::from_millis(25 + 1_000),
            "returned after {elapsed:?}"
        );
    }

    /// A strict subscription holding one leased message, with the lease's ack id.
    fn leased_recheck_fixture() -> (PubSubHandle, SubscriptionName, String) {
        leased_recheck_fixture_with(PagingPolicy::Strict)
    }

    /// [`leased_recheck_fixture`] under `policy`.
    fn leased_recheck_fixture_with(
        policy: PagingPolicy,
    ) -> (PubSubHandle, SubscriptionName, String) {
        leased_recheck_fixture_on_wall(policy, false)
    }

    fn leased_recheck_fixture_on_wall(
        policy: PagingPolicy,
        freeze_wall_at_origin: bool,
    ) -> (PubSubHandle, SubscriptionName, String) {
        let (mut handle, subscription, topic) = unary_pull_fixture(policy);
        handle.freeze_wall_at_origin = freeze_wall_at_origin;
        let now = handle.now();
        handle
            .state()
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"leased".to_vec(),
                    ..Default::default()
                }],
                now,
            )
            .unwrap();
        let received = handle.pull(&subscription, 1).unwrap();
        assert_eq!(received.len(), 1);
        let ack_id = received[0].ack_id.clone();
        (handle, subscription, ack_id)
    }

    /// Frozen-clock audit #3: on a logical clock that stands still, a leased message whose ack
    /// deadline has passed in wall time is redelivered, and a nack under a retry policy comes
    /// back once its backoff has passed in wall time. Before either, it is not.
    #[test]
    fn ack_deadlines_and_backoff_pass_on_a_frozen_clock() {
        for policy in [PagingPolicy::Emulator, PagingPolicy::Strict] {
            let (handle, subscription, _) = leased_recheck_fixture_with(policy);
            // The default ack deadline is 10 s: at 9 s nothing is due.
            handle.pass_wall_time(9);
            assert!(
                handle.pull(&subscription, 1).unwrap().is_empty(),
                "{policy:?}"
            );
            handle.pass_wall_time(2);
            let redelivered = handle.pull(&subscription, 1).unwrap();
            assert_eq!(redelivered.len(), 1, "{policy:?}");
            assert_eq!(redelivered[0].delivery_attempt, 2, "{policy:?}");
            // The logical clock has not moved.
            assert_eq!(handle.now(), LogicalInstant::UNIX_EPOCH);
            // A nack makes it available again at once (no retry policy: no backoff).
            let now = handle.delivery_now();
            handle
                .state()
                .modify_ack_deadline(&subscription, &[redelivered[0].ack_id.clone()], 0, now)
                .unwrap();
            assert_eq!(
                handle.pull(&subscription, 1).unwrap().len(),
                1,
                "{policy:?}"
            );
        }
    }

    /// A subscription with a fixed 10-second retry backoff on a frozen clock, optionally with a
    /// push endpoint, holding one published message.
    fn retry_backoff_fixture(push: bool) -> (PubSubHandle, SubscriptionName) {
        let handle = PubSubHandle::new(
            Arc::new(Mutex::new(PubSubState::new(7))),
            Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH))),
            None,
        );
        let topic = TopicName::new("demo-app", "fixed-backoff").unwrap();
        let subscription = SubscriptionName::new("demo-app", "fixed-backoff").unwrap();
        let config = crate::convert::subscription_from_proto_with_policy(
            &fireemu_proto_pubsub::google::pubsub::v1::Subscription {
                name: subscription.to_full(),
                topic: topic.to_full(),
                push_config: push.then(|| fireemu_proto_pubsub::google::pubsub::v1::PushConfig {
                    push_endpoint: "http://127.0.0.1:1/push".to_owned(),
                    ..Default::default()
                }),
                retry_policy: Some(fireemu_proto_pubsub::google::pubsub::v1::RetryPolicy {
                    minimum_backoff: Some(prost_types::Duration {
                        seconds: 10,
                        nanos: 0,
                    }),
                    maximum_backoff: Some(prost_types::Duration {
                        seconds: 10,
                        nanos: 0,
                    }),
                }),
                ..Default::default()
            },
            PagingPolicy::Emulator,
        )
        .unwrap();
        handle
            .state()
            .create_topic(topic.clone(), BTreeMap::new())
            .unwrap();
        handle.state().create_subscription(config).unwrap();
        handle
            .state()
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"m".to_vec(),
                    ..Default::default()
                }],
                handle.now(),
            )
            .unwrap();
        (handle, subscription)
    }

    /// Codex r4 T2: a push worker paused after its empty pull until the lease it saw lapses
    /// still defers to that lease instead of stopping, so the dispatcher comes back for it.
    #[tokio::test]
    async fn a_push_worker_paused_past_a_lease_defers_instead_of_stopping() {
        let (handle, subscription, _) = leased_recheck_fixture_with(PagingPolicy::Emulator);
        handle
            .update_push_config(
                &subscription,
                fireemu_core_pubsub::PushConfig {
                    push_endpoint: "http://127.0.0.1:1/push".to_owned(),
                    ..Default::default()
                },
            )
            .unwrap();
        let work = {
            let mut dispatch = handle.push_dispatch.lock().unwrap();
            dispatch.enqueue(subscription.clone(), handle.now());
            dispatch.claim().unwrap()
        };
        let clock = handle.clock.clone();
        *handle.quantum_pause.lock().unwrap() = Some(Arc::new(move || {
            clock
                .lock()
                .unwrap()
                .advance(LogicalDuration::from_seconds(11))
                .unwrap();
        }));
        let result = handle.run_push_quantum(&work).await;
        assert!(
            matches!(
                result,
                PushQuantumResult::Defer(_) | PushQuantumResult::Continue
            ),
            "{result:?}"
        );
    }

    /// Codex r4 T1 (running, then frozen): the 6 s before `clock:freeze` already ran on the
    /// logical clock, so the hook's reading after the freeze must not count them again; the
    /// 10 s lease is still held.
    #[test]
    fn a_freeze_does_not_count_the_running_interval_twice() {
        let handle = PubSubHandle::new(
            Arc::new(Mutex::new(PubSubState::new(7))),
            Arc::new(Mutex::new(VirtualClock::following(
                LogicalInstant::UNIX_EPOCH,
            ))),
            None,
        );
        let topic = TopicName::new("demo-app", "freeze").unwrap();
        let subscription = SubscriptionName::new("demo-app", "freeze").unwrap();
        let config = crate::convert::subscription_from_proto_with_policy(
            &fireemu_proto_pubsub::google::pubsub::v1::Subscription {
                name: subscription.to_full(),
                topic: topic.to_full(),
                ..Default::default()
            },
            PagingPolicy::Emulator,
        )
        .unwrap();
        handle
            .state()
            .create_topic(topic.clone(), BTreeMap::new())
            .unwrap();
        handle.state().create_subscription(config).unwrap();
        handle
            .state()
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"m".to_vec(),
                    ..Default::default()
                }],
                handle.now(),
            )
            .unwrap();
        assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1);
        // 6 s pass on the running clock (it reads wall time), then it freezes.
        handle.pass_wall_time(6);
        {
            let mut clock = handle.clock.lock().unwrap();
            let at = clock.now();
            clock
                .advance_to(LogicalInstant::from_nanos(at.as_nanos() + 6_000_000_000))
                .unwrap();
            clock.freeze().unwrap();
        }
        handle.expire_lapsed_on_clock_advance();
        assert!(handle.pull(&subscription, 1).unwrap().is_empty());
    }

    /// Codex r4 T1 (frozen, then running): the 11 s before `clock:resume` passed on a still
    /// clock, so they count as delivery time even though the hook reads after the resume: the
    /// 10 s lease has lapsed and an immediate ack does not consume the message.
    #[test]
    fn a_resume_counts_the_still_interval() {
        let mut clock = VirtualClock::following(LogicalInstant::UNIX_EPOCH);
        clock.freeze().unwrap();
        let handle = PubSubHandle::new(
            Arc::new(Mutex::new(PubSubState::new(7))),
            Arc::new(Mutex::new(clock)),
            None,
        );
        let topic = TopicName::new("demo-app", "resume").unwrap();
        let subscription = SubscriptionName::new("demo-app", "resume").unwrap();
        let config = crate::convert::subscription_from_proto_with_policy(
            &fireemu_proto_pubsub::google::pubsub::v1::Subscription {
                name: subscription.to_full(),
                topic: topic.to_full(),
                ..Default::default()
            },
            PagingPolicy::Emulator,
        )
        .unwrap();
        handle
            .state()
            .create_topic(topic.clone(), BTreeMap::new())
            .unwrap();
        handle.state().create_subscription(config).unwrap();
        handle
            .state()
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"m".to_vec(),
                    ..Default::default()
                }],
                handle.now(),
            )
            .unwrap();
        let ack_id = handle.pull(&subscription, 1).unwrap()[0].ack_id.clone();
        handle.pass_wall_time(11);
        handle.clock.lock().unwrap().resume().unwrap();
        handle.expire_lapsed_on_clock_advance();
        handle.acknowledge(&subscription, &[ack_id]).unwrap();
        assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1);
    }

    /// Codex r3 M3b: the dispatcher sleeps until the earliest deferral on a clock that follows
    /// real time (at least 1 ms), and an hour when nothing is deferred or the clock stands still.
    #[test]
    fn the_push_dispatcher_sleeps_until_its_earliest_deferral_on_a_following_clock() {
        let hour = std::time::Duration::from_secs(3600);
        let work = |handle: &PubSubHandle, subscription: &SubscriptionName| {
            let mut dispatch = handle.push_dispatch.lock().unwrap();
            dispatch.enqueue(subscription.clone(), handle.now());
            dispatch.claim().unwrap()
        };
        let defer = |handle: &PubSubHandle, subscription: &SubscriptionName, after: i64| {
            let work = work(handle, subscription);
            let eligible = LogicalInstant::from_nanos(
                handle.now().as_nanos() + i128::from(after) * 1_000_000_000,
            );
            let mut dispatch = handle.push_dispatch.lock().unwrap();
            dispatch.active.clear();
            dispatch
                .deferred
                .insert(subscription.to_full(), (work, eligible));
        };
        let (frozen, subscription, _) = unary_pull_fixture(PagingPolicy::Emulator);
        assert_eq!(frozen.deferred_push_wait(), hour);
        defer(&frozen, &subscription, 5);
        assert_eq!(frozen.deferred_push_wait(), hour);
        let following = PubSubHandle::new(
            Arc::new(Mutex::new(PubSubState::new(7))),
            Arc::new(Mutex::new(VirtualClock::following(
                LogicalInstant::UNIX_EPOCH,
            ))),
            None,
        );
        assert_eq!(following.deferred_push_wait(), hour);
        defer(&following, &subscription, 5);
        let wait = following.deferred_push_wait();
        assert!(
            wait <= std::time::Duration::from_secs(5)
                && wait > std::time::Duration::from_millis(4_500),
            "{wait:?}"
        );
        defer(&following, &subscription, -5);
        assert_eq!(
            following.deferred_push_wait(),
            std::time::Duration::from_millis(1)
        );
    }

    /// Codex r3 S2: a frame's acks apply before its deadline changes, from one sample: an ack
    /// and a nack of the same id in one frame acknowledge it.
    #[test]
    fn a_stream_frame_acknowledges_before_it_changes_deadlines() {
        let (handle, subscription, ack_id) = leased_recheck_fixture_with(PagingPolicy::Emulator);
        handle
            .apply_stream_frame(
                &subscription,
                std::slice::from_ref(&ack_id),
                &[(ack_id.clone(), 0)],
            )
            .unwrap();
        handle.pass_wall_time(30);
        assert!(handle.pull(&subscription, 1).unwrap().is_empty());
    }

    /// Codex r3 M2b (1): a push attempt in flight when the endpoint is cleared fails afterwards.
    /// Its nack schedules the retry on the clock the subscription has now (pull: delivery time,
    /// 60 s ahead of the frozen logical clock), so a pull right after does not get it early.
    #[test]
    fn an_in_flight_push_failing_after_push_is_disabled_retries_on_the_pull_clock() {
        let (handle, subscription) = retry_backoff_fixture(true);
        handle.pass_wall_time(60);
        let work = {
            let mut dispatch = handle.push_dispatch.lock().unwrap();
            dispatch.enqueue(subscription.clone(), handle.now());
            dispatch.claim().unwrap()
        };
        let in_flight = handle
            .pull_batched(&subscription, 1, OrderedPullBatching::Mixed)
            .unwrap()
            .received;
        assert_eq!(in_flight.len(), 1);
        handle
            .update_push_config(&subscription, fireemu_core_pubsub::PushConfig::default())
            .unwrap();
        assert!(handle.nack_push_if_current(
            &subscription,
            &subscription.to_full(),
            work.generation,
            &in_flight,
        ));
        assert!(handle.pull(&subscription, 1).unwrap().is_empty());
        handle.pass_wall_time(11);
        assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1);
    }

    /// Codex r3 M2b (2): the session's clock-advance hook expires a pull lease on the delivery
    /// clock and schedules its retry there. With delivery time 60 s ahead, an advance of 75 s
    /// lapses the 10 s lease, and the retry waits its 10 s instead of coming back at once.
    #[test]
    fn the_advance_hook_schedules_a_pull_retry_on_the_delivery_clock() {
        let (handle, subscription) = retry_backoff_fixture(false);
        handle.pass_wall_time(60);
        assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1);
        handle
            .clock
            .lock()
            .unwrap()
            .advance(LogicalDuration::from_seconds(75))
            .unwrap();
        // The hook itself expires the lease (no pull needed): the retry is queued at once.
        assert_eq!(
            handle.state().next_delivery_at(&subscription).unwrap(),
            None
        );
        handle.expire_lapsed_on_clock_advance();
        assert!(handle
            .state()
            .next_delivery_at(&subscription)
            .unwrap()
            .is_some());
        assert!(handle.pull(&subscription, 1).unwrap().is_empty());
        handle.pass_wall_time(11);
        assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1);
    }

    /// Codex r2 S2: one `StreamingPull` frame expires lapsed leases once and then applies each
    /// change: an extension of a lapsed lease is ignored, the nack in the same frame applies.
    #[test]
    fn a_stream_frame_applies_its_deadline_changes_after_one_expiry() {
        let (handle, subscription, ack_id) = leased_recheck_fixture_with(PagingPolicy::Emulator);
        handle.pass_wall_time(11);
        handle
            .apply_stream_frame(&subscription, &[], &[(ack_id.clone(), 600), (ack_id, 0)])
            .unwrap();
        assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1);
        let (handle, subscription, ack_id) = leased_recheck_fixture_with(PagingPolicy::Emulator);
        handle
            .apply_stream_frame(&subscription, &[], &[(ack_id, 600)])
            .unwrap();
        handle.pass_wall_time(30);
        assert!(handle.pull(&subscription, 1).unwrap().is_empty());
        handle.apply_stream_frame(&subscription, &[], &[]).unwrap();
    }

    /// Codex r2 M2b: one clock per lease. A client pull on a push-configured subscription
    /// writes its lease in logical time, the clock push keeps, so a late ack after a logical
    /// advance past the lease does not consume the message, however far delivery time ran ahead.
    #[test]
    fn a_client_pull_on_a_push_subscription_leases_on_the_logical_clock() {
        let (handle, subscription, topic) = unary_pull_fixture(PagingPolicy::Emulator);
        handle
            .update_push_config(
                &subscription,
                fireemu_core_pubsub::PushConfig {
                    push_endpoint: "http://127.0.0.1:1/push".to_owned(),
                    ..Default::default()
                },
            )
            .unwrap();
        handle
            .state()
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"m".to_vec(),
                    ..Default::default()
                }],
                handle.now(),
            )
            .unwrap();
        handle.pass_wall_time(60);
        let received = handle.pull(&subscription, 1).unwrap();
        handle
            .clock
            .lock()
            .unwrap()
            .advance(LogicalDuration::from_seconds(11))
            .unwrap();
        handle
            .acknowledge(&subscription, &[received[0].ack_id.clone()])
            .unwrap();
        assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1);
    }

    /// Codex r1 M3: a retry kept in delivery time while the subscription pulled is moved to
    /// logical time when it becomes a push subscription (push waits on the logical clock), and
    /// back when it becomes a pull subscription again.
    #[test]
    fn switching_between_pull_and_push_moves_retained_times_between_the_clocks() {
        let (handle, subscription) = retry_backoff_fixture(false);
        handle.pass_wall_time(60);
        let received = handle.pull(&subscription, 1).unwrap();
        handle
            .modify_ack_deadline(&subscription, &[received[0].ack_id.clone()], 0)
            .unwrap();
        // The retry waits 10 s on the delivery clock.
        let retry_at = |handle: &PubSubHandle| {
            handle
                .state()
                .next_delivery_at(&subscription)
                .unwrap()
                .unwrap()
        };
        let pull_retry = retry_at(&handle);
        assert!(pull_retry.as_nanos() >= 70_000_000_000, "{pull_retry:?}");
        let push = fireemu_core_pubsub::PushConfig {
            push_endpoint: "http://127.0.0.1:1/push".to_owned(),
            ..Default::default()
        };
        handle.update_push_config(&subscription, push).unwrap();
        // On push it waits the same 10 s, now on the still logical clock (at 0 + 10 s, within
        // the real microseconds that keep passing).
        let push_retry = retry_at(&handle);
        assert!(
            (push_retry.as_nanos() - 10_000_000_000).abs() < 100_000_000,
            "{push_retry:?}"
        );
        handle
            .update_push_config(&subscription, fireemu_core_pubsub::PushConfig::default())
            .unwrap();
        // Back on pull: 10 s on the delivery clock again.
        assert!((retry_at(&handle).as_nanos() - pull_retry.as_nanos()).abs() < 100_000_000);
        assert!(handle.pull(&subscription, 1).unwrap().is_empty());
        handle.pass_wall_time(11);
        assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1);
    }

    /// Codex r1 M2: a lease that has expired in delivery time is gone, even if nobody pulled
    /// since. A late ack does not remove the message and a late positive `ModifyAckDeadline` does
    /// not extend the lease: the next pull redelivers it. The near miss acks in time.
    #[test]
    fn a_late_ack_or_extension_does_not_consume_an_expired_lease() {
        for late in ["ack", "extend"] {
            let (handle, subscription, ack_id) =
                leased_recheck_fixture_with(PagingPolicy::Emulator);
            handle.pass_wall_time(11);
            if late == "ack" {
                handle.acknowledge(&subscription, &[ack_id]).unwrap();
            } else {
                handle
                    .modify_ack_deadline(&subscription, &[ack_id], 600)
                    .unwrap();
            }
            assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1, "{late}");
        }
        let (handle, subscription, ack_id) = leased_recheck_fixture_with(PagingPolicy::Emulator);
        handle.pass_wall_time(9);
        handle.acknowledge(&subscription, &[ack_id]).unwrap();
        handle.pass_wall_time(20);
        assert!(handle.pull(&subscription, 1).unwrap().is_empty());
    }

    /// The push dispatcher's own ack of an accepted delivery counts even when a clock move
    /// during the request lapsed the lease (CI caught push tests redelivering after success);
    /// a client's late ack does not (Codex r1 M2).
    #[test]
    fn a_pushed_delivery_is_acknowledged_even_after_its_lease_lapsed() {
        let (handle, subscription, ack_id) = leased_recheck_fixture_with(PagingPolicy::Emulator);
        handle.pass_wall_time(11);
        assert_eq!(
            handle.acknowledge_pushed(&subscription, &ack_id).unwrap(),
            1
        );
        assert!(handle.pull(&subscription, 1).unwrap().is_empty());
    }

    /// Codex r1 M1: wall time that passed on a frozen clock with nobody reading the delivery
    /// clock still counts after a logical advance: 11 s of wall time, then a 1 s advance, and the
    /// 10 s lease has expired.
    #[test]
    fn frozen_wall_time_survives_a_logical_advance() {
        let (handle, subscription, _) = leased_recheck_fixture_with(PagingPolicy::Emulator);
        handle.pass_wall_time(11);
        handle
            .clock
            .lock()
            .unwrap()
            .advance(LogicalDuration::from_seconds(1))
            .unwrap();
        assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1);
    }

    /// A nack under a retry policy (10 s minimum backoff) on a frozen clock: held for 9 s of
    /// wall time, back after 11 s, while the logical clock never moved.
    #[test]
    fn retry_policy_backoff_passes_on_a_frozen_clock() {
        let handle = PubSubHandle::new(
            Arc::new(Mutex::new(PubSubState::new(7))),
            Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH))),
            None,
        );
        let topic = TopicName::new("demo-app", "backoff").unwrap();
        let subscription = SubscriptionName::new("demo-app", "backoff").unwrap();
        let config = crate::convert::subscription_from_proto_with_policy(
            &fireemu_proto_pubsub::google::pubsub::v1::Subscription {
                name: subscription.to_full(),
                topic: topic.to_full(),
                retry_policy: Some(fireemu_proto_pubsub::google::pubsub::v1::RetryPolicy {
                    minimum_backoff: Some(prost_types::Duration {
                        seconds: 10,
                        nanos: 0,
                    }),
                    maximum_backoff: Some(prost_types::Duration {
                        seconds: 10,
                        nanos: 0,
                    }),
                }),
                ..Default::default()
            },
            PagingPolicy::Emulator,
        )
        .unwrap();
        handle
            .state()
            .create_topic(topic.clone(), BTreeMap::new())
            .unwrap();
        handle.state().create_subscription(config).unwrap();
        handle
            .state()
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"n".to_vec(),
                    ..Default::default()
                }],
                handle.now(),
            )
            .unwrap();
        let received = handle.pull(&subscription, 1).unwrap();
        let now = handle.delivery_now();
        handle
            .state()
            .modify_ack_deadline(&subscription, &[received[0].ack_id.clone()], 0, now)
            .unwrap();
        handle.pass_wall_time(9);
        assert!(handle.pull(&subscription, 1).unwrap().is_empty());
        handle.pass_wall_time(2);
        assert_eq!(handle.pull(&subscription, 1).unwrap().len(), 1);
        assert_eq!(handle.now(), LogicalInstant::UNIX_EPOCH);
    }

    /// The push hint is given once, and only on a clock that stands still.
    #[test]
    fn the_push_still_clock_hint_is_given_once_on_a_still_clock() {
        let (handle, _, _) = unary_pull_fixture(PagingPolicy::Emulator);
        let hint = handle.push_still_clock_hint("projects/demo-app/subscriptions/s");
        assert!(
            hint.as_deref()
                .is_some_and(|hint| hint.contains("clock:advance")
                    && hint.contains("projects/demo-app/subscriptions/s")),
            "{hint:?}"
        );
        assert_eq!(handle.push_still_clock_hint("other"), None);
        let following = PubSubHandle::new(
            Arc::new(Mutex::new(PubSubState::new(7))),
            Arc::new(Mutex::new(VirtualClock::following(
                LogicalInstant::UNIX_EPOCH,
            ))),
            None,
        );
        assert_eq!(following.push_still_clock_hint("s"), None);
    }

    fn next_recheck_deadline(
        handle: &PubSubHandle,
        subscription: &SubscriptionName,
    ) -> LogicalInstant {
        handle
            .state()
            .next_pull_deadline(subscription, handle.now())
            .unwrap()
            .expect("a leased message has a pending deadline")
    }

    /// Moves the logical clock to `before` ahead of `deadline`.
    fn advance_logical_until(
        handle: &PubSubHandle,
        deadline: LogicalInstant,
        before: LogicalDuration,
    ) {
        handle
            .clock
            .lock()
            .unwrap()
            .advance_to(LogicalInstant::from_nanos(
                deadline.as_nanos() - before.as_nanos(),
            ))
            .unwrap();
    }

    /// Asserts a freshly computed wake time: `delay` after a wall reading taken during the call.
    fn assert_recomputed_wake(
        wake: tokio::time::Instant,
        before: tokio::time::Instant,
        after: tokio::time::Instant,
        delay: std::time::Duration,
    ) {
        // The delivery clock may already count a few microseconds of wall time spent while the
        // fixture's frozen clock stood still, which shortens the delay by as much.
        let slack = std::time::Duration::from_millis(5);
        assert!(
            wake + slack >= before + delay && wake <= after + delay,
            "wake {wake:?} is not {delay:?} after the call window {before:?}..{after:?}"
        );
    }

    /// An advanced logical clock with an unchanged pull deadline recomputes the wake time.
    #[test]
    fn pull_recheck_recomputes_when_only_the_logical_clock_advances() {
        let (handle, subscription, _) = leased_recheck_fixture_on_wall(PagingPolicy::Strict, true);
        let wall = tokio::time::Instant::from_std(handle.wall_origin);
        let deadline = next_recheck_deadline(&handle, &subscription);
        assert!(deadline.as_nanos() - handle.now().as_nanos() > 1_000_000_000);
        let mut scheduled = None;
        let first_wake = handle.pull_recheck_at(&subscription, &mut scheduled);
        assert_eq!(scheduled, Some((handle.now(), Some(deadline), first_wake)));

        advance_logical_until(&handle, deadline, LogicalDuration::from_millis(100));
        assert_eq!(next_recheck_deadline(&handle, &subscription), deadline);
        // Reusing an expired wake would select the one-second safety cadence.
        scheduled.as_mut().unwrap().2 = wall;
        let wake = handle.pull_recheck_at(&subscription, &mut scheduled);

        assert_eq!(wake, wall + std::time::Duration::from_millis(100));
        assert_eq!(scheduled, Some((handle.now(), Some(deadline), wake)));
    }

    #[test]
    fn pull_recheck_renews_an_expired_wake_with_an_unchanged_cache_key() {
        let (handle, subscription, _) = leased_recheck_fixture_on_wall(PagingPolicy::Strict, true);
        let deadline = next_recheck_deadline(&handle, &subscription);
        advance_logical_until(&handle, deadline, LogicalDuration::from_millis(100));
        let logical = handle.now();
        let wall = tokio::time::Instant::from_std(handle.wall_origin);

        for cached_wake in [wall - std::time::Duration::from_nanos(1), wall] {
            let mut scheduled = Some((logical, Some(deadline), cached_wake));
            let wake = handle.pull_recheck_at(&subscription, &mut scheduled);
            assert_eq!(wake, wall + std::time::Duration::from_secs(1));
            assert_eq!(scheduled, Some((logical, Some(deadline), wake)));
        }
    }

    /// A changed pull deadline at an unchanged logical clock recomputes the wake time.
    #[test]
    fn pull_recheck_recomputes_when_only_the_deadline_changes() {
        let (handle, subscription, ack_id) = leased_recheck_fixture();
        let first_deadline = next_recheck_deadline(&handle, &subscription);
        advance_logical_until(&handle, first_deadline, LogicalDuration::from_millis(100));
        let now = handle.now();
        let mut scheduled = None;
        let first_wake = handle.pull_recheck_at(&subscription, &mut scheduled);

        handle
            .state()
            .modify_ack_deadline(&subscription, &[ack_id], 10, now)
            .unwrap();
        let deadline = next_recheck_deadline(&handle, &subscription);
        assert_ne!(deadline, first_deadline);
        assert_eq!(handle.now(), now);
        let before = tokio::time::Instant::now();
        let wake = handle.pull_recheck_at(&subscription, &mut scheduled);
        let after = tokio::time::Instant::now();

        assert_ne!(wake, first_wake);
        assert_recomputed_wake(wake, before, after, std::time::Duration::from_secs(1));
        assert_eq!(scheduled, Some((now, Some(deadline), wake)));
    }

    /// With both the logical clock and the deadline unchanged, the cached wake time is reused
    /// until it passes, and then the one-second safety cadence replaces it.
    #[tokio::test]
    async fn pull_recheck_reuses_the_wake_while_clock_and_deadline_are_unchanged() {
        let (handle, subscription, _) = leased_recheck_fixture();
        let deadline = next_recheck_deadline(&handle, &subscription);
        advance_logical_until(&handle, deadline, LogicalDuration::from_millis(100));
        let now = handle.now();
        let mut scheduled = None;
        let first_wake = handle.pull_recheck_at(&subscription, &mut scheduled);
        assert_eq!(
            handle.pull_recheck_at(&subscription, &mut scheduled),
            first_wake
        );
        assert_eq!(scheduled, Some((now, Some(deadline), first_wake)));

        // Once the wake has passed, so has the deadline in delivery time (the logical clock
        // stood still): nothing is pending, and the safety cadence takes over.
        tokio::time::sleep_until(first_wake).await;
        let before = tokio::time::Instant::now();
        let wake = handle.pull_recheck_at(&subscription, &mut scheduled);
        let after = tokio::time::Instant::now();
        assert_recomputed_wake(wake, before, after, std::time::Duration::from_secs(1));
        assert_eq!(scheduled, Some((now, None, wake)));
        assert_eq!(handle.now(), now);
    }

    #[tokio::test]
    async fn unary_pull_immediate_error_emulator_and_dropped_future_controls() {
        for policy in [PagingPolicy::Strict, PagingPolicy::Emulator] {
            let (handle, subscription, topic) = unary_pull_fixture(policy);
            assert_eq!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    handle.pull_unary(&subscription, 1, true)
                )
                .await
                .unwrap()
                .unwrap()
                .received,
                [] as [fireemu_core_pubsub::ReceivedMessage; 0]
            );
            let missing = SubscriptionName::new("demo-app", "missing").unwrap();
            assert!(tokio::time::timeout(
                std::time::Duration::from_millis(100),
                handle.pull_unary(&missing, 1, false)
            )
            .await
            .unwrap()
            .is_err());
            let mut future = Box::pin(handle.pull_unary(&subscription, 1, false));
            let result =
                tokio::time::timeout(std::time::Duration::from_millis(100), &mut future).await;
            if policy == PagingPolicy::Emulator {
                assert_eq!(
                    result.unwrap().unwrap().received,
                    [] as [fireemu_core_pubsub::ReceivedMessage; 0]
                );
            } else {
                assert!(result.is_err());
            }
            // Drop the request-owned future before making delivery eligible.
            drop(future);
            handle
                .state()
                .publish(
                    &topic,
                    vec![PubsubMessage {
                        data: b"available".to_vec(),
                        ..Default::default()
                    }],
                    handle.now(),
                )
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let received = handle
                .pull_unary(&subscription, 1, true)
                .await
                .unwrap()
                .received;
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].message.message.data, b"available");
        }
    }

    /// A push backoff ends at its resume instant: a publication at exactly that instant is
    /// deliverable at once.
    #[test]
    fn a_push_backoff_no_longer_holds_at_its_resume_instant() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let name = subscription(0, &topic);
        let mut dispatch = PushDispatchState::default();
        let resume_at = record_failure_for_current(&mut dispatch, &name, TEST_NOW);

        dispatch.enqueue(name.clone(), resume_at);
        assert!(dispatch.deferred.is_empty());
        assert_eq!(dispatch.claim().unwrap().subscription, name);
    }

    /// A retry deferral at exactly the backoff's resume instant does not withdraw a publication
    /// queued during the attempt: the backoff is over.
    #[test]
    fn a_backoff_that_ends_at_the_deferral_instant_does_not_withdraw_queued_work() {
        let topic = TopicName::new("demo-project", "backoff").unwrap();
        let name = subscription(0, &topic);
        let mut dispatch = PushDispatchState::default();
        let resume_at = record_failure_for_current(&mut dispatch, &name, TEST_NOW);

        dispatch.enqueue(name.clone(), resume_at);
        let work = dispatch.claim().expect("the worker claims the work");
        dispatch.enqueue(name.clone(), resume_at);
        let retry_at = resume_at
            .checked_add(LogicalDuration::from_seconds(30))
            .unwrap();
        dispatch.defer(work, retry_at, resume_at);

        assert_eq!(dispatch.claim().unwrap().subscription, name);
    }

    /// A worker whose subscription was deleted under it defers nothing: the stale incarnation
    /// leaves no deferred work behind.
    #[test]
    fn a_stale_worker_defers_nothing() {
        let topic = TopicName::new("demo-project", "stale").unwrap();
        let name = subscription(0, &topic);
        let mut dispatch = PushDispatchState::default();
        dispatch.enqueue(name.clone(), TEST_NOW);
        let work = dispatch.claim().unwrap();
        dispatch.invalidate(&name.to_full());

        let later = TEST_NOW
            .checked_add(LogicalDuration::from_seconds(10))
            .unwrap();
        dispatch.defer(work, later, TEST_NOW);
        assert!(dispatch.deferred.is_empty());
    }

    /// Promoting due work marks the subscription queued, so a publication that arrives next does
    /// not queue the same subscription twice.
    #[test]
    fn promoted_work_is_queued_once_even_when_a_publication_follows() {
        let topic = TopicName::new("demo-project", "promote").unwrap();
        let name = subscription(0, &topic);
        let mut dispatch = PushDispatchState::default();
        dispatch.enqueue(name.clone(), TEST_NOW);
        let work = dispatch.claim().unwrap();
        let due = TEST_NOW
            .checked_add(LogicalDuration::from_seconds(10))
            .unwrap();
        dispatch.defer(work, due, TEST_NOW);

        dispatch.promote_due(due);
        dispatch.enqueue(name.clone(), due);
        assert_eq!(dispatch.ready.len(), 1);
    }

    /// Invalidating one subscription leaves every other subscription's ready work in place.
    #[test]
    fn invalidating_a_subscription_keeps_other_ready_work() {
        let topic = TopicName::new("demo-project", "ready").unwrap();
        let gone = subscription(0, &topic);
        let kept = subscription(1, &topic);
        let mut dispatch = PushDispatchState::default();
        dispatch.enqueue(gone.clone(), TEST_NOW);
        dispatch.enqueue(kept.clone(), TEST_NOW);

        dispatch.invalidate(&gone.to_full());
        assert_eq!(dispatch.claim().unwrap().subscription, kept);
        assert!(dispatch.claim().is_none());
    }

    struct NoRecoveryDelivery;

    impl TopicDelivery for NoRecoveryDelivery {
        fn reserve(
            &self,
            _topic: &str,
            _messages: &[BridgeMessage],
        ) -> Result<Box<dyn TopicDeliveryReservation>, TopicDeliveryError> {
            Err(TopicDeliveryError::Capacity)
        }
    }

    struct RecoveringDelivery(Arc<tokio::sync::Notify>);

    impl TopicDelivery for RecoveringDelivery {
        fn reserve(
            &self,
            _topic: &str,
            _messages: &[BridgeMessage],
        ) -> Result<Box<dyn TopicDeliveryReservation>, TopicDeliveryError> {
            Err(TopicDeliveryError::Capacity)
        }

        fn recovery_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
            Some(self.0.clone())
        }
    }

    fn handle_with_bridge(bridge: Arc<dyn TopicDelivery>) -> PubSubHandle {
        PubSubHandle::new(
            Arc::new(Mutex::new(PubSubState::new(42))),
            Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH))),
            Some(bridge),
        )
    }

    fn dead_letter_dispatcher_running(handle: &PubSubHandle) -> bool {
        handle.dead_letter_dispatcher.lock().unwrap().task.is_some()
    }

    /// A bridge without a recovery signal has nothing to wake a dead-letter retry driver, so
    /// none is started.
    #[tokio::test]
    async fn a_bridge_without_a_recovery_signal_starts_no_dead_letter_dispatcher() {
        let handle = handle_with_bridge(Arc::new(NoRecoveryDelivery));
        handle.start_dead_letter_dispatcher();
        assert!(!dead_letter_dispatcher_running(&handle));
    }

    /// Once the dispatchers are cancelled, starting the dead-letter dispatcher again does
    /// nothing.
    #[tokio::test]
    async fn a_cancelled_dead_letter_dispatcher_is_not_restarted() {
        let handle = handle_with_bridge(Arc::new(RecoveringDelivery(Arc::default())));
        handle.start_dead_letter_dispatcher();
        assert!(dead_letter_dispatcher_running(&handle));
        handle.shutdown_push_dispatcher().await;
        assert!(!dead_letter_dispatcher_running(&handle));

        handle.start_dead_letter_dispatcher();
        assert!(!dead_letter_dispatcher_running(&handle));
    }

    /// Aborting a running server (dropping its future) cancels the dispatchers it started.
    #[tokio::test]
    async fn aborting_the_server_cancels_its_dispatchers() {
        let handle = PubSubHandle::new(
            Arc::new(Mutex::new(PubSubState::new(42))),
            Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH))),
            None,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = tokio::spawn(serve_pubsub(listener, handle.clone()));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while handle.push_dispatcher.lock().unwrap().task.is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the server starts its push dispatcher");
        server.abort();
        let _ = server.await;

        assert!(handle.push_dispatcher.lock().unwrap().stopped);
        assert!(handle.push_dispatch.lock().unwrap().shutting_down);
        assert!(handle.dead_letter_dispatcher.lock().unwrap().stopped);
        handle.shutdown_push_dispatcher().await;
    }

    /// A Scheduler publication is stored under the message id the scheduler chose and reaches
    /// the topic's subscriptions like any other publication.
    #[test]
    fn a_scheduler_publication_returns_the_stored_message_under_its_id() {
        let topic = TopicName::new("demo-project", "scheduled").unwrap();
        let name = SubscriptionName::new("demo-project", "scheduled-pull").unwrap();
        let state = Arc::new(Mutex::new(PubSubState::new(42)));
        {
            let mut state = state.lock().unwrap();
            state.create_topic(topic.clone(), BTreeMap::new()).unwrap();
            state
                .create_subscription(SubscriptionConfig {
                    labels: BTreeMap::new(),
                    expiration_policy: None,
                    retain_acked_messages: false,
                    message_retention_duration: None,
                    name: name.clone(),
                    topic: topic.clone(),
                    ack_deadline_seconds: 10,
                    enable_message_ordering: false,
                    filter: Filter::always(),
                    dead_letter_policy: None,
                    retry_policy: None,
                    push_config: PushConfig::default(),
                })
                .unwrap();
        }
        let handle = PubSubHandle::new(
            state,
            Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH))),
            None,
        );
        let stored = handle
            .publish_scheduler_message(
                &topic,
                PubsubMessage {
                    data: b"tick".to_vec(),
                    attributes: BTreeMap::new(),
                    ordering_key: String::new(),
                },
                "scheduler-message-1".to_owned(),
                LogicalInstant::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].message_id, "scheduler-message-1");
        assert_eq!(stored[0].message.data, b"tick");
        let pulled = handle.pull(&name, 10).unwrap();
        assert_eq!(pulled.len(), 1);
        assert_eq!(pulled[0].message.message_id, "scheduler-message-1");
    }
}

#[cfg(test)]
mod publication_gate_tests {
    use std::sync::{Arc, Mutex};

    use fireemu_core_pubsub::PubSubState;
    use fireemu_core_session::clock::VirtualClock;
    use fireemu_core_types::time::LogicalInstant;

    use super::PubSubHandle;

    fn handle() -> PubSubHandle {
        PubSubHandle::new(
            Arc::new(Mutex::new(PubSubState::new(5))),
            Arc::new(Mutex::new(VirtualClock::new(
                LogicalInstant::from_unix_seconds(1_788_004_860),
            ))),
            None,
        )
    }

    #[tokio::test]
    async fn accepted_remote_push_configuration_never_queues_network_delivery() {
        let handle = handle();
        let topic = fireemu_core_pubsub::TopicName::new("demo-guard", "events").unwrap();
        let name = fireemu_core_pubsub::SubscriptionName::new("demo-guard", "configured").unwrap();
        handle
            .state()
            .create_topic(topic.clone(), std::collections::BTreeMap::new())
            .unwrap();
        let config = crate::convert::subscription_from_proto_with_policy(
            &fireemu_proto_pubsub::google::pubsub::v1::Subscription {
                name: name.to_full(),
                topic: topic.to_full(),
                push_config: Some(fireemu_proto_pubsub::google::pubsub::v1::PushConfig {
                    push_endpoint: "https://example.com/probe".into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            super::PagingPolicy::Strict,
        )
        .unwrap();
        handle.state().create_subscription(config).unwrap();
        handle.schedule_push(&topic);
        handle.start_push_dispatcher();
        handle
            .publish(
                &topic,
                vec![fireemu_core_pubsub::PubsubMessage {
                    data: b"guarded".to_vec(),
                    ..Default::default()
                }],
            )
            .unwrap();
        tokio::task::yield_now().await;
        {
            let dispatch = handle.push_dispatch.lock().unwrap();
            assert!(dispatch.ready.is_empty());
            assert!(dispatch.active.is_empty());
            assert_eq!(dispatch.spawned, 0);
        }
        assert_eq!(
            handle
                .state()
                .subscription_config(&name)
                .unwrap()
                .push_config
                .push_endpoint,
            "https://example.com/probe"
        );
        handle.shutdown_push_dispatcher().await;
    }

    /// A publication with chosen identifiers reaches the subscriptions with that identifier and that publish time, and
    /// reaches the topic-delivery bridge once, like any other publication.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_publication_with_chosen_identifiers_reaches_subscriptions_and_the_bridge() {
        use fireemu_core_pubsub::{
            Filter, PubsubMessage, SubscriptionConfig, SubscriptionName, TopicName,
        };
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::{BridgeMessage, TopicDelivery, TopicDeliveryError, TopicDeliveryReservation};

        struct Counting(Arc<AtomicUsize>, Arc<Mutex<Vec<(String, String)>>>);
        struct Commit;
        impl TopicDeliveryReservation for Commit {
            fn commit(self: Box<Self>) {}
        }
        impl TopicDelivery for Counting {
            fn reserve(
                &self,
                topic: &str,
                messages: &[BridgeMessage],
            ) -> Result<Box<dyn TopicDeliveryReservation>, TopicDeliveryError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                for m in messages {
                    self.1
                        .lock()
                        .unwrap()
                        .push((topic.to_owned(), m.message.message_id.clone()));
                }
                Ok(Box::new(Commit))
            }
        }
        let reserved = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::new(Mutex::new(PubSubState::new(5)));
        let handle = PubSubHandle::new(
            state.clone(),
            Arc::new(Mutex::new(VirtualClock::new(
                LogicalInstant::from_unix_seconds(1_788_004_860),
            ))),
            Some(Arc::new(Counting(reserved.clone(), seen.clone()))),
        );
        let topic = TopicName::new("demo-app", "firebase-schedule-tick-us-central1").unwrap();
        let subscription = SubscriptionName::new("demo-app", "watch").unwrap();
        {
            let mut state = state.lock().unwrap();
            state.create_topic(topic.clone(), BTreeMap::new()).unwrap();
            state
                .create_subscription(SubscriptionConfig {
                    labels: BTreeMap::new(),
                    expiration_policy: None,
                    retain_acked_messages: false,
                    message_retention_duration: None,
                    name: subscription.clone(),
                    topic: topic.clone(),
                    ack_deadline_seconds: 10,
                    enable_message_ordering: false,
                    filter: Filter::always(),
                    dead_letter_policy: None,
                    retry_policy: None,
                    push_config: fireemu_core_pubsub::PushConfig::default(),
                })
                .unwrap();
        }
        let at = LogicalInstant::from_unix_seconds(1_788_004_800);
        let message = PubsubMessage {
            attributes: BTreeMap::from([("scheduled".to_owned(), "true".to_owned())]),
            ..PubsubMessage::default()
        };
        let published = handle
            .publish_with_message_ids(&topic, vec![(message, "21339796619509982".to_owned())], at)
            .unwrap();
        assert_eq!(published[0].message_id, "21339796619509982");
        assert_eq!(published[0].publish_time, at);
        assert_eq!(reserved.load(Ordering::SeqCst), 1);
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            [(topic.to_full(), "21339796619509982".to_owned())]
        );
        let pulled = handle.pull(&subscription, 10).unwrap();
        assert_eq!(pulled.len(), 1);
        assert_eq!(pulled[0].message.message_id, "21339796619509982");
        // an ordinary publish still numbers its message and reports it, and reaches the bridge as well
        let ordinary = handle
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"x".to_vec(),
                    ..PubsubMessage::default()
                }],
            )
            .unwrap();
        assert_eq!(ordinary.len(), 1);
        assert_eq!(
            ordinary[0].message_id,
            fireemu_core_pubsub::pubsub_message_id(1)
        );
        assert_eq!(reserved.load(Ordering::SeqCst), 2);
        assert_eq!(pulled[0].message.publish_time, at);
        assert_eq!(pulled[0].message.message.data, [] as [u8; 0]);
        // an unknown topic publishes nothing and reserves nothing more
        let other = TopicName::new("demo-app", "nope").unwrap();
        assert!(handle
            .publish_with_message_ids(
                &other,
                vec![(PubsubMessage::default(), "2000".to_owned())],
                at
            )
            .is_err());
        assert_eq!(reserved.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn topic_creation_between_missing_observation_and_admission_cannot_publish_mixed_keys() {
        use super::{
            BridgeMessage, PagingPolicy, TopicDelivery, TopicDeliveryError,
            TopicDeliveryReservation,
        };
        use fireemu_core_pubsub::{Code, PubsubMessage, TopicName};
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Counting(Arc<AtomicUsize>);
        struct Commit;
        impl TopicDeliveryReservation for Commit {
            fn commit(self: Box<Self>) {}
        }
        impl TopicDelivery for Counting {
            fn reserve(
                &self,
                _: &str,
                _: &[BridgeMessage],
            ) -> Result<Box<dyn TopicDeliveryReservation>, TopicDeliveryError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(Commit))
            }
        }
        let reserved = Arc::new(AtomicUsize::new(0));
        let mut handle = handle().with_paging_policy(PagingPolicy::Strict);
        handle.bridge = Some(Arc::new(Counting(reserved.clone())));
        let topic = TopicName::new("demo-app", "created-during-publish").unwrap();
        let publication = handle.lock_publication().unwrap();
        // Replay the old ingress observation, then insert through the state-only CreateTopic path.
        assert!(!handle.state().topic_exists(&topic));
        let creator = handle.clone();
        let created_topic = topic.clone();
        std::thread::spawn(move || {
            creator
                .state()
                .create_topic(created_topic, BTreeMap::new())
                .unwrap();
        })
        .join()
        .unwrap();
        // This is the existing admission seam reached after the old ingress skipped validation.
        let result = handle.publish_locked(
            &topic,
            vec![
                PubsubMessage {
                    data: b"unkeyed".to_vec(),
                    ..PubsubMessage::default()
                },
                PubsubMessage {
                    data: b"keyed".to_vec(),
                    ordering_key: "k1".to_owned(),
                    ..PubsubMessage::default()
                },
            ],
        );
        assert_eq!(result.unwrap_err().code(), Code::FailedPrecondition);
        assert_eq!(reserved.load(Ordering::SeqCst), 0);
        drop(publication);
        let published = handle
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"valid".to_vec(),
                    ..PubsubMessage::default()
                }],
            )
            .unwrap();
        assert_eq!(
            published[0].message_id,
            fireemu_core_pubsub::pubsub_message_id(1)
        );
        assert_eq!(reserved.load(Ordering::SeqCst), 1);
    }

    /// PUBGATE-1: the publication gate is held across the control-plane transitions that
    /// publish and reset Pub/Sub state, so panicking on a poisoned gate would turn one earlier
    /// failure into a permanent one for every later caller. The refusal is returned instead.
    #[test]
    fn a_poisoned_publication_gate_is_reported_rather_than_panicked_on() {
        let handle = handle();
        assert!(
            handle.lock_publication().is_ok(),
            "a fresh gate must be lockable"
        );

        let gate = handle.publication_gate();
        let poisoner = std::thread::spawn(move || {
            let _held = gate.lock().expect("the gate is not yet poisoned");
            panic!("the holder fails while the gate is held");
        });
        assert!(
            poisoner.join().is_err(),
            "the poisoning thread must have panicked"
        );

        let refusal = handle
            .lock_publication()
            .expect_err("a poisoned gate must be reported");
        assert!(refusal.contains("publication gate"), "{refusal}");
        assert!(refusal.contains("poisoned"), "{refusal}");
    }
}

fn canonical_recorded_grpc_message(message: &str) -> String {
    message
        .replace(
            "pubsub-basics%23resource_names",
            "pubsub-basics#resource_names",
        )
        .replace("subscriber%23create", "subscriber#create")
}

/// The DNS-rebinding defence of the REST surface (HTTP/1); gRPC over HTTP/2 is not checked.
async fn refuse_rebound_hosts(
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use fireemu_core_session::host_guard::HttpVersion;
    let request_authority = request
        .uri()
        .authority()
        .map(|a| a.as_str().as_bytes())
        .or_else(|| request.uri().scheme().map(|_| b"".as_slice()));
    match fireemu_core_session::host_guard::admits_request_with_authority(
        match request.version() {
            axum::http::Version::HTTP_11 => HttpVersion::Http11,
            axum::http::Version::HTTP_2 => HttpVersion::Http2,
            _ => HttpVersion::Http10,
        },
        request_authority,
        request
            .headers()
            .get_all(axum::http::header::HOST)
            .iter()
            .map(axum::http::HeaderValue::as_bytes),
    ) {
        Ok(()) => {}
        Err(refusal) => {
            return axum::response::Response::builder()
                .status(refusal.status_code())
                .header(
                    axum::http::header::CONTENT_TYPE,
                    fireemu_core_session::host_guard::REFUSAL_CONTENT_TYPE,
                )
                .body(axum::body::Body::from(refusal.body()))
                .unwrap_or_else(|_| axum::response::Response::new(axum::body::Body::empty()));
        }
    }
    if matches!(
        fireemu_core_session::loopback::parse_origin_headers(
            request
                .headers()
                .get_all(axum::http::header::ORIGIN)
                .iter()
                .map(axum::http::HeaderValue::as_bytes),
        ),
        fireemu_core_session::loopback::OriginHeader::Forbidden
    ) {
        // A page on another site must not drive this loopback runtime (simple POST
        // requests need no preflight).
        return axum::response::Response::builder()
            .status(axum::http::StatusCode::FORBIDDEN)
            .body(axum::body::Body::from("forbidden origin"))
            .unwrap_or_else(|_| axum::response::Response::new(axum::body::Body::empty()));
    }
    next.run(request).await
}

async fn recorded_grpc_error_headers(
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut response = next.run(request).await;
    if let Some(message) = response
        .headers()
        .get("grpc-message")
        .and_then(|value| value.to_str().ok())
    {
        let canonical = canonical_recorded_grpc_message(message);
        if let Ok(value) = axum::http::HeaderValue::from_str(&canonical) {
            response.headers_mut().insert("grpc-message", value);
        }
    }
    response
}

#[cfg(test)]
mod grpc_error_header_tests {
    use super::canonical_recorded_grpc_message;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn recorded_anchors_roundtrip_and_literal_percent_sequences_stay_encoded(text in "[a-z0-9 #?%]{0,100}") {
            for anchor in ["https://cloud.google.com/pubsub/docs/pubsub-basics#resource_names","https://cloud.google.com/pubsub/subscriber#create"] {
                let message=format!("{text} {anchor}");
                let status=tonic::Status::invalid_argument(&message);
                let mut headers=axum::http::HeaderMap::new();status.add_header(&mut headers).unwrap();
                let encoded=headers["grpc-message"].to_str().unwrap();
                let canonical=canonical_recorded_grpc_message(encoded);
                prop_assert!(canonical.contains(anchor));
                prop_assert!(!canonical.contains("%23resource_names") && !canonical.contains("%23create"));
                prop_assert_eq!(canonical_recorded_grpc_message(&canonical),canonical);
            }
            let mut encoded=axum::http::HeaderMap::new();tonic::Status::invalid_argument("pubsub-basics%23resource_names").add_header(&mut encoded).unwrap();
            let value=encoded["grpc-message"].to_str().unwrap();
            prop_assert_eq!(canonical_recorded_grpc_message(value),value);
        }
    }
}

#[cfg(test)]
mod strict_push_deadline_and_status_tests {
    use super::*;
    use fireemu_core_pubsub::{
        Filter, PubSubState, PubsubMessage, PushConfig, SubscriptionConfig, SubscriptionName,
        SubscriptionUpdate, TopicName,
    };
    use fireemu_core_session::clock::VirtualClock;
    use fireemu_core_types::time::{LogicalDuration, LogicalInstant};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn make_handle(
        policy: PagingPolicy,
        endpoint: String,
        ack_deadline_seconds: u32,
    ) -> (
        PubSubHandle,
        Arc<Mutex<VirtualClock>>,
        TopicName,
        SubscriptionName,
    ) {
        let topic = TopicName::new("demo-project", "orders").unwrap();
        let subscription = SubscriptionName::new("demo-project", "fulfilment").unwrap();
        let clock = Arc::new(Mutex::new(VirtualClock::new(
            LogicalInstant::from_unix_seconds(1_700_000_000),
        )));
        let state = Arc::new(Mutex::new(PubSubState::new(42)));
        {
            let mut locked = state.lock().unwrap();
            locked.create_topic(topic.clone(), BTreeMap::new()).unwrap();
            locked
                .create_subscription(SubscriptionConfig {
                    labels: BTreeMap::new(),
                    expiration_policy: None,
                    retain_acked_messages: false,
                    message_retention_duration: None,
                    name: subscription.clone(),
                    topic: topic.clone(),
                    ack_deadline_seconds,
                    enable_message_ordering: false,
                    filter: Filter::always(),
                    dead_letter_policy: None,
                    retry_policy: None,
                    push_config: PushConfig {
                        attributes: BTreeMap::new(),
                        push_endpoint: endpoint,
                    },
                })
                .unwrap();
        }
        let handle = PubSubHandle::new(state, clock.clone(), None).with_paging_policy(policy);
        (handle, clock, topic, subscription)
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut buf = [0_u8; 4096];
        let mut received = Vec::new();
        while !received.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        received
    }

    #[tokio::test]
    async fn strict_push_honors_subscription_ack_deadline_between_five_and_twenty_seconds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_server = attempts.clone();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            attempts_server.fetch_add(1, Ordering::SeqCst);
            let _ = read_http_request(&mut stream).await;
            tokio::time::sleep(Duration::from_millis(6_100)).await;
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let _ = stream.shutdown().await;
        });

        let (handle, _clock, topic, subscription) = make_handle(
            PagingPolicy::Strict,
            format!("http://{address}/webhook"),
            20,
        );
        handle.start_push_dispatcher();
        handle
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"print-order-1".to_vec(),
                    ..Default::default()
                }],
            )
            .unwrap();

        tokio::time::timeout(Duration::from_secs(15), server)
            .await
            .expect("slow push within 20s deadline should complete")
            .unwrap();

        // Give the dispatcher time to acknowledge the message.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(handle.push_backoff_resume_at(&subscription).is_none());
        assert_eq!(handle.pull(&subscription, 10).unwrap().len(), 0);
        handle.shutdown_push_dispatcher().await;
    }

    #[tokio::test]
    async fn strict_push_timeout_follows_backoff_and_applies_updated_ack_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_server = attempts.clone();
        let first_attempt_started = Arc::new(tokio::sync::Notify::new());
        let first_notify = first_attempt_started.clone();

        let server = tokio::spawn(async move {
            // Attempt 1: hold past the 10s subscription ack deadline without closing so the
            // client's 10s deadline expires (not a peer disconnect). Keep holding in a detached
            // task so attempt 2 can be accepted as soon as backoff elapses.
            let (mut first_stream, _) = listener.accept().await.unwrap();
            attempts_server.fetch_add(1, Ordering::SeqCst);
            let _ = read_http_request(&mut first_stream).await;
            first_notify.notify_one();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(15)).await;
                drop(first_stream);
            });

            // Attempt 2: after the deadline is raised to 20s, an 11s response (strictly > 10s
            // old deadline and < 20s new deadline) succeeds once.
            let (mut second_stream, _) = listener.accept().await.unwrap();
            attempts_server.fetch_add(1, Ordering::SeqCst);
            let _ = read_http_request(&mut second_stream).await;
            tokio::time::sleep(Duration::from_secs(11)).await;
            let _ = second_stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = second_stream.shutdown().await;
        });

        let (handle, clock, topic, subscription) = make_handle(
            PagingPolicy::Strict,
            format!("http://{address}/webhook"),
            10,
        );
        handle.start_push_dispatcher();
        handle
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"slow-order".to_vec(),
                    ..Default::default()
                }],
            )
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), first_attempt_started.notified())
            .await
            .expect("first push attempt must start promptly");
        let mut backoff = None;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            backoff = handle.push_backoff_resume_at(&subscription);
            if backoff.is_some() {
                break;
            }
        }
        assert!(
            backoff.is_some(),
            "over-deadline push attempt must trigger push backoff"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        // Increase the subscription ack deadline to 20s and advance the virtual clock past backoff.
        {
            let mut state = handle.state();
            state
                .update_subscription_configuration(
                    &subscription,
                    SubscriptionUpdate {
                        ack_deadline_seconds: Some(20),
                        ..Default::default()
                    },
                    true,
                )
                .unwrap();
        }
        clock
            .lock()
            .unwrap()
            .advance(LogicalDuration::from_seconds(2))
            .unwrap();
        handle.on_clock_changed();

        tokio::time::timeout(Duration::from_secs(15), server)
            .await
            .expect("second attempt with updated 20s deadline should succeed")
            .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(handle.push_backoff_resume_at(&subscription).is_none());
        handle.shutdown_push_dispatcher().await;
    }

    #[tokio::test]
    async fn strict_push_nacks_207_and_acks_204_with_identical_payload_and_pinned_time() {
        for (status_line, expect_ack) in [
            ("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", true),
            (
                "HTTP/1.1 207 Multi-Status\r\nContent-Length: 0\r\n\r\n",
                false,
            ),
            ("HTTP/1.1 102 Processing\r\n\r\n", true),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let attempts = Arc::new(AtomicUsize::new(0));
            let attempts_server = attempts.clone();

            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                attempts_server.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_request(&mut stream).await;
                stream.write_all(status_line.as_bytes()).await.unwrap();
                let _ = stream.shutdown().await;
            });

            let (handle, _clock, topic, subscription) =
                make_handle(PagingPolicy::Strict, format!("http://{address}/status"), 20);
            handle.start_push_dispatcher();
            handle
                .publish(
                    &topic,
                    vec![PubsubMessage {
                        data: b"same-payload".to_vec(),
                        ..Default::default()
                    }],
                )
                .unwrap();

            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;

            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            if expect_ack {
                assert!(
                    handle.push_backoff_resume_at(&subscription).is_none(),
                    "status {status_line:?} should ack without backoff"
                );
            } else {
                assert!(
                    handle.push_backoff_resume_at(&subscription).is_some(),
                    "status {status_line:?} should nack into push backoff"
                );
            }
            handle.shutdown_push_dispatcher().await;

            // Switch to pull and verify whether the message remains queued.
            {
                let mut state = handle.state();
                state
                    .update_push_config(&subscription, PushConfig::default())
                    .unwrap();
            }
            let remaining = handle.pull(&subscription, 10).unwrap();
            if expect_ack {
                assert!(
                    remaining.is_empty(),
                    "acknowledged message must not remain for pull"
                );
            } else {
                assert_eq!(
                    remaining.len(),
                    1,
                    "207 nack must leave the message deliverable after switching to pull"
                );
            }
        }
    }

    #[tokio::test]
    async fn cancellation_stops_long_deadline_push_request_promptly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connected = Arc::new(tokio::sync::Notify::new());
        let connected_server = connected.clone();

        let _server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut stream).await;
            connected_server.notify_one();
            // Never respond until the client cancels.
            tokio::time::sleep(Duration::from_secs(600)).await;
        });

        let (handle, _clock, topic, _subscription) =
            make_handle(PagingPolicy::Strict, format!("http://{address}/hang"), 60);
        handle.start_push_dispatcher();
        handle
            .publish(
                &topic,
                vec![PubsubMessage {
                    data: b"cancel-me".to_vec(),
                    ..Default::default()
                }],
            )
            .unwrap();

        connected.notified().await;
        tokio::time::timeout(Duration::from_secs(1), handle.shutdown_push_dispatcher())
            .await
            .expect("shutdown must cancel a 60s in-flight push immediately");
    }
}
