//! Pub/Sub PS-6: snapshots that capture messages, their byte budget, and seek to a time or a
//! snapshot, against `fireemu_core_pubsub::PubSubState`. Random sequences interleave publications
//! (with broker ids, with chosen ids that repeat, and large ones that reach the 64 MiB budget),
//! pulls that lease and reserve dead-letter transfers, acknowledgements and nacks, lease expiry,
//! snapshot creation (named, generated, refused names), reads, label updates, deletion, expiry by
//! the clock, seeks to a time and to a snapshot from subscriptions with filters, ordering keys,
//! retention windows and push endpoints, topic deletion and re-creation, and late commits of
//! transfers a seek superseded. After each step the retained snapshot bytes, the unacknowledged
//! roots and the snapshot roots of `resources` are compared (`femu_cli diff-pubsub`,
//! native/pubsub/femu_ps_snapshot_diff.c describes the commands).

use std::collections::BTreeMap;

use fireemu_core_pubsub::state::DeadLetterForward;
use fireemu_core_pubsub::subscription::{
    DeadLetterPolicy, DeliveryTimes, OrderedPullBatching, PushConfig, SubscriptionConfig,
};
use fireemu_core_pubsub::{Filter, PubSubState, PubsubMessage, Snapshot, SubscriptionName, TopicName};
use fireemu_core_types::resources::RootBudget;
use fireemu_core_types::time::{LogicalDuration, LogicalInstant};

use super::registry::{plain, result_line};
use super::{attrs_field, hex, Rng, Session};

const SEQUENCES: usize = 1200;
const OPS_PER_SEQUENCE: usize = 220;
/// Sequences that publish messages of several megabytes, to reach the snapshot budget.
const BIG_SEQUENCES: usize = 12;

const T1: &str = "projects/p/topics/top-1";
const T2: &str = "projects/p/topics/top-2";
const DEAD: &str = "projects/p/topics/dead-end";
const TOPICS: &[&str] = &[T1, T1, T2, DEAD];
/// Subscriptions and the topic each is created on.
const SUBS: &[(&str, &str)] = &[
    ("projects/p/subscriptions/sub-a", T1),
    ("projects/p/subscriptions/sub-b", T1),
    ("projects/p/subscriptions/sub-c", T2),
    ("projects/q/subscriptions/sub-x", T1),
];
/// Names a snapshot can have (`snapshot-1` is the first generated one).
const SNAPSHOTS: &[&str] = &[
    "projects/p/snapshots/snap-0",
    "projects/p/snapshots/snap-1",
    "projects/p/snapshots/snap-2",
    "projects/q/snapshots/snap-0",
    "projects/p/snapshots/snapshot-1",
];
/// Names that are refused, or name another kind of resource.
const BAD_SNAPSHOTS: &[&str] = &[
    "projects/p/snapshots/goog-x",
    "projects/p/snapshots/sn\u{0}ap",
    "projects/p/snapshots/sn\nap",
    "projects/p/snapshots/",
    "projects/p/subscriptions/sub-a",
];
const CHOSEN_IDS: &[&str] = &["id-1", "id-2", "id-3"];
const STEPS: &[i64] = &[
    0,
    0,
    1,
    1_000_000_000,
    10_000_000_000,
    11_000_000_000,
    600_000_000_000,
    3_600_000_000_000,
    86_400_000_000_000,
    604_800_000_000_000,
];
const MAXES: &[usize] = &[1, 2, 10];

struct Model {
    state: PubSubState,
    logical: i64,
    ahead: i64,
    leases: Vec<(&'static str, String)>,
    /// Publish times seen, for seek targets.
    published: Vec<i64>,
    held: Vec<DeadLetterForward>,
    big: bool,
    seeks: usize,
    snapshot_seeks: usize,
    budget_refusals: usize,
}

impl Model {
    fn times(&self) -> DeliveryTimes {
        DeliveryTimes::new(
            LogicalInstant::from_nanos(i128::from(self.logical)),
            LogicalInstant::from_nanos(i128::from(self.logical + self.ahead)),
        )
    }

    fn times_field(&self) -> String {
        format!("{}\t{}", self.logical, self.logical + self.ahead)
    }

    fn now(&self) -> LogicalInstant {
        LogicalInstant::from_nanos(i128::from(self.logical))
    }
}

fn topic(name: &str) -> TopicName {
    TopicName::parse(name).unwrap()
}

fn show_snapshot(s: Snapshot) -> String {
    format!(
        "OK\t{}\t{}\t{}\t{}\t{}",
        hex(s.name.as_bytes()),
        hex(s.topic.to_full().as_bytes()),
        s.created_at.as_nanos(),
        s.expire_at.as_nanos(),
        attrs_field(&s.labels)
    )
}

fn random_labels(rng: &mut Rng) -> BTreeMap<String, String> {
    (0..rng.below(3))
        .map(|_| {
            let key = (*rng.pick(&["env", "team", "k"])).to_owned();
            let value = if rng.below(20) == 0 { "v".repeat(2000) } else { (*rng.pick(&["", "a", "prod"])).to_owned() };
            (key, value)
        })
        .collect()
}

fn create_sub(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let (name, on) = *rng.pick(SUBS);
    let ordering = rng.below(4) == 0;
    let retention = rng.below(4) == 0;
    let filter = if rng.below(4) == 0 { "attributes.kind = \"keep\"" } else { "" };
    let dead = rng.below(4) == 0;
    let push = if rng.below(8) == 0 { "https://example.com/push" } else { "" };
    let config = SubscriptionConfig {
        name: SubscriptionName::parse(name).unwrap(),
        topic: topic(on),
        ack_deadline_seconds: 10,
        labels: BTreeMap::new(),
        expiration_policy: None,
        retain_acked_messages: false,
        message_retention_duration: retention.then(|| LogicalDuration::from_seconds(600)),
        enable_message_ordering: ordering,
        filter: Filter::parse(filter).unwrap(),
        dead_letter_policy: dead.then(|| DeadLetterPolicy { dead_letter_topic: topic(DEAD), max_delivery_attempts: 5 }),
        retry_policy: None,
        push_config: PushConfig { push_endpoint: push.to_owned(), ..PushConfig::default() },
    };
    let field = format!(
        "10,0,{},{},{},{},-,{},-",
        if retention { "600" } else { "-" },
        u8::from(ordering),
        hex(filter.as_bytes()),
        if dead { format!("{}:5", hex(DEAD.as_bytes())) } else { "-".to_owned() },
        hex(push.as_bytes())
    );
    let request = format!("REG\tS+\t{}\t{}\t{field}", hex(name.as_bytes()), hex(on.as_bytes()));
    ("snapshot subscription create", request, plain(m.state.create_subscription(config)))
}

fn random_message(rng: &mut Rng) -> PubsubMessage {
    let attributes: BTreeMap<String, String> = match rng.below(4) {
        0 => [("kind".to_owned(), "keep".to_owned())].into(),
        1 => [("kind".to_owned(), "drop".to_owned())].into(),
        _ => BTreeMap::new(),
    };
    let ordering_key = if rng.below(3) == 0 { "k1".to_owned() } else { String::new() };
    // The reference charges capacities; a decoder hands over exact ones, and so does this.
    let mut data = format!("d{}", rng.below(1000)).into_bytes();
    data.shrink_to_fit();
    PubsubMessage { data, attributes, ordering_key }
}

fn publish(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let t = if rng.below(4) == 0 { T2 } else { T1 };
    let count = 1 + rng.below(3);
    let messages: Vec<PubsubMessage> = (0..count).map(|_| random_message(rng)).collect();
    let field = messages
        .iter()
        .map(|msg| format!("{}|{}|{}", hex(&msg.data), attrs_field(&msg.attributes), hex(msg.ordering_key.as_bytes())))
        .collect::<Vec<_>>()
        .join(";");
    let now = m.now();
    // Chosen ids repeat across publications, so one id can name several records.
    let chosen = rng.below(6) == 0;
    let (ids_field, result) = if chosen {
        let mut pool: Vec<&str> = CHOSEN_IDS.to_vec();
        let ids: Vec<String> = (0..count).map(|_| pool.remove(rng.below(pool.len())).to_owned()).collect();
        let field = ids.iter().map(|id| hex(id.as_bytes())).collect::<Vec<_>>().join(",");
        let paired = messages.into_iter().zip(ids).collect();
        let result = m
            .state
            .publish_with_message_ids(&topic(t), paired, now)
            .map(|published| published.iter().map(|p| p.message_id.clone()).collect::<Vec<_>>());
        (field, result)
    } else {
        ("-".to_owned(), m.state.publish(&topic(t), messages, now))
    };
    if result.is_ok() {
        m.published.push(m.logical);
    }
    m.budget_refusals += usize::from(result.as_ref().is_err_and(|e| e.message().starts_with("snapshots retain")));
    let expected = result_line(result, |ids| {
        format!("OK\t{}", ids.iter().map(|id| hex(id.as_bytes())).collect::<Vec<_>>().join(","))
    });
    ("snapshot publish", format!("DLV\tPUB\t{}\t{}\t{field}\t{ids_field}", hex(t.as_bytes()), m.logical), expected)
}

fn publish_big(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let count = 1 + rng.below(4);
    let size = *rng.pick(&[3_000_000usize, 6_000_000, 9_500_000]);
    let messages: Vec<PubsubMessage> = (0..count)
        .map(|k| PubsubMessage { data: vec![b'a' + k as u8; size], ..PubsubMessage::default() })
        .collect();
    let now = m.now();
    let result = m.state.publish(&topic(T1), messages, now);
    if result.is_ok() {
        m.published.push(m.logical);
    }
    m.budget_refusals += usize::from(result.as_ref().is_err_and(|e| e.message().starts_with("snapshots retain")));
    let expected = result_line(result, |ids| {
        format!("OK\t{}\t{}", hex(ids[0].as_bytes()), hex(ids[ids.len() - 1].as_bytes()))
    });
    ("snapshot big publish", format!("SNP\tBIG\t{}\t{}\t{count}\t{size}", hex(T1.as_bytes()), m.logical), expected)
}

/// The dead-letter oracle's pull: reservations are committed at once, and each is remembered.
fn pull(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let name: &'static str = rng.pick(SUBS).0;
    let max = *rng.pick(MAXES);
    let separate = rng.below(4) == 0;
    let batching = if separate { OrderedPullBatching::SeparateUnkeyed } else { OrderedPullBatching::Mixed };
    let times = m.times();
    let result = m.state.pull_with_dead_letters_batching(&SubscriptionName::parse(name).unwrap(), max, times, batching);
    let expected = match result {
        Err(e) => result_line::<()>(Err(e), |()| String::new()),
        Ok(outcome) => {
            let received: Vec<String> = outcome
                .received
                .iter()
                .map(|r| {
                    m.leases.push((name, r.ack_id.clone()));
                    format!(
                        "{}:{}:{}:{}:{}:{}",
                        hex(r.ack_id.as_bytes()),
                        hex(r.message.message_id.as_bytes()),
                        r.delivery_attempt,
                        hex(&r.message.message.data),
                        r.message.publish_time.as_nanos(),
                        attrs_field(&r.message.message.attributes)
                    )
                })
                .collect();
            let mut forwarded = 0;
            let mut reserved = Vec::new();
            for forward in outcome.dead_lettered {
                reserved.push(hex(forward.message.message_id.as_bytes()));
                m.held.push(forward.clone());
                if let Ok(prepared) = m.state.prepare_dead_letter_publication(&forward, times.logical) {
                    if m.state.commit_prepared(prepared, times.logical).is_ok() {
                        let _ = m.state.complete_dead_letter(&forward.source_subscription, &forward.message.message_id);
                        forwarded += 1;
                    }
                }
            }
            format!(
                "OK\t{}\t{}\t{forwarded}",
                if received.is_empty() { "-".to_owned() } else { received.join(";") },
                if reserved.is_empty() { "-".to_owned() } else { reserved.join(",") }
            )
        }
    };
    let request = format!("DLT\tPULL\t{}\t{max}\t{}\t{}", hex(name.as_bytes()), m.times_field(), u8::from(separate));
    ("snapshot pull", request, expected)
}

fn ack_ids(m: &Model, rng: &mut Rng, name: &str) -> Vec<String> {
    let own: Vec<&String> = m.leases.iter().filter(|(s, _)| *s == name).map(|(_, id)| id).collect();
    if own.is_empty() {
        return Vec::new();
    }
    let recent = own.len().min(6);
    (0..1 + rng.below(3)).map(|_| own[own.len() - 1 - rng.below(recent)].clone()).collect()
}

fn id_list(ids: &[String]) -> String {
    if ids.is_empty() { "-".to_owned() } else { ids.iter().map(|id| hex(id.as_bytes())).collect::<Vec<_>>().join(",") }
}

fn snapshot_name(rng: &mut Rng) -> String {
    match rng.below(30) {
        0 => format!("projects/p/snapshots/n{}", "a".repeat(254 + rng.below(2))),
        1..=4 => (*rng.pick(BAD_SNAPSHOTS)).to_owned(),
        _ => (*rng.pick(SNAPSHOTS)).to_owned(),
    }
}

fn sub_name(rng: &mut Rng) -> &'static str {
    match rng.below(20) {
        0 => "projects/p/subscriptions/none",
        1 => "projects/p/subscriptions/sub\u{1}",
        _ => rng.pick(SUBS).0,
    }
}

fn create_snapshot(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let requested = if rng.below(5) == 0 { String::new() } else { snapshot_name(rng) };
    let sub = sub_name(rng);
    let labels = random_labels(rng);
    let now = m.now();
    let result = SubscriptionName::parse(sub)
        .and_then(|s| m.state.create_snapshot(&requested, &s, labels.clone(), now));
    m.budget_refusals += usize::from(result.as_ref().is_err_and(|e| e.message().starts_with("snapshots retain")));
    let request = format!(
        "SNP\tC\t{}\t{}\t{}\t{}",
        hex(requested.as_bytes()),
        hex(sub.as_bytes()),
        attrs_field(&labels),
        m.logical
    );
    ("snapshot create", request, result_line(result, show_snapshot))
}

fn seek(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let sub = sub_name(rng);
    let times = m.times();
    if rng.below(2) == 0 {
        let time = match (rng.below(6), m.published.is_empty()) {
            (0, _) | (_, true) => 0,
            (1, _) => m.logical,
            (2, false) => m.published[m.published.len() - 1 - rng.below(m.published.len().min(5))] + 1,
            _ => m.published[m.published.len() - 1 - rng.below(m.published.len().min(5))],
        };
        let result = SubscriptionName::parse(sub)
            .and_then(|s| m.state.seek_to_time(&s, LogicalInstant::from_nanos(i128::from(time)), times));
        m.seeks += usize::from(result.is_ok());
        let request = format!("SNP\tT\t{}\t{time}\t{}", hex(sub.as_bytes()), m.times_field());
        ("snapshot seek to time", request, plain(result))
    } else {
        let snapshot = snapshot_name(rng);
        let result = SubscriptionName::parse(sub).and_then(|s| m.state.seek_to_snapshot(&s, &snapshot, times));
        m.snapshot_seeks += usize::from(result.is_ok());
        let request = format!("SNP\tS\t{}\t{}\t{}", hex(sub.as_bytes()), hex(snapshot.as_bytes()), m.times_field());
        ("snapshot seek to snapshot", request, plain(result))
    }
}

/// `resources`: the retained snapshot bytes, the unacknowledged and snapshot roots, the reclaimable bytes.
fn state_view(m: &Model) -> (&'static str, String, String) {
    let r = m.state.resources(&|_| true, true, RootBudget { max_roots: usize::MAX });
    let gauge = |id: &str| r.gauges.iter().find(|g| g.id == id).unwrap().clone();
    let roots = |kind: &str| {
        let items: Vec<String> = r
            .roots
            .roots
            .iter()
            .filter(|root| root.kind == kind)
            .map(|root| format!("{}:{}:{}", hex(root.id.as_bytes()), root.count, root.bytes))
            .collect();
        if items.is_empty() { "-".to_owned() } else { items.join(",") }
    };
    let expected = format!(
        "OK\t{}\t{}\t{}\t{}",
        gauge("snapshots.retained_bytes").current,
        roots("unacked"),
        roots("snapshot"),
        gauge("retained.bytes").reclaimable
    );
    ("snapshot state", format!("SNP\tSTATE\t{},{}", hex(b"p"), hex(b"q")), expected)
}

fn step(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    if rng.below(3) == 0 {
        // Hours, days and weeks (which expire snapshots and age messages past a snapshot's lifetime) are rare, so
        // snapshots live long enough to be sought.
        m.logical += if rng.below(25) == 0 { *rng.pick(&STEPS[6..]) } else { *rng.pick(&STEPS[..6]) };
        if rng.below(5) == 0 {
            m.ahead += *rng.pick(&STEPS[..6]);
        }
    }
    match rng.below(100) {
        0..=3 => create_sub(m, rng),
        4 => {
            let name = rng.pick(SUBS).0;
            let result = m.state.delete_subscription(&SubscriptionName::parse(name).unwrap());
            ("snapshot subscription delete", format!("REG\tS-\t{}", hex(name.as_bytes())), plain(result))
        }
        5..=6 if rng.below(3) == 0 => {
            let t = *rng.pick(TOPICS);
            ("snapshot topic delete", format!("REG\tT-\t{}", hex(t.as_bytes())), plain(m.state.delete_topic(&topic(t))))
        }
        8..=10 => {
            let t = *rng.pick(TOPICS);
            let result = m.state.create_topic(topic(t), BTreeMap::new());
            ("snapshot topic create", format!("REG\tT+\t{}", hex(t.as_bytes())), plain(result))
        }
        11..=22 => publish(m, rng),
        23..=30 if m.big => publish_big(m, rng),
        23..=34 => pull(m, rng),
        35..=39 => {
            let name = rng.pick(SUBS).0;
            let ids = ack_ids(m, rng, name);
            let result = m.state.acknowledge(&SubscriptionName::parse(name).unwrap(), &ids);
            let expected = result_line(result, |n| format!("OK\t{n}"));
            ("snapshot acknowledge", format!("DLV\tACK\t{}\t{}", hex(name.as_bytes()), id_list(&ids)), expected)
        }
        40..=43 => {
            let name = rng.pick(SUBS).0;
            let ids = ack_ids(m, rng, name);
            let result = m.state.modify_ack_deadline(&SubscriptionName::parse(name).unwrap(), &ids, 0, m.times());
            let request = format!("DLV\tMOD\t{}\t{}\t0\t{}", hex(name.as_bytes()), id_list(&ids), m.times_field());
            ("snapshot nack", request, plain(result))
        }
        44..=45 => {
            m.state.expire_all(m.times());
            ("snapshot expire all", format!("DLV\tEXPALL\t{}", m.times_field()), "OK".to_owned())
        }
        46..=55 => create_snapshot(m, rng),
        56..=58 => {
            let name = snapshot_name(rng);
            let now = m.now();
            let result = m.state.get_snapshot(&name, now);
            ("snapshot get", format!("SNP\tG\t{}\t{}", hex(name.as_bytes()), m.logical), result_line(result, show_snapshot))
        }
        59..=61 => {
            let name = snapshot_name(rng);
            let labels = random_labels(rng);
            let now = m.now();
            let result = m.state.update_snapshot(&name, labels.clone(), now);
            m.budget_refusals += usize::from(result.as_ref().is_err_and(|e| e.message().starts_with("snapshots retain")));
            let request = format!("SNP\tU\t{}\t{}\t{}", hex(name.as_bytes()), attrs_field(&labels), m.logical);
            ("snapshot update", request, result_line(result, show_snapshot))
        }
        62..=64 => {
            let name = snapshot_name(rng);
            let now = m.now();
            let result = m.state.delete_snapshot(&name, now);
            ("snapshot delete", format!("SNP\tD\t{}\t{}", hex(name.as_bytes()), m.logical), plain(result))
        }
        65..=66 => {
            let project = *rng.pick(&["p", "q"]);
            let now = m.now();
            let names: Vec<String> =
                m.state.list_snapshots(project, now).into_iter().map(|s| hex(s.name.as_bytes())).collect();
            let expected = format!("OK\t{}", if names.is_empty() { "-".to_owned() } else { names.join(",") });
            ("snapshot list", format!("SNP\tL\t{}\t{}", hex(project.as_bytes()), m.logical), expected)
        }
        67..=79 => seek(m, rng),
        80..=82 if !m.held.is_empty() => {
            // A late commit of a transfer an earlier pull handed out, possibly superseded by a seek.
            let k = m.held.len() - 1 - rng.below(m.held.len().min(4));
            let forward = m.held[k].clone();
            let now = m.now();
            let prepared = m.state.prepare_dead_letter_publication(&forward, now);
            let expected = result_line(prepared.and_then(|p| m.state.commit_prepared(p, now)), |_| {
                let _ = m.state.complete_dead_letter(&forward.source_subscription, &forward.message.message_id);
                "OK".to_owned()
            });
            ("snapshot late commit", format!("DLT\tHELD\t{k}\t{}", m.logical), expected)
        }
        83..=84 => {
            let items: Vec<String> = m
                .state
                .pending_dead_letters()
                .iter()
                .map(|f| {
                    format!(
                        "{}:{}:{}",
                        hex(f.source_subscription.to_full().as_bytes()),
                        hex(f.dead_letter_topic.to_full().as_bytes()),
                        hex(f.message.message_id.as_bytes())
                    )
                })
                .collect();
            let expected = format!(
                "OK\t{}\t{}",
                u8::from(m.state.has_pending_dead_letters()),
                if items.is_empty() { "-".to_owned() } else { items.join(",") }
            );
            ("snapshot pending transfers", "DLT\tPEND".to_owned(), expected)
        }
        _ => state_view(m),
    }
}

/// Queues the sequences; returns how many there are.
pub(super) fn snapshot_cases(rng: &mut Rng, s: &mut Session) -> usize {
    let (mut seeks, mut snapshot_seeks, mut refusals) = (0, 0, 0);
    for sequence in 0..SEQUENCES + BIG_SEQUENCES {
        let seed = rng.next();
        let mut m = Model {
            state: PubSubState::new(seed),
            logical: 1_700_000_000_000_000_000,
            ahead: 0,
            leases: Vec::new(),
            published: Vec::new(),
            held: Vec::new(),
            big: sequence >= SEQUENCES,
            seeks: 0,
            snapshot_seeks: 0,
            budget_refusals: 0,
        };
        s.push("snapshot reset", "REG\tNEW".to_owned(), "OK".to_owned());
        s.push("snapshot reset", format!("DLV\tSEED\t{seed}"), "OK".to_owned());
        s.push("snapshot reset", "DLT\tCLEAR".to_owned(), "OK".to_owned());
        for t in [T1, T2, DEAD] {
            m.state.create_topic(topic(t), BTreeMap::new()).unwrap();
            s.push("snapshot topic create", format!("REG\tT+\t{}", hex(t.as_bytes())), "OK".to_owned());
        }
        for _ in 0..6 {
            let (label, request, expected) = create_sub(&mut m, rng);
            s.push(label, request, expected);
        }
        let ops = if m.big { 120 } else { OPS_PER_SEQUENCE };
        for _ in 0..ops {
            let (label, request, expected) = step(&mut m, rng);
            s.push(label, request, expected);
            if rng.below(4) == 0 {
                let (label, request, expected) = state_view(&m);
                s.push(label, request, expected);
            }
        }
        seeks += m.seeks;
        snapshot_seeks += m.snapshot_seeks;
        refusals += m.budget_refusals;
    }
    println!(
        "[diff-oracle] Pub/Sub snapshot sequences: {seeks} seeks to a time and {snapshot_seeks} seeks to a snapshot succeeded, {refusals} operations were refused by the snapshot budget."
    );
    SEQUENCES + BIG_SEQUENCES
}
