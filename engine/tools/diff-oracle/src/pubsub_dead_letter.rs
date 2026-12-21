//! Pub/Sub PS-5: dead-letter forwarding and its authority against `fireemu_core_pubsub::PubSubState`.
//! Random sequences interleave publications, pulls that reserve and forward exhausted messages,
//! acknowledgements and nacks, lease expiry, grants appearing and disappearing on the source
//! subscription and on dead-letter topics of the same and of another project, project numbers,
//! enforcement switches, destination deletion and re-creation, dead-letter policy changes, retries
//! of pending transfers, and late commits or releases of transfers a pull handed out earlier
//! (`femu_cli diff-pubsub`, native/pubsub/femu_ps_dead_letter_diff.c describes the commands).

use std::collections::BTreeMap;

use fireemu_core_pubsub::state::DeadLetterForward;
use fireemu_core_pubsub::subscription::{
    DeadLetterPolicy, DeliveryTimes, OrderedPullBatching, PushConfig, RetryPolicy,
    SubscriptionConfig, SubscriptionUpdate,
};
use fireemu_core_pubsub::{
    Filter, PolicyBinding, PubSubState, PubsubMessage, SubscriptionName, TopicName,
};
use fireemu_core_types::time::LogicalInstant;

use super::registry::{duration, plain, result_line, show_policy};
use super::{attrs_field, hex, Rng, Session};

const SEQUENCES: usize = 1500;
const OPS_PER_SEQUENCE: usize = 260;

const SOURCE_TOPIC: &str = "projects/p-one/topics/src";
const DEAD_TOPICS: &[&str] = &[
    "projects/p-one/topics/dead",
    "projects/p-one/topics/dead",
    "projects/q-two/topics/dead",
    "projects/p-one/topics/gone",
];
const SOURCES: &[&str] = &["projects/p-one/subscriptions/src-0", "projects/p-one/subscriptions/src-1"];
const SINKS: &[(&str, &str)] = &[
    ("projects/p-one/subscriptions/sink-0", "projects/p-one/topics/dead"),
    ("projects/q-two/subscriptions/sink-1", "projects/q-two/topics/dead"),
];
const MEMBERS: &[&str] = &[
    "serviceAccount:service-123456789@gcp-sa-pubsub.iam.gserviceaccount.com",
    "serviceAccount:service-123456789@gcp-sa-pubsub.iam.gserviceaccount.com",
    "serviceAccount:service-987654321@gcp-sa-pubsub.iam.gserviceaccount.com",
    "user:someone@example.com",
];
const ROLES: &[&str] = &["roles/pubsub.subscriber", "roles/pubsub.publisher", "roles/owner"];
const NUMBERS: &[&[(&str, &str)]] = &[
    &[("p-one", "123456789")],
    &[("p-one", "123456789")],
    &[("p-one", "987654321")],
    &[("q-two", "123456789")],
    &[("p-one", "0123")],
    &[("p-one", "123456789"), ("q-two", "555")],
    &[("p-one", "1"), ("p-one", "123456789")],
    &[],
];
const RETRIES: &[&str] = &["-", "-", "0:0", "10:60", "1:4"];
const STEPS: &[i64] = &[0, 0, 1, 1_000_000_000, 9_999_999_999, 10_000_000_000, 11_000_000_000, 60_000_000_000];
const MAXES: &[usize] = &[1, 1, 2, 10];

struct Model {
    state: PubSubState,
    logical: i64,
    ahead: i64,
    leases: Vec<(&'static str, String)>,
    /// Every transfer a pull handed out, in order (the C side keeps the same list).
    held: Vec<DeadLetterForward>,
    /// Pulls that reserved a transfer, transfers that reached a destination, copies seen with strict source attributes.
    reserved: usize,
    forwarded: usize,
    strict_copies: usize,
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

fn sub(name: &str) -> SubscriptionName {
    SubscriptionName::parse(name).unwrap()
}

fn topic(name: &str) -> TopicName {
    TopicName::parse(name).unwrap()
}

fn dead_field(policy: &Option<(&'static str, u32)>) -> String {
    policy.map_or("-".to_owned(), |(t, attempts)| format!("{}:{attempts}", hex(t.as_bytes())))
}

fn create_source(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let name = *rng.pick(SOURCES);
    let ordering = rng.below(2) == 0;
    let dead = (rng.below(6) != 0).then(|| (*rng.pick(DEAD_TOPICS), *rng.pick(&[5u32, 5, 6])));
    let retry = *rng.pick(RETRIES);
    let config = SubscriptionConfig {
        name: sub(name),
        topic: topic(SOURCE_TOPIC),
        ack_deadline_seconds: 10,
        labels: BTreeMap::new(),
        expiration_policy: None,
        retain_acked_messages: false,
        message_retention_duration: None,
        enable_message_ordering: ordering,
        filter: Filter::parse("").unwrap(),
        dead_letter_policy: dead.map(|(t, attempts)| DeadLetterPolicy {
            dead_letter_topic: topic(t),
            max_delivery_attempts: attempts,
        }),
        retry_policy: retry.split_once(':').map(|(min, max)| RetryPolicy {
            minimum_backoff: duration(min),
            maximum_backoff: duration(max),
        }),
        push_config: PushConfig::default(),
    };
    let field = format!("10,0,-,{},,{},{retry},,-", u8::from(ordering), dead_field(&dead));
    let request =
        format!("REG\tS+\t{}\t{}\t{field}", hex(name.as_bytes()), hex(SOURCE_TOPIC.as_bytes()));
    ("dead-letter source create", request, plain(m.state.create_subscription(config)))
}

fn create_sink(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let (name, on) = *rng.pick(SINKS);
    let config = SubscriptionConfig {
        name: sub(name),
        topic: topic(on),
        ack_deadline_seconds: 10,
        labels: BTreeMap::new(),
        expiration_policy: None,
        retain_acked_messages: false,
        message_retention_duration: None,
        enable_message_ordering: false,
        filter: Filter::parse("").unwrap(),
        dead_letter_policy: None,
        retry_policy: None,
        push_config: PushConfig::default(),
    };
    let request = format!("REG\tS+\t{}\t{}\t10,0,-,0,,-,-,,-", hex(name.as_bytes()), hex(on.as_bytes()));
    ("dead-letter sink create", request, plain(m.state.create_subscription(config)))
}

fn publish(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let count = 1 + rng.below(3);
    let messages: Vec<PubsubMessage> = (0..count)
        .map(|_| {
            let attributes: BTreeMap<String, String> = match rng.below(8) {
                0 => [("a".to_owned(), "b".to_owned())].into(),
                1 => [("CloudPubSubDeadLetterSourceDeliveryCount".to_owned(), "x".to_owned())].into(),
                2 => [("zz".to_owned(), "1".to_owned()), ("CloudPubSubDeadLetterSourceSubscription".to_owned(), "y".to_owned())].into(),
                _ => BTreeMap::new(),
            };
            let ordering_key = match rng.below(4) {
                0 => "k1".to_owned(),
                1 => "k2".to_owned(),
                _ => String::new(),
            };
            PubsubMessage { data: format!("d{}", rng.below(1000)).into_bytes(), attributes, ordering_key }
        })
        .collect();
    let field = messages
        .iter()
        .map(|msg| format!("{}|{}|{}", hex(&msg.data), attrs_field(&msg.attributes), hex(msg.ordering_key.as_bytes())))
        .collect::<Vec<_>>()
        .join(";");
    let now = m.now();
    let expected = result_line(m.state.publish(&topic(SOURCE_TOPIC), messages, now), |ids| {
        format!("OK\t{}", ids.iter().map(|id| hex(id.as_bytes())).collect::<Vec<_>>().join(","))
    });
    ("dead-letter publish", format!("DLV\tPUB\t{}\t{}\t{field}\t-", hex(SOURCE_TOPIC.as_bytes()), m.logical), expected)
}

/// `pull` (state.rs:2428) on a source or a sink: the received messages with their attributes, the
/// transfers the pull reserved, and how many of them reached their destination.
fn pull(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let name: &'static str = if rng.below(3) == 0 { rng.pick(SINKS).0 } else { *rng.pick(SOURCES) };
    let max = *rng.pick(MAXES);
    let separate = rng.below(4) == 0;
    let batching =
        if separate { OrderedPullBatching::SeparateUnkeyed } else { OrderedPullBatching::Mixed };
    let times = m.times();
    let result = m.state.pull_with_dead_letters_batching(&sub(name), max, times, batching);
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
            m.strict_copies += outcome
                .received
                .iter()
                .filter(|r| r.message.message.attributes.contains_key("CloudPubSubDeadLetterSourceTopicPublishTime"))
                .count();
            m.reserved += usize::from(!outcome.dead_lettered.is_empty());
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
            m.forwarded += forwarded;
            format!(
                "OK\t{}\t{}\t{forwarded}",
                if received.is_empty() { "-".to_owned() } else { received.join(";") },
                if reserved.is_empty() { "-".to_owned() } else { reserved.join(",") }
            )
        }
    };
    let request = format!(
        "DLT\tPULL\t{}\t{max}\t{}\t{}",
        hex(name.as_bytes()),
        m.times_field(),
        u8::from(separate)
    );
    ("dead-letter pull", request, expected)
}

/// The adapter's `commit_dead_letter` (lib.rs:1135) on one transfer.
fn commit(m: &mut Model, forward: &DeadLetterForward, now: LogicalInstant) -> String {
    let prepared = m.state.prepare_dead_letter_publication(forward, now);
    result_line(prepared.and_then(|p| m.state.commit_prepared(p, now)), |_| {
        let _ = m.state.complete_dead_letter(&forward.source_subscription, &forward.message.message_id);
        "OK".to_owned()
    })
}

fn ack_ids(m: &Model, rng: &mut Rng, name: &str) -> Vec<String> {
    let own: Vec<&String> = m.leases.iter().filter(|(s, _)| *s == name).map(|(_, id)| id).collect();
    if own.is_empty() {
        return Vec::new();
    }
    let recent = own.len().min(4);
    (0..1 + rng.below(2)).map(|_| own[own.len() - 1 - rng.below(recent)].clone()).collect()
}

fn id_list(ids: &[String]) -> String {
    if ids.is_empty() { "-".to_owned() } else { ids.iter().map(|id| hex(id.as_bytes())).collect::<Vec<_>>().join(",") }
}

/// The grant the service agent of p-one needs on `resource` (subscriber on a subscription, publisher on a topic).
fn agent_grant(resource: &str) -> PolicyBinding {
    let role = if resource.contains("/subscriptions/") { ROLES[0] } else { ROLES[1] };
    PolicyBinding { role: role.to_owned(), members: vec![MEMBERS[0].to_owned()] }
}

fn write_grant(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let resource = match rng.below(5) {
        0 | 1 => (*rng.pick(SOURCES)).to_owned(),
        2 | 3 => (*rng.pick(DEAD_TOPICS)).to_owned(),
        _ => SINKS[0].0.to_owned(),
    };
    // Half the time the agent's own grant (so that transfers keep flowing), else a random policy, often without it.
    let bindings: Vec<PolicyBinding> = if rng.below(2) == 0 {
        vec![agent_grant(&resource)]
    } else {
        (0..rng.below(3))
            .map(|_| PolicyBinding {
                role: (*rng.pick(ROLES)).to_owned(),
                members: vec![(*rng.pick(MEMBERS)).to_owned()],
            })
            .collect()
    };
    set_policy(m, resource, bindings)
}

fn set_policy(m: &mut Model, resource: String, bindings: Vec<PolicyBinding>) -> (&'static str, String, String) {
    let etag = m.state.get_resource_policy(&resource).map(|p| p.etag).unwrap_or_else(|_| "AAAA".to_owned());
    let field = bindings
        .iter()
        .map(|b| format!("{}={}", hex(b.role.as_bytes()), b.members.iter().map(|x| hex(x.as_bytes())).collect::<Vec<_>>().join("+")))
        .collect::<Vec<_>>()
        .join(";");
    let request = format!("REG\tPS\t{}\t{}\t3\t{field}", hex(resource.as_bytes()), hex(etag.as_bytes()));
    let result = m.state.set_resource_policy(&resource, &etag, Some(3), bindings);
    ("dead-letter grant", request, result_line(result, show_policy))
}

fn step(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    if rng.below(3) == 0 {
        m.logical += *rng.pick(STEPS);
        if rng.below(5) == 0 {
            m.ahead += *rng.pick(STEPS);
        }
    }
    match rng.below(100) {
        0..=3 => create_source(m, rng),
        4..=6 => create_sink(m, rng),
        7..=8 => {
            let name = if rng.below(2) == 0 { *rng.pick(SOURCES) } else { rng.pick(SINKS).0 };
            ("dead-letter subscription delete", format!("REG\tS-\t{}", hex(name.as_bytes())), plain(m.state.delete_subscription(&sub(name))))
        }
        9..=10 => {
            let t = *rng.pick(DEAD_TOPICS);
            ("dead-letter topic delete", format!("REG\tT-\t{}", hex(t.as_bytes())), plain(m.state.delete_topic(&topic(t))))
        }
        11..=13 => {
            let t = *rng.pick(DEAD_TOPICS);
            let result = m.state.create_topic(topic(t), BTreeMap::new());
            ("dead-letter topic create", format!("REG\tT+\t{}", hex(t.as_bytes())), plain(result))
        }
        14..=15 => {
            let name = *rng.pick(SOURCES);
            let dead = (rng.below(4) != 0).then(|| (*rng.pick(DEAD_TOPICS), *rng.pick(&[5u32, 6])));
            let update = SubscriptionUpdate {
                ack_deadline_seconds: None,
                labels: None,
                retain_acked_messages: None,
                message_retention_duration: None,
                expiration_policy: None,
                retry_policy: None,
                dead_letter_policy: Some(dead.map(|(t, attempts)| DeadLetterPolicy {
                    dead_letter_topic: topic(t),
                    max_delivery_attempts: attempts,
                })),
                push_config: None,
            };
            let result = m.state.update_subscription_configuration(&sub(name), update, false);
            let request = format!("REG\tSU\t{}\t0\t_,_,_,_,_,{},_,_,_", hex(name.as_bytes()), dead_field(&dead));
            ("dead-letter policy update", request, plain(result))
        }
        16..=22 => publish(m, rng),
        23..=50 => pull(m, rng),
        51..=54 => {
            let name = if rng.below(4) == 0 { rng.pick(SINKS).0 } else { *rng.pick(SOURCES) };
            let ids = ack_ids(m, rng, name);
            let expected = result_line(m.state.acknowledge(&sub(name), &ids), |n| format!("OK\t{n}"));
            ("dead-letter acknowledge", format!("DLV\tACK\t{}\t{}", hex(name.as_bytes()), id_list(&ids)), expected)
        }
        55..=68 => {
            let name = *rng.pick(SOURCES);
            let ids = ack_ids(m, rng, name);
            let result = m.state.modify_ack_deadline(&sub(name), &ids, 0, m.times());
            let request = format!("DLV\tMOD\t{}\t{}\t0\t{}", hex(name.as_bytes()), id_list(&ids), m.times_field());
            ("dead-letter nack", request, plain(result))
        }
        69..=71 => {
            m.state.expire_all(m.times());
            ("dead-letter expire all", format!("DLV\tEXPALL\t{}", m.times_field()), "OK".to_owned())
        }
        72..=79 => write_grant(m, rng),
        80..=81 => {
            let numbers = *rng.pick(NUMBERS);
            let map: BTreeMap<String, String> = numbers.iter().map(|(p, n)| ((*p).to_owned(), (*n).to_owned())).collect();
            let field = if numbers.is_empty() {
                "-".to_owned()
            } else {
                numbers.iter().map(|(p, n)| format!("{}={}", hex(p.as_bytes()), hex(n.as_bytes()))).collect::<Vec<_>>().join(",")
            };
            ("dead-letter project numbers", format!("DLT\tNUM\t{field}"), plain(m.state.set_project_numbers(map)))
        }
        82 => {
            let enforce = rng.below(4) != 0;
            m.state.set_dead_letter_iam_enforcement(enforce);
            ("dead-letter enforcement", format!("DLT\tIAM\t{}", u8::from(enforce)), "OK".to_owned())
        }
        83 => {
            let required = rng.below(3) != 0;
            m.state.set_dead_letter_grants_required(required);
            ("dead-letter grants required", format!("DLT\tGRANTS\t{}", u8::from(required)), "OK".to_owned())
        }
        84..=86 => {
            let source = *rng.pick(SOURCES);
            let dest = *rng.pick(DEAD_TOPICS);
            let ok = m.state.dead_letter_authorized(&sub(source), &topic(dest));
            ("dead-letter authorized", format!("DLT\tAUTH\t{}\t{}", hex(source.as_bytes()), hex(dest.as_bytes())), format!("OK\t{}", u8::from(ok)))
        }
        87..=89 => {
            let pending = m.state.pending_dead_letters();
            let items: Vec<String> = pending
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
            ("dead-letter pending", "DLT\tPEND".to_owned(), expected)
        }
        90..=93 => {
            // `retry_pending_dead_letters` (lib.rs:1189).
            let now = m.now();
            let mut forwarded = 0;
            for forward in m.state.pending_dead_letters() {
                if commit(m, &forward, now) == "OK" {
                    forwarded += 1;
                }
            }
            ("dead-letter retry", format!("DLT\tRETRY\t{}", m.logical), format!("OK\t{forwarded}"))
        }
        94..=96 if !m.held.is_empty() => {
            // A late commit of a transfer an earlier pull handed out (stale, superseded or still current).
            let k = m.held.len() - 1 - rng.below(m.held.len().min(4));
            let forward = m.held[k].clone();
            let now = m.now();
            let expected = commit(m, &forward, now);
            ("dead-letter late commit", format!("DLT\tHELD\t{k}\t{}", m.logical), expected)
        }
        97..=98 if !m.held.is_empty() => {
            let k = m.held.len() - 1 - rng.below(m.held.len().min(4));
            let forward = m.held[k].clone();
            let ok = m.state.can_commit_dead_letter(&forward);
            m.state.resume_dead_letter(&forward, m.times());
            ("dead-letter resume", format!("DLT\tRES\t{k}\t{}", m.times_field()), format!("OK\t{}", u8::from(ok)))
        }
        _ => {
            // The PS-4 `DLV NEXT` view of a source: next pull deadline, next delivery, pending transfers.
            let name = *rng.pick(SOURCES);
            let target = sub(name);
            let shown = |at: Option<LogicalInstant>| at.map_or("-".to_owned(), |at| at.as_nanos().to_string());
            let result = m.state.next_pull_deadline(&target, m.times()).and_then(|deadline| {
                let delivery = m.state.next_delivery_at(&target)?;
                let pending =
                    m.state.pending_dead_letters().iter().filter(|f| f.source_subscription == target).count();
                Ok(format!("OK\t{}\t{}\t{pending}", shown(deadline), shown(delivery)))
            });
            let request = format!("DLV\tNEXT\t{}\t{}", hex(name.as_bytes()), m.times_field());
            ("dead-letter next", request, result_line(result, |line| line))
        }
    }
}

/// Queues the sequences; returns how many there are.
pub(super) fn dead_letter_cases(rng: &mut Rng, s: &mut Session) -> usize {
    let (mut reserved, mut forwarded, mut strict_copies, mut late) = (0, 0, 0, 0);
    for _ in 0..SEQUENCES {
        let seed = rng.next();
        let mut m = Model {
            state: PubSubState::new(seed),
            logical: 1_700_000_000_000_000_000,
            ahead: 0,
            leases: Vec::new(),
            held: Vec::new(),
            reserved: 0,
            forwarded: 0,
            strict_copies: 0,
        };
        s.push("dead-letter reset", "REG\tNEW".to_owned(), "OK".to_owned());
        s.push("dead-letter reset", format!("DLV\tSEED\t{seed}"), "OK".to_owned());
        s.push("dead-letter reset", "DLT\tCLEAR".to_owned(), "OK".to_owned());
        let enforce = rng.below(2) == 0;
        m.state.set_dead_letter_iam_enforcement(enforce);
        s.push("dead-letter enforcement", format!("DLT\tIAM\t{}", u8::from(enforce)), "OK".to_owned());
        for t in [SOURCE_TOPIC, "projects/p-one/topics/dead", "projects/q-two/topics/dead"] {
            m.state.create_topic(topic(t), BTreeMap::new()).unwrap();
            s.push("dead-letter topic create", format!("REG\tT+\t{}", hex(t.as_bytes())), "OK".to_owned());
        }
        for _ in 0..2 {
            let (label, request, expected) = create_source(&mut m, rng);
            s.push(label, request, expected);
        }
        for _ in 0..2 {
            let (label, request, expected) = create_sink(&mut m, rng);
            s.push(label, request, expected);
        }
        if rng.below(4) != 0 {
            // A granted start: the numbers and the agent's grants on every source and destination.
            let numbers: BTreeMap<String, String> =
                [("p-one".to_owned(), "123456789".to_owned()), ("q-two".to_owned(), "555".to_owned())].into();
            m.state.set_project_numbers(numbers).unwrap();
            let field =
                format!("{}={},{}={}", hex(b"p-one"), hex(b"123456789"), hex(b"q-two"), hex(b"555"));
            s.push("dead-letter project numbers", format!("DLT\tNUM\t{field}"), "OK".to_owned());
            for resource in SOURCES.iter().chain(&DEAD_TOPICS[1..3]) {
                let (label, request, expected) =
                    set_policy(&mut m, (*resource).to_owned(), vec![agent_grant(resource)]);
                s.push(label, request, expected);
            }
        }
        for _ in 0..OPS_PER_SEQUENCE {
            let (label, request, expected) = step(&mut m, rng);
            late += usize::from(label == "dead-letter late commit" && expected == "OK");
            s.push(label, request, expected);
        }
        reserved += m.reserved;
        forwarded += m.forwarded;
        strict_copies += m.strict_copies;
    }
    println!(
        "[diff-oracle] Pub/Sub dead-letter sequences: {reserved} pulls reserved a transfer, {forwarded} transfers reached a destination during a pull, {late} late commits succeeded, {strict_copies} copies with strict source attributes were pulled from sinks."
    );
    SEQUENCES
}
