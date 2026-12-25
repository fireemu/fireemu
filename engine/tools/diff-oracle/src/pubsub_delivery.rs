//! Pub/Sub PS-4: publish, pull, acknowledge, deadline changes, expiry and redelivery against
//! `fireemu_core_pubsub::PubSubState`. Random sequences run on both sides while the logical and
//! the delivery clock advance; every answer (message ids, ack ids, delivery attempts, forwarded
//! messages, the next deadline, the error text) must be equal (`femu_cli diff-pubsub`,
//! native/pubsub/femu_ps_delivery_diff.c describes the commands).

use std::collections::{BTreeMap, BTreeSet};

use fireemu_core_pubsub::subscription::{
    DeadLetterPolicy, DeliveryTimes, OrderedPullBatching, PushConfig, RetryPolicy,
    SubscriptionConfig, SubscriptionUpdate,
};
use fireemu_core_pubsub::{Filter, PubSubState, PubsubMessage, SubscriptionName, TopicName};
use fireemu_core_types::time::{LogicalDuration, LogicalInstant};

use super::registry::{duration, plain, result_line};
use super::{attrs_field, hex, Rng, Session};

const SEQUENCES: usize = 1500;
const OPS_PER_SEQUENCE: usize = 160;

const TOPICS: &[&str] = &[
    "projects/p-one/topics/t-0",
    "projects/p-one/topics/t-0",
    "projects/p-one/topics/t-1",
    "projects/q-two/topics/t-0",
    "projects/p-one/topics/t-9",
];
const DEAD_LETTER_TOPIC: &str = "projects/p-one/topics/t-2";
const SUBSCRIPTIONS: &[&str] = &[
    "projects/p-one/subscriptions/s-0",
    "projects/p-one/subscriptions/s-0",
    "projects/p-one/subscriptions/s-1",
    "projects/p-one/subscriptions/s-2",
    "projects/q-two/subscriptions/s-0",
];
const ACKS: &[&str] = &["10", "10", "10", "11", "60", "600"];
const RETENTIONS: &[&str] = &["-", "-", "-", "600", "660", "86400"];
const RETRIES: &[&str] = &["-", "-", "-", "0:0", "10:600", "1:4", "0.5:600", "7:7", "0:5"];
const ENDPOINTS: &[&str] = &["", "", "", "http://localhost:8080/push"];
const FILTERS: &[&str] = &["", "", "", "attributes:a", "attributes.a = \"b\"", "NOT attributes:x"];
const STEPS: &[i64] = &[
    0,
    1,
    1_000_000_000,
    5_000_000_000,
    9_999_999_999,
    10_000_000_000,
    10_000_000_001,
    60_000_000_000,
    300_000_000_000,
    600_000_000_000,
    3_600_000_000_000,
];
const SECONDS: &[u32] = &[0, 0, 0, 1, 10, 30, 600, 601, u32::MAX];
const MAXES: &[usize] = &[0, 1, 1, 2, 3, 10, 10, 1000];
const STRAY_ACK_IDS: &[&str] = &[
    "",
    "ack-0000000000000000",
    "ack-",
    "ack-00000000000000000000000000000000000000000000",
    "ack-\u{0}000000000000000",
    "ACK-0000000000000001",
];

struct Config {
    ack: &'static str,
    retention: &'static str,
    ordering: bool,
    filter: &'static str,
    dead_letter: Option<u32>,
    retry: &'static str,
    endpoint: &'static str,
}

impl Config {
    fn random(rng: &mut Rng) -> Self {
        Self {
            ack: rng.pick(ACKS),
            retention: rng.pick(RETENTIONS),
            ordering: rng.below(3) == 0,
            filter: rng.pick(FILTERS),
            dead_letter: (rng.below(3) == 0).then(|| *rng.pick(&[5u32, 5, 6])),
            retry: rng.pick(RETRIES),
            endpoint: rng.pick(ENDPOINTS),
        }
    }

    fn retry_policy(&self) -> Option<RetryPolicy> {
        self.retry.split_once(':').map(|(min, max)| RetryPolicy {
            minimum_backoff: duration(min),
            maximum_backoff: duration(max),
        })
    }

    fn dead_letter_policy(&self) -> Option<DeadLetterPolicy> {
        self.dead_letter.map(|attempts| DeadLetterPolicy {
            dead_letter_topic: TopicName::parse(DEAD_LETTER_TOPIC).unwrap(),
            max_delivery_attempts: attempts,
        })
    }

    fn push(&self) -> PushConfig {
        PushConfig { push_endpoint: self.endpoint.to_owned(), attributes: BTreeMap::new() }
    }

    /// The nine items of a `<config>` of `REG S+`.
    fn field(&self) -> String {
        let dead_letter = self.dead_letter.map_or("-".to_owned(), |attempts| {
            format!("{}:{attempts}", hex(DEAD_LETTER_TOPIC.as_bytes()))
        });
        format!(
            "{},0,{},{},{},{dead_letter},{},{},-",
            self.ack,
            self.retention,
            u8::from(self.ordering),
            hex(self.filter.as_bytes()),
            self.retry,
            hex(self.endpoint.as_bytes()),
        )
    }

    /// The items of an `<update>` of `REG SU`: the push endpoint, the ack deadline, the retry
    /// policy, the dead-letter policy and the retention; the rest is not selected.
    fn update_field(&self) -> String {
        let dead_letter = self.dead_letter.map_or("-".to_owned(), |attempts| {
            format!("{}:{attempts}", hex(DEAD_LETTER_TOPIC.as_bytes()))
        });
        format!(
            "{},_,{},_,_,{dead_letter},{},{},_",
            self.ack,
            self.retention,
            self.retry,
            hex(self.endpoint.as_bytes()),
        )
    }
}

struct Model {
    state: PubSubState,
    logical: i64,
    /// How far the delivery clock is ahead of the logical clock.
    ahead: i64,
    /// Every ack id a pull returned, with its subscription.
    leases: Vec<(&'static str, String)>,
    /// Message ids that were published or forwarded.
    message_ids: Vec<String>,
    chosen: usize,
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

fn random_message(rng: &mut Rng) -> PubsubMessage {
    let attributes: BTreeMap<String, String> = match rng.below(40) {
        0..=11 => BTreeMap::new(),
        12..=21 => [("a".to_owned(), "b".to_owned())].into(),
        22..=27 => [("a".to_owned(), "c".to_owned())].into(),
        28..=33 => [("x".to_owned(), "1".to_owned()), ("a".to_owned(), "b".to_owned())].into(),
        34..=37 => [("zz".to_owned(), String::new()), ("b".to_owned(), "é".to_owned())].into(),
        38 => [("googx".to_owned(), "1".to_owned())].into(),
        _ => [("k\u{0}".to_owned(), "1".to_owned())].into(),
    };
    let data = match rng.below(12) {
        0 => Vec::new(),
        1 => vec![0u8, 255, 10],
        _ => format!("d{}", rng.below(1000)).into_bytes(),
    };
    let ordering_key = match rng.below(6) {
        0 => "k1".to_owned(),
        1 => "k2".to_owned(),
        2 if rng.below(20) == 0 => "k\u{0}".to_owned(),
        _ => String::new(),
    };
    PubsubMessage { data, attributes, ordering_key }
}

fn message_field(m: &PubsubMessage) -> String {
    format!("{}|{}|{}", hex(&m.data), attrs_field(&m.attributes), hex(m.ordering_key.as_bytes()))
}

fn id_list<'a>(ids: impl Iterator<Item = &'a String>) -> String {
    let items: Vec<String> =
        ids.map(|id| if id.is_empty() { ".".to_owned() } else { hex(id.as_bytes()) }).collect();
    if items.is_empty() { "-".to_owned() } else { items.join(",") }
}

/// Up to `max` ack ids: mostly ones a pull of this subscription returned (live or long dead),
/// sometimes another subscription's, sometimes one nobody issued.
fn ack_ids(m: &Model, rng: &mut Rng, name: &str, max: usize) -> Vec<String> {
    let own: Vec<&String> = m.leases.iter().filter(|(s, _)| *s == name).map(|(_, id)| id).collect();
    let mut ids = Vec::new();
    for _ in 0..rng.below(max + 1) {
        let id = match rng.below(12) {
            0 => (*rng.pick(STRAY_ACK_IDS)).to_owned(),
            1 | 2 if !m.leases.is_empty() => rng.pick(&m.leases).1.clone(),
            _ if !own.is_empty() => {
                // The most recent leases are the ones most likely still outstanding.
                let recent = own.len().min(6);
                own[own.len() - 1 - rng.below(recent)].clone()
            }
            _ => continue,
        };
        ids.push(id);
    }
    ids
}

fn publish(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let topic = *rng.pick(TOPICS);
    let name = TopicName::parse(topic).unwrap();
    let now = m.now();
    if rng.below(60) == 0 {
        // The size limit of one request, and a batch that fills a page of a pull.
        let count = *rng.pick(&[1000usize, 1001, 1001]);
        let messages = vec![
            PubsubMessage { data: b"a".to_vec(), attributes: BTreeMap::new(), ordering_key: String::new() };
            count
        ];
        let expected = result_line(m.state.publish(&name, messages, now), |ids| {
            m.message_ids.push(ids[0].clone());
            format!("OK\t{}\t{}", hex(ids[0].as_bytes()), hex(ids[ids.len() - 1].as_bytes()))
        });
        let request = format!("DLV\tPUBN\t{}\t{}\t{count}\t61", hex(topic.as_bytes()), m.logical);
        return ("delivery publish", request, expected);
    }
    let messages: Vec<PubsubMessage> = (0..rng.below(5)).map(|_| random_message(rng)).collect();
    let field = if messages.is_empty() {
        "-".to_owned()
    } else {
        messages.iter().map(message_field).collect::<Vec<_>>().join(";")
    };
    let shown = |ids: Vec<String>| format!("OK\t{}", id_list(ids.iter()));
    if !messages.is_empty() && rng.below(8) == 0 {
        // Ids chosen by the caller (a dead-letter transfer keeps the id of its source).
        let ids: Vec<String> = messages
            .iter()
            .map(|_| match rng.below(12) {
                0 => String::new(),
                1 => "m-same".to_owned(),
                2 if !m.message_ids.is_empty() => rng.pick(&m.message_ids).clone(),
                _ => {
                    m.chosen += 1;
                    format!("m-{}", m.chosen)
                }
            })
            .collect();
        let pairs = messages.into_iter().zip(ids.iter().cloned()).collect();
        let result = m.state.publish_with_message_ids(&name, pairs, now);
        let expected = result_line(result, |stored| {
            let ids: Vec<String> = stored.iter().map(|s| s.message_id.clone()).collect();
            m.message_ids.extend(ids.iter().cloned());
            shown(ids)
        });
        let request = format!(
            "DLV\tPUB\t{}\t{}\t{field}\t{}",
            hex(topic.as_bytes()),
            m.logical,
            id_list(ids.iter())
        );
        return ("delivery publish with ids", request, expected);
    }
    let expected = result_line(m.state.publish(&name, messages, now), |ids| {
        m.message_ids.extend(ids.iter().cloned());
        shown(ids)
    });
    ("delivery publish", format!("DLV\tPUB\t{}\t{}\t{field}\t-", hex(topic.as_bytes()), m.logical), expected)
}

fn pull(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let name = *rng.pick(SUBSCRIPTIONS);
    let max = *rng.pick(MAXES);
    let separate = rng.below(3) == 0;
    let batching =
        if separate { OrderedPullBatching::SeparateUnkeyed } else { OrderedPullBatching::Mixed };
    let result = m.state.pull_with_dead_letters_batching(&sub(name), max, m.times(), batching);
    let expected = result_line(result, |outcome| {
        let received: Vec<String> = outcome
            .received
            .iter()
            .map(|r| {
                m.leases.push((name, r.ack_id.clone()));
                format!(
                    "{}:{}:{}:{}:{}",
                    hex(r.ack_id.as_bytes()),
                    hex(r.message.message_id.as_bytes()),
                    r.delivery_attempt,
                    hex(&r.message.message.data),
                    r.message.publish_time.as_nanos()
                )
            })
            .collect();
        let forwarded: Vec<String> = outcome
            .dead_lettered
            .iter()
            .map(|f| {
                m.message_ids.push(f.message.message_id.clone());
                hex(f.message.message_id.as_bytes())
            })
            .collect();
        format!(
            "OK\t{}\t{}",
            if received.is_empty() { "-".to_owned() } else { received.join(";") },
            if forwarded.is_empty() { "-".to_owned() } else { forwarded.join(",") }
        )
    });
    let request = format!(
        "DLV\tPULL\t{}\t{max}\t{}\t{}",
        hex(name.as_bytes()),
        m.times_field(),
        u8::from(separate)
    );
    ("delivery pull", request, expected)
}

fn create(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let name = *rng.pick(SUBSCRIPTIONS);
    let topic = *rng.pick(TOPICS);
    let c = Config::random(rng);
    let config = SubscriptionConfig {
        name: sub(name),
        topic: TopicName::parse(topic).unwrap(),
        ack_deadline_seconds: c.ack.parse().unwrap(),
        labels: BTreeMap::new(),
        expiration_policy: None,
        retain_acked_messages: false,
        message_retention_duration: (c.retention != "-").then(|| duration(c.retention)),
        enable_message_ordering: c.ordering,
        filter: Filter::parse(c.filter).unwrap(),
        dead_letter_policy: c.dead_letter_policy(),
        retry_policy: c.retry_policy(),
        push_config: c.push(),
    };
    let request =
        format!("REG\tS+\t{}\t{}\t{}", hex(name.as_bytes()), hex(topic.as_bytes()), c.field());
    ("delivery subscription create", request, plain(m.state.create_subscription(config)))
}

fn update(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    let name = *rng.pick(SUBSCRIPTIONS);
    let c = Config::random(rng);
    let update = SubscriptionUpdate {
        ack_deadline_seconds: Some(c.ack.parse().unwrap()),
        labels: None,
        retain_acked_messages: None,
        message_retention_duration: Some((c.retention != "-").then(|| duration(c.retention))),
        expiration_policy: None,
        retry_policy: Some(c.retry_policy()),
        dead_letter_policy: Some(c.dead_letter_policy()),
        push_config: Some(c.push()),
    };
    let result = m.state.update_subscription_configuration(&sub(name), update, false);
    let request = format!("REG\tSU\t{}\t0\t{}", hex(name.as_bytes()), c.update_field());
    ("delivery subscription update", request, plain(result))
}

fn step(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    if rng.below(3) == 0 {
        m.logical += *rng.pick(STEPS);
        if rng.below(4) == 0 {
            // The logical clock stood still for a while: the delivery clock moved on alone.
            m.ahead += *rng.pick(STEPS);
        }
    }
    let name = *rng.pick(SUBSCRIPTIONS);
    let named = hex(name.as_bytes());
    match rng.below(200) {
        0..=17 => create(m, rng),
        18..=23 => update(m, rng),
        24..=27 => {
            let result = m.state.delete_subscription(&sub(name));
            ("delivery subscription delete", format!("REG\tS-\t{named}"), plain(result))
        }
        28..=29 => {
            let topic = *rng.pick(TOPICS);
            let result = m.state.delete_topic(&TopicName::parse(topic).unwrap());
            ("delivery topic delete", format!("REG\tT-\t{}", hex(topic.as_bytes())), plain(result))
        }
        30..=34 => {
            let topic = *rng.pick(TOPICS);
            let result = m.state.create_topic(TopicName::parse(topic).unwrap(), BTreeMap::new());
            ("delivery topic create", format!("REG\tT+\t{}", hex(topic.as_bytes())), plain(result))
        }
        35 if rng.below(3) == 0 => {
            let project = *rng.pick(&["p-one", "q-two"]);
            m.state.clear_project(project);
            ("delivery clear project", format!("REG\tCP\t{}", hex(project.as_bytes())), "OK".to_owned())
        }
        36 if rng.below(3) == 0 => {
            let result = m.state.mark_function_subscription(&sub(name));
            ("delivery function subscription", format!("DLV\tFN\t{named}"), plain(result))
        }
        37..=38 => {
            let nanos = *rng.pick(&[-1i64, 0, 1, 3_000_000_000, 30_000_000_000]);
            m.state.set_push_minimum_redelivery_interval(LogicalDuration::from_nanos(i128::from(nanos)));
            ("delivery push minimum", format!("DLV\tPUSHMIN\t{nanos}"), "OK".to_owned())
        }
        39..=84 => publish(m, rng),
        85..=134 => pull(m, rng),
        135..=152 => {
            let ids = ack_ids(m, rng, name, 4);
            let expected = result_line(m.state.acknowledge(&sub(name), &ids), |n| format!("OK\t{n}"));
            ("delivery acknowledge", format!("DLV\tACK\t{named}\t{}", id_list(ids.iter())), expected)
        }
        153..=166 => {
            let ids = ack_ids(m, rng, name, 3);
            let seconds = *rng.pick(SECONDS);
            let result = m.state.modify_ack_deadline(&sub(name), &ids, seconds, m.times());
            let request =
                format!("DLV\tMOD\t{named}\t{}\t{seconds}\t{}", id_list(ids.iter()), m.times_field());
            ("delivery modify deadline", request, plain(result))
        }
        167..=171 => {
            let changes: Vec<(String, u32)> =
                ack_ids(m, rng, name, 3).into_iter().map(|id| (id, *rng.pick(SECONDS))).collect();
            let result = m.state.modify_ack_deadlines(&sub(name), &changes, m.times());
            let field = if changes.is_empty() {
                "-".to_owned()
            } else {
                changes
                    .iter()
                    .map(|(id, seconds)| format!("{}={seconds}", hex(id.as_bytes())))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            ("delivery modify deadlines", format!("DLV\tMODS\t{named}\t{field}\t{}", m.times_field()), plain(result))
        }
        172..=176 => {
            let mut ids: BTreeSet<String> = ack_ids(m, rng, name, 6).into_iter().collect();
            let request = format!("DLV\tKEEP\t{named}\t{}\t{}", id_list(ids.iter()), m.times_field());
            let result = m.state.retain_outstanding_ack_ids(&sub(name), &mut ids, m.times());
            ("delivery retain ack ids", request, result_line(result, |()| format!("OK\t{}", id_list(ids.iter()))))
        }
        177..=180 => {
            let result = m.state.expire_lapsed(&sub(name), m.times());
            ("delivery expire", format!("DLV\tEXP\t{named}\t{}", m.times_field()), plain(result))
        }
        181..=183 => {
            m.state.expire_all(m.times());
            ("delivery expire all", format!("DLV\tEXPALL\t{}", m.times_field()), "OK".to_owned())
        }
        184..=186 => {
            let result = m.state.convert_to_lease_clock(&sub(name), m.times());
            ("delivery convert clock", format!("DLV\tCONV\t{named}\t{}", m.times_field()), plain(result))
        }
        187..=190 => {
            let id = if m.message_ids.is_empty() || rng.below(8) == 0 {
                "22250000000000000".to_owned()
            } else {
                let recent = m.message_ids.len().min(8);
                m.message_ids[m.message_ids.len() - 1 - rng.below(recent)].clone()
            };
            let expected = result_line(m.state.complete_dead_letter(&sub(name), &id), |done| {
                format!("OK\t{}", u8::from(done))
            });
            ("delivery complete transfer", format!("DLV\tDONE\t{named}\t{}", hex(id.as_bytes())), expected)
        }
        _ => {
            let target = sub(name);
            let shown = |at: Option<LogicalInstant>| at.map_or("-".to_owned(), |at| at.as_nanos().to_string());
            let result = m.state.next_pull_deadline(&target, m.times()).and_then(|deadline| {
                let delivery = m.state.next_delivery_at(&target)?;
                let pending = m
                    .state
                    .pending_dead_letters()
                    .iter()
                    .filter(|f| f.source_subscription == target)
                    .count();
                Ok(format!("OK\t{}\t{}\t{pending}", shown(deadline), shown(delivery)))
            });
            ("delivery next deadline", format!("DLV\tNEXT\t{named}\t{}", m.times_field()), result_line(result, |line| line))
        }
    }
}

/// Queues the sequences; returns how many there are.
pub(super) fn delivery_cases(rng: &mut Rng, s: &mut Session) -> usize {
    for _ in 0..SEQUENCES {
        let seed = rng.next();
        let mut m = Model {
            state: PubSubState::new(seed),
            logical: 1_700_000_000_000_000_000,
            ahead: 0,
            leases: Vec::new(),
            message_ids: Vec::new(),
            chosen: 0,
        };
        s.push("delivery reset", "REG\tNEW".to_owned(), "OK".to_owned());
        s.push("delivery reset", format!("DLV\tSEED\t{seed}"), "OK".to_owned());
        for topic in ["projects/p-one/topics/t-0", "projects/p-one/topics/t-1", "projects/q-two/topics/t-0", DEAD_LETTER_TOPIC] {
            m.state.create_topic(TopicName::parse(topic).unwrap(), BTreeMap::new()).unwrap();
            s.push("delivery topic create", format!("REG\tT+\t{}", hex(topic.as_bytes())), "OK".to_owned());
        }
        for _ in 0..3 {
            let (label, request, expected) = create(&mut m, rng);
            s.push(label, request, expected);
        }
        for _ in 0..OPS_PER_SEQUENCE {
            let (label, request, expected) = step(&mut m, rng);
            s.push(label, request, expected);
        }
    }
    SEQUENCES
}
