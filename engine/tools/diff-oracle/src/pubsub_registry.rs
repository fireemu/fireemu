//! Pub/Sub PS-3: the registry against `fireemu_core_pubsub::PubSubState`. Random sequences of
//! operations (create, update, delete and list topics, subscriptions and snapshots; get and set
//! IAM policies; clear a project) run on both sides, and every answer (the verdict, the error
//! text, the page and its continuation token, the stored configuration, the etag) must be equal
//! (`femu_cli diff-pubsub`, native/pubsub/femu_ps_registry_diff.c describes the commands).

use std::collections::BTreeMap;

use fireemu_core_pubsub::pagination::PagingPolicy;
use fireemu_core_pubsub::subscription::{
    DeadLetterPolicy, ExpirationPolicy, PushConfig, RetryPolicy, SubscriptionConfig,
    SubscriptionUpdate,
};
use fireemu_core_pubsub::{
    Filter, PolicyBinding, PubSubError, PubSubState, ResourcePolicy, SubscriptionName, TopicName,
};
use fireemu_core_types::time::{LogicalDuration, LogicalInstant};

use super::{hex, Rng, Session};

const SEQUENCES: usize = 1000;
const OPS_PER_SEQUENCE: usize = 120;

const PROJECTS: &[&str] = &["p-one", "q-two"];
const BAD_NAMES: &[&str] = &[
    "",
    "projects/p-one",
    "projects/p-one/topics/",
    "projects/p-one/topics/ab",
    "projects/p-one/subscriptions/1ab",
    "projects/p-one/snapshots/goog-x",
    "projects//topics/t-0",
    "projects/p-one/topics/t-0/extra",
    "projects/p-one/topics/t\u{0}0",
    "projects/p-one/topics/t\n00",
    "_deleted-topic_",
];
const ACK_DEADLINES: &[&str] = &["0", "9", "10", "11", "60", "600", "601", "4294967295"];
const RETENTIONS: &[&str] =
    &["-", "-", "599", "599.999999999", "600", "600.1", "86400", "2678400", "2678400.1", "2678401", "0", "-5"];
const RETRIES: &[&str] = &[
    "-", "-", "0:0", "10:600", "600:600", "600:600.1", "601:601", "20:10", "-1:5", "0.5:600",
    "0:0.000000001", "10:10", "5:-1",
];
const EXPIRATIONS: &[&str] =
    &["-", "-", "n", "86400", "86399", "86399.999999999", "0", "31536000", "31536000.1", "-1"];
const ENDPOINTS: &[&str] = &[
    "",
    "",
    "",
    "http://localhost:8080/push",
    "https://example.com/push",
    "ftp://example.com/x",
    "not a url",
    "http://127.0.0.1/a?b=c",
];
const FILTERS: &[&str] = &["", "", "attributes:a", "attributes.a = \"b\"", "NOT attributes:x"];
const ATTEMPTS: &[&str] = &["0", "4", "5", "50", "100", "101"];
const PAGE_SIZES: &[i32] = &[-1, 0, 0, 1, 1, 2, 3, 5, 1000, 1001, i32::MAX, i32::MIN];
const ETAGS: &[&str] = &["", "AAAA", "AAAB", "AAABAAAAAAAB", "not-an-etag", "AAAC"];
const VERSIONS: &[&str] = &["-", "-", "-", "0", "1", "1", "1", "3", "3", "2", "4", "4294967295"];
const ROLES: &[&str] =
    &["roles/pubsub.publisher", "roles/pubsub.subscriber", "roles/viewer", "", "roles/x\u{0}"];
const MEMBERS: &[&str] = &[
    "user:a@example.com",
    "serviceAccount:service-1@gcp-sa-pubsub.iam.gserviceaccount.com",
    "allUsers",
    "",
    "group:g@example.com",
];

pub(super) fn result_line<T>(result: Result<T, PubSubError>, ok: impl FnOnce(T) -> String) -> String {
    match result {
        Ok(value) => ok(value),
        Err(e) => format!("ERR\t{}\t{}", e.code().as_str(), hex(e.message().as_bytes())),
    }
}

pub(super) fn plain<T>(result: Result<T, PubSubError>) -> String {
    result_line(result, |_| "OK".to_owned())
}

pub(super) fn duration(text: &str) -> LogicalDuration {
    let (seconds, nanos) = text.split_once('.').unwrap_or((text, "0"));
    let seconds: i128 = seconds.parse().unwrap();
    let nanos: i128 = nanos.parse().unwrap();
    LogicalDuration::from_nanos(seconds * 1_000_000_000 + nanos)
}

fn show_duration(d: LogicalDuration) -> String {
    let nanos = d.as_nanos();
    let (seconds, rest) = (nanos.div_euclid(1_000_000_000), nanos.rem_euclid(1_000_000_000));
    if rest == 0 { format!("{seconds}") } else { format!("{seconds}.{rest}") }
}

fn show_config(c: &SubscriptionConfig) -> String {
    let retention = c.message_retention_duration.map_or("-".to_owned(), show_duration);
    let dead_letter = c.dead_letter_policy.as_ref().map_or("-".to_owned(), |p| {
        format!("{}:{}", hex(p.dead_letter_topic.to_full().as_bytes()), p.max_delivery_attempts)
    });
    let retry = c.retry_policy.map_or("-".to_owned(), |p| {
        format!("{}:{}", show_duration(p.minimum_backoff), show_duration(p.maximum_backoff))
    });
    let expiration = match &c.expiration_policy {
        None => "-".to_owned(),
        Some(ExpirationPolicy { ttl: None }) => "n".to_owned(),
        Some(ExpirationPolicy { ttl: Some(ttl) }) => show_duration(*ttl),
    };
    format!(
        "{},{},{retention},{},{},{dead_letter},{retry},{},{expiration}",
        c.ack_deadline_seconds,
        u8::from(c.retain_acked_messages),
        u8::from(c.enable_message_ordering),
        hex(c.filter.as_str().as_bytes()),
        hex(c.push_config.push_endpoint.as_bytes()),
    )
}

pub(super) fn show_policy(p: ResourcePolicy) -> String {
    let bindings = p
        .bindings
        .iter()
        .map(|b| {
            let members =
                b.members.iter().map(|m| hex(m.as_bytes())).collect::<Vec<_>>().join("+");
            format!("{}={members}", hex(b.role.as_bytes()))
        })
        .collect::<Vec<_>>()
        .join(";");
    format!(
        "OK\t{}\t{}\t{bindings}",
        p.version.map_or("-".to_owned(), |v| v.to_string()),
        hex(p.etag.as_bytes())
    )
}

/// The nine items of a `<config>`; `None` is an unselected item of an update.
struct Items {
    ack: Option<&'static str>,
    retain: Option<bool>,
    retention: Option<&'static str>,
    ordering: Option<bool>,
    filter: Option<&'static str>,
    dead_letter: Option<Option<(String, &'static str)>>,
    retry: Option<&'static str>,
    endpoint: Option<&'static str>,
    expiration: Option<&'static str>,
}

impl Items {
    fn field(&self) -> String {
        let flag = |b: Option<bool>| b.map_or("_".to_owned(), |b| u8::from(b).to_string());
        let dead_letter = match &self.dead_letter {
            None => "_".to_owned(),
            Some(None) => "-".to_owned(),
            Some(Some((topic, attempts))) => format!("{}:{attempts}", hex(topic.as_bytes())),
        };
        [
            self.ack.unwrap_or("_").to_owned(),
            flag(self.retain),
            self.retention.unwrap_or("_").to_owned(),
            flag(self.ordering),
            self.filter.map_or("_".to_owned(), |f| hex(f.as_bytes())),
            dead_letter,
            self.retry.unwrap_or("_").to_owned(),
            self.endpoint.map_or("_".to_owned(), |e| hex(e.as_bytes())),
            self.expiration.unwrap_or("_").to_owned(),
        ]
        .join(",")
    }

    fn retention_value(&self) -> Option<Option<LogicalDuration>> {
        self.retention.map(|r| (r != "-").then(|| duration(r)))
    }
    fn retry_value(&self) -> Option<Option<RetryPolicy>> {
        self.retry.map(|r| {
            r.split_once(':').map(|(min, max)| RetryPolicy {
                minimum_backoff: duration(min),
                maximum_backoff: duration(max),
            })
        })
    }
    fn expiration_value(&self) -> Option<Option<ExpirationPolicy>> {
        self.expiration.map(|e| match e {
            "-" => None,
            "n" => Some(ExpirationPolicy { ttl: None }),
            ttl => Some(ExpirationPolicy { ttl: Some(duration(ttl)) }),
        })
    }
    fn dead_letter_value(&self) -> Result<Option<Option<DeadLetterPolicy>>, PubSubError> {
        Ok(match &self.dead_letter {
            None => None,
            Some(None) => Some(None),
            Some(Some((topic, attempts))) => Some(Some(DeadLetterPolicy {
                dead_letter_topic: TopicName::parse(topic)?,
                max_delivery_attempts: attempts.parse().unwrap(),
            })),
        })
    }
    fn push_value(&self) -> Option<PushConfig> {
        self.endpoint.map(|e| PushConfig { push_endpoint: e.to_owned(), attributes: BTreeMap::new() })
    }
}

struct Model {
    state: PubSubState,
    strict: bool,
    now: i64,
    /// Continuation tokens the lists returned, by context.
    tokens: Vec<(String, String)>,
    /// Etags the policies returned.
    etags: Vec<String>,
}

fn topic_name(rng: &mut Rng) -> String {
    if rng.below(60) == 0 {
        return (*rng.pick(BAD_NAMES)).to_owned();
    }
    format!("projects/{}/topics/t-{}", PROJECTS[usize::from(rng.below(4) == 0)], rng.below(3))
}

fn subscription_name(rng: &mut Rng) -> String {
    if rng.below(40) == 0 {
        return (*rng.pick(BAD_NAMES)).to_owned();
    }
    format!("projects/{}/subscriptions/s-{}", PROJECTS[usize::from(rng.below(4) == 0)], rng.below(4))
}

fn snapshot_name(rng: &mut Rng) -> String {
    if rng.below(30) == 0 {
        return (*rng.pick(BAD_NAMES)).to_owned();
    }
    format!("projects/{}/snapshots/n-{}", PROJECTS[usize::from(rng.below(4) == 0)], rng.below(2))
}

fn random_items(rng: &mut Rng, update: bool) -> Items {
    // A creation is mostly valid with one doubtful item; an update selects a few items.
    let take = |rng: &mut Rng| if update { rng.below(4) == 0 } else { true };
    // Three creations in four are entirely plain; the rest have a doubtful item here and there.
    let plain = !update && rng.below(4) > 0;
    let odd = |rng: &mut Rng| !plain && rng.below(3) == 0;
    Items {
        ack: take(rng).then(|| if odd(rng) { *rng.pick(ACK_DEADLINES) } else { "10" }),
        retain: take(rng).then(|| rng.below(4) == 0),
        retention: take(rng).then(|| if odd(rng) { *rng.pick(RETENTIONS) } else { "-" }),
        ordering: (!update).then(|| rng.below(4) == 0),
        filter: (!update).then(|| *rng.pick(FILTERS)),
        dead_letter: take(rng).then(|| {
            (odd(rng) && rng.below(2) == 0).then(|| (topic_name(rng), *rng.pick(ATTEMPTS)))
        }),
        retry: take(rng).then(|| if odd(rng) { *rng.pick(RETRIES) } else { "-" }),
        endpoint: take(rng).then(|| if odd(rng) { *rng.pick(ENDPOINTS) } else { "" }),
        expiration: take(rng).then(|| if odd(rng) { *rng.pick(EXPIRATIONS) } else { "-" }),
    }
}

fn create_subscription(m: &mut Model, name: &str, topic: &str, items: &Items) -> Result<(), PubSubError> {
    let config = SubscriptionConfig {
        name: SubscriptionName::parse(name)?,
        topic: TopicName::parse(topic)?,
        ack_deadline_seconds: items.ack.unwrap().parse().unwrap(),
        labels: BTreeMap::new(),
        expiration_policy: items.expiration_value().unwrap(),
        retain_acked_messages: items.retain.unwrap(),
        message_retention_duration: items.retention_value().unwrap(),
        enable_message_ordering: items.ordering.unwrap(),
        filter: Filter::parse(items.filter.unwrap())?,
        dead_letter_policy: items.dead_letter_value()?.unwrap(),
        retry_policy: items.retry_value().unwrap(),
        push_config: items.push_value().unwrap(),
    };
    m.state.create_subscription(config)
}

fn update_subscription(m: &mut Model, name: &str, items: &Items) -> Result<(), PubSubError> {
    let name = SubscriptionName::parse(name)?;
    let update = SubscriptionUpdate {
        ack_deadline_seconds: items.ack.map(|a| a.parse().unwrap()),
        labels: None,
        retain_acked_messages: items.retain,
        message_retention_duration: items.retention_value(),
        expiration_policy: items.expiration_value(),
        retry_policy: items.retry_value(),
        dead_letter_policy: items.dead_letter_value()?,
        push_config: items.push_value(),
    };
    m.state.update_subscription_configuration(&name, update, m.strict)
}

fn list(m: &mut Model, rng: &mut Rng) -> (String, String) {
    let kind = *rng.pick(&["T", "S", "TS", "N", "TN", "T", "S", "TS"]);
    let by_topic = kind == "TS" || kind == "TN";
    let arg = if by_topic { topic_name(rng) } else { (*rng.pick(PROJECTS)).to_owned() };
    let context = match kind {
        "T" => format!("projects/{arg}/topics"),
        "S" => format!("projects/{arg}/subscriptions"),
        "N" => format!("projects/{arg}/snapshots"),
        "TS" => format!("{arg}/subscriptions"),
        _ => format!("{arg}/snapshots"),
    };
    let page_size = *rng.pick(PAGE_SIZES);
    let known: Vec<&String> =
        m.tokens.iter().filter(|(c, _)| *c == context).map(|(_, t)| t).collect();
    let token = match rng.below(8) {
        0..=2 => String::new(),
        3..=5 if !known.is_empty() => (*rng.pick(&known)).clone(),
        6 if !m.tokens.is_empty() => rng.pick(&m.tokens).1.clone(),
        6 => "y_Kc5IQiIyWEIiMly_Kc5J43eQ".to_owned(),
        _ => {
            // The emulator's cursor is a resource name, which may or may not be listed.
            if by_topic { subscription_name(rng) } else { topic_name(rng) }
        }
    };
    let now = LogicalInstant::from_unix_seconds(m.now);
    let names: Result<Vec<String>, PubSubError> = match kind {
        "T" => Ok(m.state.list_topics(&arg).iter().map(TopicName::to_full).collect()),
        "S" => Ok(m.state.list_subscriptions(&arg).iter().map(|c| c.name.to_full()).collect()),
        "N" => Ok(m.state.list_snapshots(&arg, now).into_iter().map(|s| s.name).collect()),
        "TS" => TopicName::parse(&arg).map(|t| m.state.topic_subscriptions(&t)),
        _ => TopicName::parse(&arg).and_then(|t| m.state.list_topic_snapshots(&t, now)),
    };
    let policy = if m.strict { PagingPolicy::Strict } else { PagingPolicy::Emulator };
    let page = names.and_then(|names| {
        m.state.paginate(&context, names, page_size, &token, policy, |n: &String| n.clone())
    });
    let expected = match page {
        Ok(page) => {
            if !page.next_page_token.is_empty() {
                m.tokens.push((context.clone(), page.next_page_token.clone()));
            }
            let names =
                page.resources.iter().map(|n| hex(n.as_bytes())).collect::<Vec<_>>().join(",");
            format!("OK\t{names}\t{}", hex(page.next_page_token.as_bytes()))
        }
        Err(e) => format!("ERR\t{}\t{}", e.code().as_str(), hex(e.message().as_bytes())),
    };
    let request = format!(
        "REG\tL\t{kind}\t{}\t{}\t{page_size}\t{}\t{}\t{}",
        hex(arg.as_bytes()),
        m.now,
        hex(token.as_bytes()),
        u8::from(m.strict),
        hex(context.as_bytes())
    );
    (request, expected)
}

fn policy_op(m: &mut Model, rng: &mut Rng) -> (String, String) {
    let resource = match rng.below(5) {
        0 | 1 => topic_name(rng),
        2 | 3 => subscription_name(rng),
        _ => snapshot_name(rng),
    };
    if rng.below(3) == 0 {
        let result = m.state.get_resource_policy(&resource);
        if let Ok(p) = &result {
            m.etags.push(p.etag.clone());
        }
        return (format!("REG\tPG\t{}", hex(resource.as_bytes())), result_line(result, show_policy));
    }
    // Mostly the live etag, so that writes succeed and revisions advance.
    let etag = match (rng.below(6), m.state.get_resource_policy(&resource)) {
        (0..=3, Ok(p)) => p.etag,
        (4, _) if !m.etags.is_empty() => rng.pick(&m.etags).clone(),
        _ => (*rng.pick(ETAGS)).to_owned(),
    };
    let version = *rng.pick(VERSIONS);
    let bindings: Vec<PolicyBinding> = (0..rng.below(4))
        .map(|_| PolicyBinding {
            role: if rng.below(12) == 0 { (*rng.pick(ROLES)).to_owned() } else { ROLES[rng.below(3)].to_owned() },
            members: (0..rng.below(4))
                .map(|_| if rng.below(12) == 0 { (*rng.pick(MEMBERS)).to_owned() } else { MEMBERS[rng.below(3)].to_owned() })
                .collect(),
        })
        .collect();
    let field = bindings
        .iter()
        .map(|b| {
            let members =
                b.members.iter().map(|m| hex(m.as_bytes())).collect::<Vec<_>>().join("+");
            format!("{}={members}", hex(b.role.as_bytes()))
        })
        .collect::<Vec<_>>()
        .join(";");
    let request = format!(
        "REG\tPS\t{}\t{}\t{version}\t{field}",
        hex(resource.as_bytes()),
        hex(etag.as_bytes())
    );
    let result = m.state.set_resource_policy(&resource, &etag, version.parse().ok(), bindings);
    if let Ok(p) = &result {
        m.etags.push(p.etag.clone());
    }
    (request, result_line(result, show_policy))
}

fn step(m: &mut Model, rng: &mut Rng) -> (&'static str, String, String) {
    match rng.below(100) {
        0..=13 => {
            let name = topic_name(rng);
            let result = TopicName::parse(&name).and_then(|t| m.state.create_topic(t, BTreeMap::new()));
            ("registry topic create", format!("REG\tT+\t{}", hex(name.as_bytes())), plain(result))
        }
        14..=19 => {
            let name = topic_name(rng);
            let result = TopicName::parse(&name).and_then(|t| m.state.delete_topic(&t));
            ("registry topic delete", format!("REG\tT-\t{}", hex(name.as_bytes())), plain(result))
        }
        20..=37 => {
            let (name, topic) = (subscription_name(rng), topic_name(rng));
            let items = random_items(rng, false);
            let request = format!(
                "REG\tS+\t{}\t{}\t{}",
                hex(name.as_bytes()),
                hex(topic.as_bytes()),
                items.field()
            );
            ("registry subscription create", request, plain(create_subscription(m, &name, &topic, &items)))
        }
        38..=47 => {
            let name = subscription_name(rng);
            let result = SubscriptionName::parse(&name).and_then(|n| {
                let config = m.state.subscription_config(&n)?.clone();
                let reported = m.state.reported_topic(&n).unwrap();
                Ok((config, reported))
            });
            let expected = result_line(result, |(config, reported)| {
                format!(
                    "OK\t{}\t{}\t{}",
                    hex(config.topic.to_full().as_bytes()),
                    show_config(&config),
                    hex(reported.as_bytes())
                )
            });
            ("registry subscription get", format!("REG\tSG\t{}", hex(name.as_bytes())), expected)
        }
        48..=57 => {
            let name = subscription_name(rng);
            let items = random_items(rng, true);
            let request =
                format!("REG\tSU\t{}\t{}\t{}", hex(name.as_bytes()), u8::from(m.strict), items.field());
            ("registry subscription update", request, plain(update_subscription(m, &name, &items)))
        }
        58..=61 => {
            let name = subscription_name(rng);
            let result = SubscriptionName::parse(&name).and_then(|n| m.state.delete_subscription(&n));
            ("registry subscription delete", format!("REG\tS-\t{}", hex(name.as_bytes())), plain(result))
        }
        62..=67 => {
            let requested = if rng.below(6) == 0 { String::new() } else { snapshot_name(rng) };
            let subscription = subscription_name(rng);
            let now = LogicalInstant::from_unix_seconds(m.now);
            let result = SubscriptionName::parse(&subscription)
                .and_then(|s| m.state.create_snapshot(&requested, &s, BTreeMap::new(), now));
            let expected = result_line(result, |s| {
                format!(
                    "OK\t{}\t{}\t{}\t{}",
                    hex(s.name.as_bytes()),
                    hex(s.topic.to_full().as_bytes()),
                    s.created_at.as_nanos(),
                    s.expire_at.as_nanos()
                )
            });
            let request = format!(
                "REG\tN+\t{}\t{}\t{}",
                hex(requested.as_bytes()),
                hex(subscription.as_bytes()),
                m.now
            );
            ("registry snapshot create", request, expected)
        }
        68..=70 => {
            let name = snapshot_name(rng);
            let now = LogicalInstant::from_unix_seconds(m.now);
            let expected = result_line(m.state.get_snapshot(&name, now), |s| {
                format!(
                    "OK\t{}\t{}\t{}\t{}",
                    hex(s.name.as_bytes()),
                    hex(s.topic.to_full().as_bytes()),
                    s.created_at.as_nanos(),
                    s.expire_at.as_nanos()
                )
            });
            ("registry snapshot get", format!("REG\tNG\t{}\t{}", hex(name.as_bytes()), m.now), expected)
        }
        71..=72 => {
            let name = snapshot_name(rng);
            let now = LogicalInstant::from_unix_seconds(m.now);
            let result = m.state.delete_snapshot(&name, now);
            ("registry snapshot delete", format!("REG\tN-\t{}\t{}", hex(name.as_bytes()), m.now), plain(result))
        }
        73..=86 => {
            let (request, expected) = list(m, rng);
            ("registry list", request, expected)
        }
        87..=97 => {
            let (request, expected) = policy_op(m, rng);
            ("registry policy", request, expected)
        }
        98 if rng.below(3) == 0 => {
            // Time moves, so snapshots expire (seven days after their creation).
            m.now += *rng.pick(&[1i64, 3600, 86_400, 604_799, 604_800, 700_000]);
            let name = topic_name(rng);
            let exists = TopicName::parse(&name).map(|t| m.state.topic_exists(&t)).unwrap_or(false);
            ("registry topic exists", format!("REG\tTX\t{}", hex(name.as_bytes())), format!("OK\t{}", u8::from(exists)))
        }
        99 if rng.below(4) == 0 => {
            let project = *rng.pick(PROJECTS);
            m.state.clear_project(project);
            ("registry clear project", format!("REG\tCP\t{}", hex(project.as_bytes())), "OK".to_owned())
        }
        _ => {
            let name = topic_name(rng);
            let exists = TopicName::parse(&name).map(|t| m.state.topic_exists(&t)).unwrap_or(false);
            ("registry topic exists", format!("REG\tTX\t{}", hex(name.as_bytes())), format!("OK\t{}", u8::from(exists)))
        }
    }
}

/// Queues the sequences; returns how many there are.
pub(super) fn registry_cases(rng: &mut Rng, s: &mut Session) -> usize {
    for sequence in 0..SEQUENCES {
        let mut m = Model {
            state: PubSubState::new(rng.next()),
            strict: sequence % 3 != 2,
            now: 1_700_000_000,
            tokens: Vec::new(),
            etags: Vec::new(),
        };
        s.push("registry reset", "REG\tNEW".to_owned(), "OK".to_owned());
        // Something to work with, so that later operations do more than fail.
        for id in 0..2 {
            let name = format!("projects/{}/topics/t-{id}", PROJECTS[id % 2]);
            m.state.create_topic(TopicName::parse(&name).unwrap(), BTreeMap::new()).unwrap();
            s.push("registry topic create", format!("REG\tT+\t{}", hex(name.as_bytes())), "OK".to_owned());
        }
        for _ in 0..OPS_PER_SEQUENCE {
            let (label, request, expected) = step(&mut m, rng);
            s.push(label, request, expected);
        }
    }
    SEQUENCES
}
