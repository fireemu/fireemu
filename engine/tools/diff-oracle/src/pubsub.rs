//! Pub/Sub PS-1: resource names, message bounds, labels, filters and the Unicode tables, against
//! `fireemu_core_pubsub` (`femu_cli diff-pubsub`, native/pubsub/femu_ps_diff.h).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use fireemu_core_pubsub::configuration::validate_labels;
use fireemu_core_pubsub::label_value::{
    is_label_value_char, is_lowercase_or_other_letter, is_lowercase_other_letter_or_number,
};
use fireemu_core_pubsub::name::{validate_project, validate_resource_id};
use fireemu_core_pubsub::{Filter, PubSubError, PubsubMessage, SubscriptionName, TopicName};

#[path = "pubsub_pb.rs"]
mod pb_wire;
#[path = "pubsub_registry.rs"]
mod registry;
#[path = "pubsub_delivery.rs"]
mod delivery;
#[path = "pubsub_dead_letter.rs"]
mod dead_letter;
#[path = "pubsub_snapshot.rs"]
mod snapshot;

/// Deterministic generator (splitmix64), so a divergence reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

fn expect_result<T>(result: &Result<T, PubSubError>) -> String {
    match result {
        Ok(_) => "OK".to_owned(),
        Err(e) => format!("ERR\t{}\t{}", e.code().as_str(), hex(e.message().as_bytes())),
    }
}

fn attrs_field(attrs: &BTreeMap<String, String>) -> String {
    if attrs.is_empty() {
        return "-".to_owned();
    }
    attrs
        .iter()
        .map(|(k, v)| format!("{}={}", hex(k.as_bytes()), hex(v.as_bytes())))
        .collect::<Vec<_>>()
        .join(",")
}

/// Characters that exercise the validators: the ID alphabet, separators, NUL and C0/C1 controls,
/// non-ASCII letters of every label category, combining marks, format controls and whitespace.
const POOL: &[char] = &[
    'a', 'b', 'z', 'A', 'Z', '0', '9', '.', '_', '~', '%', '+', '-', '/', ' ', ':', '"', '\\', '!', '=',
    '(', ')', ',', '\0', '\u{1}', '\t', '\n', '\r', '\u{b}', '\u{1f}', '\u{7f}', '\u{80}', '\u{85}',
    '\u{9f}', '\u{a0}', '\u{ad}', 'é', 'ß', 'ǅ', 'ʰ', '\u{301}', '\u{345}', 'ᛮ', '中', '日', '١', 'Ⅰ',
    '²', '\u{200b}', '\u{202e}', '\u{2028}', '\u{3000}', '\u{feff}', '\u{e000}', '\u{ff9e}', '🔥',
    '\u{10ffff}', '\u{378}', 'g', 'o',
];

fn random_text(rng: &mut Rng, max_len: usize) -> String {
    let len = match rng.below(6) {
        0 => rng.below(4),
        1 => 253 + rng.below(5),
        _ => rng.below(max_len + 1),
    };
    let mut s = String::new();
    let narrow = rng.below(3) == 0;
    for _ in 0..len {
        let c = if narrow {
            *rng.pick(&['a', 'b', '0', '-', '_', '.', '~', '%', '+'])
        } else {
            *rng.pick(POOL)
        };
        s.push(c);
    }
    if rng.below(5) == 0 {
        s.insert_str(0, rng.pick(&["goog", "g", "go", "Goog", "1", "_"]));
    }
    s
}

struct Session {
    requests: Vec<String>,
    expected: Vec<String>,
    labels: Vec<&'static str>,
}

impl Session {
    fn push(&mut self, label: &'static str, request: String, expected: String) {
        self.requests.push(request);
        self.expected.push(expected);
        self.labels.push(label);
    }
}

fn name_cases(rng: &mut Rng, s: &mut Session) {
    for _ in 0..4000 {
        let project = random_text(rng, 12);
        s.push(
            "project",
            format!("PROJ\t{}", hex(project.as_bytes())),
            expect_result(&validate_project(&project)),
        );
        let id = random_text(rng, 12);
        let kind = *rng.pick(&["topic", "subscription", "snapshot", "other"]);
        s.push(
            "resource id",
            format!("RID\t{kind}\t{}", hex(id.as_bytes())),
            expect_result(&validate_resource_id(&id, kind)),
        );
        let collection = *rng.pick(&["topics", "subscriptions", "topics", "subscriptions", "topic", "snapshots", ""]);
        // Half of the full names use plausible parts, so both verdicts are well represented.
        let (project, id) = if rng.below(2) == 0 {
            let p = rng.pick(&["demo", "my-project", "p", "é"]).to_string();
            let i = format!("{}{}", rng.pick(&["abc", "Topic", "s"]), random_text(rng, 3).replace('/', ""));
            (p, i)
        } else {
            (project, id)
        };
        let mut full = match rng.below(8) {
            0 => format!("projects/{project}/{collection}"),
            1 => format!("projects/{project}/{collection}/{id}/x"),
            2 => "_deleted-topic_".to_owned(),
            3 => format!("Projects/{project}/{collection}/{id}"),
            _ => format!("projects/{project}/{collection}/{id}"),
        };
        if rng.below(10) == 0 {
            full.push('/');
        }
        let topic = TopicName::parse(&full).map(|n| n.to_full());
        s.push(
            "topic parse",
            format!("TPARSE\t{}", hex(full.as_bytes())),
            match &topic {
                Ok(f) => format!("OK\t{}", hex(f.as_bytes())),
                Err(_) => expect_result(&topic),
            },
        );
        let sub = SubscriptionName::parse(&full).map(|n| n.to_full());
        s.push(
            "subscription parse",
            format!("SPARSE\t{}", hex(full.as_bytes())),
            match &sub {
                Ok(f) => format!("OK\t{}", hex(f.as_bytes())),
                Err(_) => expect_result(&sub),
            },
        );
        let new_topic = TopicName::new(project.clone(), id.clone()).map(|n| n.to_full());
        s.push(
            "topic new",
            format!("TNEW\t{}\t{}", hex(project.as_bytes()), hex(id.as_bytes())),
            match &new_topic {
                Ok(f) => format!("OK\t{}", hex(f.as_bytes())),
                Err(_) => expect_result(&new_topic),
            },
        );
        let new_sub = SubscriptionName::new(project.clone(), id.clone()).map(|n| n.to_full());
        s.push(
            "subscription new",
            format!("SNEW\t{}\t{}", hex(project.as_bytes()), hex(id.as_bytes())),
            match &new_sub {
                Ok(f) => format!("OK\t{}", hex(f.as_bytes())),
                Err(_) => expect_result(&new_sub),
            },
        );
    }
}

fn filter_key(rng: &mut Rng) -> String {
    match rng.below(6) {
        0 => "a".to_owned(),
        1 => "\"b.with.dot\"".to_owned(),
        2 => "k_~%+-9".to_owned(),
        3 => "\"\"".to_owned(),
        4 => "AND".to_owned(),
        _ => "\"e\\\"q\\\\\"".to_owned(),
    }
}

fn filter_string(rng: &mut Rng) -> String {
    (*rng.pick(&["\"blue\"", "\"\"", "\"bl\"", "\"Blue\"", "\"日本\"", "\"a\\\"b\\\\c\"", "\"\0\""])).to_owned()
}

fn filter_term(rng: &mut Rng, depth: usize) -> String {
    let sp = *rng.pick(&[" ", "", "\n", "\t ", "\r\n"]);
    let kw = |rng: &mut Rng, word: &str| -> String {
        match rng.below(3) {
            0 => word.to_owned(),
            1 => word.to_lowercase(),
            _ => word
                .chars()
                .enumerate()
                .map(|(i, c)| if i % 2 == 0 { c.to_ascii_lowercase() } else { c })
                .collect(),
        }
    };
    if depth > 0 && rng.below(3) == 0 {
        let left = filter_term(rng, depth - 1);
        let right = filter_term(rng, depth - 1);
        return match rng.below(4) {
            0 => format!("{left} {} {right}", kw(rng, "AND")),
            1 => format!("{left} {} {right}", kw(rng, "OR")),
            2 => format!("{} {left}", kw(rng, "NOT")),
            _ => format!("({sp}{left}{sp})"),
        };
    }
    let key = filter_key(rng);
    match rng.below(5) {
        0 => format!("attributes:{key}"),
        1 => format!("attributes.{key}{sp}={sp}{}", filter_string(rng)),
        2 => format!("attributes.{key}{sp}!={sp}{}", filter_string(rng)),
        3 => format!("hasPrefix(attributes.{key},{sp}{})", filter_string(rng)),
        _ => format!("{} ({key})", kw(rng, "NOT")),
    }
}

/// A grammar-built filter, sometimes damaged by deleting, duplicating or inserting a character.
fn random_filter(rng: &mut Rng) -> String {
    let mut f = match rng.below(12) {
        0 => " \u{3000}\u{85}".to_owned(),
        1 => format!("{}attributes:a{}", "(".repeat(60 + rng.below(8)), ")".repeat(60 + rng.below(8))),
        2 => "NOT ".repeat(60 + rng.below(8)) + "attributes:a",
        _ => filter_term(rng, 3),
    };
    for _ in 0..rng.below(3) {
        let chars: Vec<char> = f.chars().collect();
        if chars.is_empty() {
            break;
        }
        let at = rng.below(chars.len());
        let mut out: Vec<char> = chars.clone();
        match rng.below(3) {
            0 => {
                out.remove(at);
            }
            1 => out.insert(at, chars[at]),
            _ => out.insert(at, *rng.pick(POOL)),
        }
        f = out.into_iter().collect();
    }
    f
}

fn random_attrs(rng: &mut Rng) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for key in ["a", "b.with.dot", "k_~%+-9", "", "AND", "e\"q\\"] {
        if rng.below(3) == 0 {
            let v = *rng.pick(&["blue", "", "blue-1", "Blue", "日本", "a\"b\\c", "bl", "\0"]);
            m.insert(key.to_owned(), v.to_owned());
        }
    }
    m
}

fn filter_cases(rng: &mut Rng, s: &mut Session) {
    for _ in 0..30000 {
        let src = random_filter(rng);
        let attrs = random_attrs(rng);
        let parsed = Filter::parse(&src);
        let expected = match &parsed {
            Ok(f) => format!("OK\t{}\t{}", hex(f.as_str().as_bytes()), u8::from(f.matches(&attrs))),
            Err(_) => expect_result(&parsed),
        };
        s.push(
            "filter",
            format!("FILTER\t{}\t{}", hex(src.as_bytes()), attrs_field(&attrs)),
            expected,
        );
    }
}

fn message_cases(rng: &mut Rng, s: &mut Session) {
    for _ in 0..6000 {
        let data_len = if rng.below(10) == 0 {
            *rng.pick(&[9_997_000usize, 10_000_000, 10_000_001])
        } else {
            *rng.pick(&[0usize, 1, 5])
        };
        let mut attrs = BTreeMap::new();
        let count = match rng.below(10) {
            0 => 100 + rng.below(3),
            _ => rng.below(4),
        };
        for i in 0..count {
            let key = match rng.below(8) {
                0 => String::new(),
                1 => format!("goog{i}"),
                2 => "k".repeat(255 + rng.below(3)),
                3 => random_text(rng, 6),
                4 => format!("k{i}\0"),
                _ => format!("key{i}"),
            };
            let value = match rng.below(7) {
                0 => "v".repeat(1023 + rng.below(3)),
                1 => "\0".to_owned(),
                2 => random_text(rng, 6),
                3 => "x".repeat(1000),
                _ => String::new(),
            };
            attrs.insert(key, value);
        }
        let ordering = match rng.below(6) {
            0 => "o".repeat(1023 + rng.below(3)),
            1 => "o\0".to_owned(),
            2 => random_text(rng, 6),
            _ => String::new(),
        };
        let message = PubsubMessage {
            data: vec![b'a'; data_len],
            attributes: attrs.clone(),
            ordering_key: ordering.clone(),
        };
        s.push(
            "message",
            format!("MSG\t*{data_len}\t{}\t{}", attrs_field(&attrs), hex(ordering.as_bytes())),
            expect_result(&message.validate()),
        );
    }
}

fn label_cases(rng: &mut Rng, s: &mut Session) {
    for _ in 0..8000 {
        let gen = |rng: &mut Rng| -> String {
            let len = match rng.below(4) {
                0 => 62 + rng.below(4),
                _ => rng.below(8),
            };
            let mut t = String::new();
            for _ in 0..len {
                let c = if rng.below(3) == 0 { *rng.pick(POOL) } else { *rng.pick(&['a', 'é', '中', '1', '_', '-']) };
                t.push(c);
            }
            t
        };
        let key = gen(rng);
        let value = gen(rng);
        let map: BTreeMap<String, String> = [(key.clone(), value.clone())].into();
        s.push(
            "label",
            format!("LABEL\t{}\t{}", hex(key.as_bytes()), hex(value.as_bytes())),
            expect_result(&validate_labels(&map)),
        );
    }
}

fn debug_expected(c: char) -> bool {
    !matches!(c, '"' | '\\' | '\n' | '\t' | '\r' | '\0') && format!("{:?}", c.to_string()) != format!("\"{c}\"")
}

fn scalar_cases(s: &mut Session) -> usize {
    let mut scalars = 0usize;
    let mut first = 0u32;
    while first <= 0x10FFFF {
        let last = (first + 0xFFFF).min(0x10FFFF);
        let mut line = String::new();
        for v in first..=last {
            let bits = match char::from_u32(v) {
                Some(c) => {
                    scalars += 1;
                    u8::from(is_lowercase_or_other_letter(c))
                        | (u8::from(is_lowercase_other_letter_or_number(c)) << 1)
                        | (u8::from(is_label_value_char(c)) << 2)
                        | (u8::from(debug_expected(c)) << 3)
                }
                None => 0,
            };
            line.push(char::from_digit(u32::from(bits), 16).unwrap());
        }
        s.push("unicode classes", format!("CLASS\t{first:x}\t{last:x}"), line);
        // Rust's `{:?}` of every scalar, 512 at a time.
        let mut chunk = String::new();
        for v in first..=last {
            if let Some(c) = char::from_u32(v) {
                chunk.push(c);
            }
            if chunk.chars().count() == 512 || v == last {
                s.push(
                    "debug escape",
                    format!("DBG\t{}", hex(chunk.as_bytes())),
                    format!("OK\t{}", hex(format!("{chunk:?}").as_bytes())),
                );
                chunk.clear();
            }
        }
        first = last + 1;
    }
    scalars
}

pub fn run_diff_pubsub(c_cli: &str) {
    let mut rng = Rng(0x5eed_0f_9b5b_0001);
    let mut s = Session { requests: Vec::new(), expected: Vec::new(), labels: Vec::new() };
    name_cases(&mut rng, &mut s);
    filter_cases(&mut rng, &mut s);
    message_cases(&mut rng, &mut s);
    label_cases(&mut rng, &mut s);
    let scalars = scalar_cases(&mut s);
    assert_eq!(scalars, 0x11_0000 - 0x800);
    let sequences = registry::registry_cases(&mut rng, &mut s);
    let delivery_sequences = delivery::delivery_cases(&mut rng, &mut s);
    let dead_letter_sequences = dead_letter::dead_letter_cases(&mut rng, &mut s);
    let snapshot_sequences = snapshot::snapshot_cases(&mut rng, &mut s);

    let mut child = Command::new(c_cli)
        .arg("diff-pubsub")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-pubsub");
    let mut stdin = child.stdin.take().unwrap();
    let requests = std::mem::take(&mut s.requests);
    let writer = std::thread::spawn(move || {
        for r in &requests {
            writeln!(stdin, "{r}").unwrap();
        }
        requests.len()
    });
    let stdout = child.stdout.take().unwrap();
    let lines: Vec<String> = BufReader::new(stdout).lines().map(|l| l.unwrap()).collect();
    let sent = writer.join().unwrap();
    assert!(child.wait().unwrap().success(), "femu_cli diff-pubsub failed");
    assert_eq!(lines.len(), sent, "one answer per request");
    let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (i, got) in lines.iter().enumerate() {
        let want = &s.expected[i];
        if got != want {
            let shown = |t: &str| -> String {
                t.split('\t')
                    .map(|f| match unhex(f).map(String::from_utf8) {
                        Some(Ok(text)) if f.len() > 2 => format!("{text:?}"),
                        _ => f.to_owned(),
                    })
                    .collect::<Vec<_>>()
                    .join(" | ")
            };
            panic!(
                "Pub/Sub {} divergence on case {i}\n  C   : {}\n  Rust: {}",
                s.labels[i],
                shown(&got[..got.len().min(4000)]),
                shown(&want[..want.len().min(4000)])
            );
        }
        let entry = counts.entry(s.labels[i]).or_default();
        entry.0 += 1;
        entry.1 += usize::from(got.starts_with("ERR"));
    }
    let summary = counts
        .iter()
        .map(|(k, (all, refused))| format!("{k} {all} ({refused} refused)"))
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "[diff-oracle] Pub/Sub names, messages, labels, filters, Unicode tables, registry operations, delivery, dead-letter forwarding, snapshots and seek ({} cases: {summary}; {scalars} scalars; {sequences} registry sequences; {delivery_sequences} delivery sequences; {dead_letter_sequences} dead-letter sequences; {snapshot_sequences} snapshot sequences) matched `fireemu_core_pubsub` and Rust `{{:?}}` 100% (0 divergences).",
        lines.len()
    );
    pb_wire::run_diff_pubsub_pb(c_cli);
}
