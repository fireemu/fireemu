//! Pub/Sub PS-2: the `google.pubsub.v1` wire codec against the reference's prost-generated types
//! (`fireemu_proto_pubsub`). For every message type of the schema the C codec must accept and
//! refuse exactly what `prost::Message::decode` does, report the same `DecodeError` text, and
//! encode to the bytes prost writes (`femu_cli diff-pubsub`, native/pubsub/femu_ps_pb_diff.c).
//!
//! prost keeps maps in a `HashMap`, whose iteration order is random, so a message whose maps hold
//! two or more entries has no single prost encoding. For those the C bytes must be a permutation
//! of prost's bytes that prost decodes to the same message; messages generated with one-entry maps
//! must match byte for byte.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use fireemu_proto_pubsub::google::pubsub::v1 as pb;

use super::{hex, unhex, Rng};

include!("pubsub_pb_types.rs");

macro_rules! reference_dispatch {
    ($($name:literal => $ty:ty,)*) => {
        const TYPE_NAMES: &[&str] = &[$($name,)*];

        /// prost's verdict on `bytes` as `name`: the re-encoding, or the error text.
        fn reference(name: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
            match name {
                $($name => <$ty as prost::Message>::decode(bytes)
                    .map(|m| prost::Message::encode_to_vec(&m))
                    .map_err(|e| e.to_string()),)*
                other => panic!("unknown message type {other}"),
            }
        }
    };
}
femu_ps_pb_types!(reference_dispatch);

fn exchange(c_cli: &str, requests: Vec<String>) -> Vec<String> {
    let mut child = Command::new(c_cli)
        .arg("diff-pubsub")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-pubsub");
    let mut stdin = child.stdin.take().unwrap();
    let sent = requests.len();
    let writer = std::thread::spawn(move || {
        for r in &requests {
            writeln!(stdin, "{r}").unwrap();
        }
    });
    let stdout = child.stdout.take().unwrap();
    let lines: Vec<String> = BufReader::new(stdout).lines().map(|l| l.unwrap()).collect();
    writer.join().unwrap();
    assert!(child.wait().unwrap().success(), "femu_cli diff-pubsub failed");
    assert_eq!(lines.len(), sent, "one answer per request");
    lines
}

fn varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn random_bytes(rng: &mut Rng, max: usize) -> Vec<u8> {
    let n = rng.below(max + 1);
    (0..n).map(|_| rng.next() as u8).collect()
}

const TEXTS: &[&str] = &["", "a", "projects/p/topics/t", "é", "\0", "日本", "x\u{1}y", "🔥", "labels"];

/// Schema-agnostic wire data: plausible field numbers with every wire type (the invalid 6 and 7
/// included), nested payloads, groups that close with the right or the wrong number, lengths that
/// lie, and over-long or overflowing varints.
fn random_wire(rng: &mut Rng, depth: usize, out: &mut Vec<u8>) {
    let fields = rng.below(5);
    for _ in 0..fields {
        let number: u64 = match rng.below(24) {
            0 => 0,
            1 => (1 << 29) - 1,
            2 => 1 << 29,
            3 => 1000 + rng.below(1000) as u64,
            _ => 1 + rng.below(28) as u64,
        };
        let wire: u64 = match rng.below(20) {
            0 => 6,
            1 => 7,
            2 => 3,
            3 => 4,
            4 | 5 => 1,
            6 | 7 => 5,
            8..=12 => 0,
            _ => 2,
        };
        match rng.below(40) {
            0 => out.extend_from_slice(&[0x80; 10]),
            1 => varint(u64::from(u32::MAX) + 1 + (number << 3 | wire), out),
            _ => varint(number << 3 | wire, out),
        }
        match wire {
            0 => match rng.below(12) {
                0 => out.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]),
                1 => out.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]),
                2 => out.extend_from_slice(&[0x80, 0x80, 0x00]),
                3 => out.push(0x80),
                4 => varint(rng.next(), out),
                _ => varint(rng.below(700) as u64, out),
            },
            1 => out.extend_from_slice(&random_bytes(rng, 8)[..]),
            5 => out.extend_from_slice(&random_bytes(rng, 4)[..]),
            2 => {
                let mut payload = Vec::new();
                match rng.below(10) {
                    0..=4 if depth > 0 => random_wire(rng, depth - 1, &mut payload),
                    5 | 6 => payload.extend_from_slice(rng.pick(TEXTS).as_bytes()),
                    7 => payload = random_bytes(rng, 12),
                    _ => payload.extend_from_slice(rng.pick(TEXTS).as_bytes()),
                }
                match rng.below(16) {
                    0 => varint(payload.len() as u64 + 1 + rng.below(3) as u64, out),
                    1 => varint(payload.len().saturating_sub(1) as u64, out),
                    2 => varint(u64::MAX - rng.below(3) as u64, out),
                    _ => varint(payload.len() as u64, out),
                }
                out.extend_from_slice(&payload);
            }
            3 => {
                if depth > 0 {
                    random_wire(rng, depth - 1, out);
                }
                let close = if rng.below(6) == 0 { number + 1 } else { number };
                if rng.below(8) != 0 {
                    varint(close << 3 | 4, out);
                }
            }
            _ => {}
        }
    }
}

fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    match rng.below(7) {
        0 if !out.is_empty() => {
            let at = rng.below(out.len());
            out[at] ^= 1 << rng.below(8);
        }
        1 if !out.is_empty() => out.truncate(rng.below(out.len())),
        2 => {
            let at = rng.below(out.len() + 1);
            out.insert(at, rng.next() as u8);
        }
        3 if !out.is_empty() => {
            let at = rng.below(out.len());
            out[at] = rng.next() as u8;
        }
        4 => random_wire(rng, 2, &mut out),
        5 => {
            let mut prefix = Vec::new();
            random_wire(rng, 2, &mut prefix);
            prefix.extend_from_slice(&out);
            out = prefix;
        }
        _ => {
            // The message twice: scalars keep the last value, messages merge, repeated fields append.
            let copy = out.clone();
            out.extend_from_slice(&copy);
        }
    }
    out
}

/// `levels` nested length-delimited fields numbered `number` around `leaf`.
fn nested(number: u64, levels: usize, leaf: &[u8]) -> Vec<u8> {
    let mut body = leaf.to_vec();
    for _ in 0..levels {
        let mut outer = Vec::new();
        varint(number << 3 | 2, &mut outer);
        varint(body.len() as u64, &mut outer);
        outer.extend_from_slice(&body);
        body = outer;
    }
    body
}

/// `levels` nested groups numbered `number` around `leaf`.
fn nested_groups(number: u64, levels: usize, leaf: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..levels {
        varint(number << 3 | 3, &mut out);
    }
    out.extend_from_slice(leaf);
    for _ in 0..levels {
        varint(number << 3 | 4, &mut out);
    }
    out
}

/// Inputs around the recursion budget of 100 and other fixed boundaries.
fn crafted(cases: &mut Vec<(&'static str, &'static str, Vec<u8>)>) {
    for levels in [1usize, 2, 49, 50, 51, 98, 99, 100, 101, 102, 150] {
        // ListValue.values = 1 (Value), Value.list_value = 6 (ListValue): two messages per pair.
        let mut body = Vec::new();
        for i in 0..levels {
            let number = if (levels - 1 - i) % 2 == 0 { 1 } else { 6 };
            body = nested(number, 1, &body);
        }
        cases.push(("recursion", "google.protobuf.ListValue", body));
        // Struct.fields = 1 (map entry), entry value = 2 (Value), Value.struct_value = 5 (Struct).
        let mut body = Vec::new();
        for i in 0..levels {
            let number = [1u64, 2, 5][(levels - 1 - i) % 3];
            body = nested(number, 1, &body);
        }
        cases.push(("recursion", "google.protobuf.Struct", body));
        // Unknown groups and unknown fields at each depth.
        cases.push(("recursion", "google.pubsub.v1.Topic", nested_groups(500, levels, &[])));
        cases.push(("recursion", "google.pubsub.v1.Topic", nested_groups(500, levels, &[0x08, 0x01])));
        cases.push(("recursion", "google.protobuf.ListValue", {
            let mut body = vec![0xa0, 0x1f, 0x01]; // unknown varint field 500
            for i in 0..levels {
                let number = if (levels - 1 - i) % 2 == 0 { 1 } else { 6 };
                body = nested(number, 1, &body);
            }
            body
        }));
    }
    for name in ["google.pubsub.v1.Topic", "google.pubsub.v1.Subscription", "google.pubsub.v1.PublishRequest"] {
        for bytes in [
            vec![],
            vec![0x00],
            vec![0x06],
            vec![0x07],
            vec![0x0c],
            vec![0x0b, 0x0c],
            vec![0x0b, 0x14],
            vec![0x0b],
            vec![0x80],
            vec![0xff, 0xff, 0xff, 0xff, 0x0f],
            vec![0xff, 0xff, 0xff, 0xff, 0x1f],
            vec![0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f],
            vec![0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
            vec![0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02],
            vec![0x0a, 0x01],
            vec![0x0a, 0x02, 0xc3],
            vec![0x0a, 0x03, 0xed, 0xa0, 0x80],
            vec![0x0a, 0x04, 0xf4, 0x90, 0x80, 0x80],
            vec![0x0a, 0x02, 0xc0, 0x80],
            vec![0x0a, 0x01, 0x00],
            vec![0x08, 0x01],
            vec![0x0d, 0x01, 0x02, 0x03],
            vec![0x09, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
            vec![0x12, 0x00],
            vec![0x10, 0x00],
            vec![0x10, 0x02, 0x08, 0x01],
            vec![0x15, 0x02, 0x08, 0x01, 0x00],
            vec![0x12, 0x04, 0x0a, 0x05, 0x61, 0x62],
        ] {
            cases.push(("boundary", name, bytes));
        }
    }
    // Packed and unpacked repeated int32 (StreamingPullRequest.modify_deadline_seconds = 3).
    for bytes in [
        vec![0x18, 0x0a, 0x18, 0x14],
        vec![0x1a, 0x03, 0x0a, 0x80, 0x01],
        vec![0x1a, 0x00],
        vec![0x1a, 0x02, 0x80],
        vec![0x1a, 0x01, 0x80, 0x01],
        vec![0x1d, 0x01, 0x02, 0x03, 0x04],
        vec![0x18, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
    ] {
        cases.push(("boundary", "google.pubsub.v1.StreamingPullRequest", bytes));
    }
}

fn sorted(bytes: &[u8]) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v.sort_unstable();
    v
}

pub fn run_diff_pubsub_pb(c_cli: &str) {
    let mut rng = Rng(0x5eed_0f_9b5b_0002);

    // Phase 1: the C builder and encoder produce messages; prost must read each one, and write
    // the same bytes back when no map holds more than one entry.
    let mut generated: Vec<(&'static str, bool)> = Vec::new();
    let mut requests = Vec::new();
    for name in TYPE_NAMES {
        for i in 0..160 {
            let exact = i % 2 == 0;
            generated.push((name, exact));
            requests.push(format!("PBGEN\t{name}\t{}\t{}", rng.next(), u8::from(exact)));
        }
    }
    let lines = exchange(c_cli, requests);
    let mut encoded: Vec<(&'static str, Vec<u8>)> = Vec::new();
    let mut built_exact = 0usize;
    for (i, line) in lines.iter().enumerate() {
        let (name, exact) = generated[i];
        let bytes = line
            .strip_prefix("OK\t")
            .and_then(unhex)
            .unwrap_or_else(|| panic!("Pub/Sub protobuf: PBGEN {name} case {i} answered {line}"));
        let back = reference(name, &bytes)
            .unwrap_or_else(|e| panic!("Pub/Sub protobuf: prost refuses the C encoding of {name} case {i}: {e}\n  bytes: {}", hex(&bytes)));
        if exact {
            assert_eq!(hex(&back), hex(&bytes), "Pub/Sub protobuf: {name} case {i}: prost re-encodes the C bytes differently");
            built_exact += 1;
        } else {
            assert_eq!(sorted(&back), sorted(&bytes), "Pub/Sub protobuf: {name} case {i}: prost's re-encoding is not a permutation of the C bytes");
        }
        encoded.push((name, bytes));
    }

    // Phase 2: decode and re-encode valid, mutated, random and crafted inputs.
    let mut cases: Vec<(&'static str, &'static str, Vec<u8>)> = Vec::new();
    for (name, bytes) in &encoded {
        cases.push(("round trip", name, bytes.clone()));
        for _ in 0..3 {
            cases.push(("mutated", name, mutate(&mut rng, bytes)));
        }
    }
    for name in TYPE_NAMES {
        for _ in 0..250 {
            let mut bytes = Vec::new();
            random_wire(&mut rng, 4, &mut bytes);
            cases.push(("random wire", name, bytes));
        }
    }
    crafted(&mut cases);
    let requests = cases.iter().map(|(_, name, bytes)| format!("PBDEC\t{name}\t{}", hex(bytes))).collect();
    let lines = exchange(c_cli, requests);
    let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut permuted = 0usize;
    for (i, got) in lines.iter().enumerate() {
        let (label, name, bytes) = &cases[i];
        let want = reference(name, bytes);
        let fail = |why: &str| -> ! {
            panic!(
                "Pub/Sub protobuf {label} divergence on case {i} ({name}): {why}\n  input: {}\n  C   : {}\n  Rust: {}",
                hex(bytes),
                match got.strip_prefix("ERR\t").and_then(unhex) {
                    Some(text) => format!("ERR {}", String::from_utf8_lossy(&text)),
                    None => got.chars().take(2000).collect(),
                },
                match &want {
                    Ok(enc) => format!("OK {}", hex(enc)),
                    Err(e) => format!("ERR {e}"),
                }
            )
        };
        match &want {
            Err(text) => {
                if *got != format!("ERR\t{}", hex(text.as_bytes())) {
                    fail("prost refuses the input");
                }
            }
            Ok(enc) => {
                let Some(c_bytes) = got.strip_prefix("OK\t").and_then(unhex) else { fail("prost accepts the input") };
                if c_bytes != *enc {
                    let again = reference(name, &c_bytes);
                    let same = sorted(&c_bytes) == sorted(enc)
                        && again.as_ref().is_ok_and(|b| sorted(b) == sorted(enc));
                    if !same {
                        fail("the encodings differ by more than map order");
                    }
                    permuted += 1;
                }
            }
        }
        let entry = counts.entry(label).or_default();
        entry.0 += 1;
        entry.1 += usize::from(want.is_err());
    }
    let summary = counts
        .iter()
        .map(|(k, (all, refused))| format!("{k} {all} ({refused} refused)"))
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "[diff-oracle] Pub/Sub protobuf codec ({} message types; {} built messages read by prost, {built_exact} byte-identical after prost re-encodes them; {} decode cases: {summary}; {permuted} accepted encodings differ from prost's only in map order) matched `fireemu_proto_pubsub` (prost) 100% (0 divergences).",
        TYPE_NAMES.len(),
        encoded.len(),
        lines.len()
    );
}
