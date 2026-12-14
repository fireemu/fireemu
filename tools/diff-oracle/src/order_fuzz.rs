//! Firestore value order on generated values: C's order keys against the reference's `Value::canonical_cmp`.
//!
//! `run_diff_order_and_wire` compares every pair of a hand-picked corpus. This mode generates nested values
//! from a seed and, for half of the pairs, compares a value with a small change of itself (one ulp, one
//! character, one element), where an order key is most likely to tie or break a tie the wrong way.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use fireemu_core_firestore::value::{GeoPoint, Timestamp, Value};
use prost::Message;

use crate::{encode_pb_value, to_hex, XorShift64};

const MIN_SECONDS: i64 = -62_135_596_800; // 0001-01-01T00:00:00Z
const MAX_SECONDS: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
const MAP_KEYS: [&str; 8] = ["a", "b", "aa", "ab", "z", "\u{e9}", "\u{FF10}", "\u{1F600}"];

struct Gen(XorShift64);

impl Gen {
    fn below(&mut self, n: u64) -> u64 {
        self.0.next() % n
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }

    fn char(&mut self) -> char {
        let cp = match self.below(8) {
            0 => self.below(0x20) as u32,                    // NUL and controls
            1 | 2 => 0x20 + self.below(0x5F) as u32,         // printable ASCII
            3 => 0x80 + self.below(0x780) as u32,            // two bytes
            4 => 0x800 + self.below(0xD800 - 0x800) as u32,  // three bytes below the surrogates
            5 => 0xE000 + self.below(0x2000) as u32,         // three bytes above them: after astral in UTF-16
            _ => 0x10000 + self.below(0x10_0000) as u32,     // four bytes
        };
        char::from_u32(cp).unwrap_or('?')
    }

    fn string(&mut self) -> String {
        let n = self.below(7);
        (0..n).map(|_| self.char()).collect()
    }

    fn bytes(&mut self) -> Vec<u8> {
        let n = self.below(9) as usize;
        (0..n)
            .map(|_| match self.below(4) {
                0 => 0x00,
                1 => 0xFF,
                _ => self.0.next() as u8,
            })
            .collect()
    }

    fn integer(&mut self) -> i64 {
        let pivots = [0i64, 1, -1, 1 << 52, -(1 << 52), 1 << 53, -(1 << 53), i64::MAX, i64::MIN, 1 << 62, -(1 << 62)];
        match self.below(5) {
            0 => self.0.next() as i64,
            1 => self.below(201) as i64 - 100,
            2 => {
                // Every magnitude from 2^50 to 2^63, where an integer stops being an exact double.
                let bits = 50 + self.below(13) as u32;
                let v = (1i64 << bits) | (self.0.next() as i64 & ((1i64 << bits) - 1));
                if self.below(2) == 0 { v } else { -v }
            }
            _ => self.pick(&pivots).wrapping_add(self.below(5) as i64 - 2),
        }
    }

    fn double(&mut self) -> f64 {
        let specials = [
            f64::NAN,
            f64::from_bits(0x7ff8_0000_0000_0001),
            f64::from_bits(0xfff8_dead_beef_0001),
            f64::INFINITY,
            f64::NEG_INFINITY,
            0.0,
            -0.0,
            f64::MIN_POSITIVE,
            -f64::MIN_POSITIVE,
            f64::from_bits(1),
            -f64::from_bits(1),
            f64::MAX,
            f64::MIN,
            9_223_372_036_854_775_808.0,
            -9_223_372_036_854_775_808.0,
            9_007_199_254_740_992.0,
            -9_007_199_254_740_992.0,
        ];
        match self.below(5) {
            0 => self.pick(&specials),
            1 => f64::from_bits(self.0.next()),
            2 => self.integer() as f64,
            3 => (self.below(2001) as f64 - 1000.0) / 8.0,
            _ => {
                let x = self.integer() as f64;
                if self.below(2) == 0 { x.next_up() } else { x.next_down() }
            }
        }
    }

    fn timestamp(&mut self) -> Timestamp {
        let seconds = match self.below(3) {
            0 => MIN_SECONDS + self.below(3) as i64,
            1 => MAX_SECONDS - self.below(3) as i64,
            _ => MIN_SECONDS + (self.0.next() % (MAX_SECONDS - MIN_SECONDS + 1) as u64) as i64,
        };
        let nanos = match self.below(3) {
            0 => 0,
            1 => 999_999_999,
            _ => self.below(1_000_000_000) as u32,
        };
        Timestamp::new(seconds, nanos).expect("timestamp in range")
    }

    fn geo(&mut self) -> GeoPoint {
        let lat = self.pick(&[-90.0, 90.0, 0.0, -0.0, 45.5, -45.5, 1e-300]);
        let lng = self.pick(&[-180.0, 180.0, 0.0, -0.0, 120.25, -120.25, 1e-300]);
        GeoPoint::new(lat, lng).expect("geo point in range")
    }

    fn reference(&mut self) -> String {
        let mut path = String::from("projects/p/databases/(default)/documents");
        for _ in 0..(1 + self.below(4)) {
            path.push('/');
            path.push_str(self.pick(&["c", "d", "c2", "a\u{e9}", "\u{FF10}", "\u{1F600}", "x/y"]));
        }
        path
    }

    fn value(&mut self, depth: u32) -> Value {
        let kinds = if depth == 0 { 10 } else { 12 };
        let kind = self.below(kinds);
        self.value_of(kind, depth)
    }

    /// A value of one kind (the order of KINDS); containers hold values up to `depth - 1` deep.
    fn value_of(&mut self, kind: u64, depth: u32) -> Value {
        match kind {
            0 => Value::Null,
            1 => Value::Boolean(self.below(2) == 0),
            2 => Value::Integer(self.integer()),
            3 => Value::Double(self.double()),
            4 => Value::Timestamp(self.timestamp()),
            5 => Value::String(self.string()),
            6 => Value::Bytes(self.bytes()),
            7 => Value::Reference(self.reference()),
            8 => Value::GeoPoint(self.geo()),
            9 => Value::Vector((0..self.below(4)).map(|_| self.double()).collect()),
            10 => Value::Array((0..self.below(4)).map(|_| self.value(depth - 1)).collect()),
            _ => {
                let mut map = BTreeMap::new();
                for _ in 0..self.below(4) {
                    map.insert(self.pick(&MAP_KEYS).to_string(), self.value(depth - 1));
                }
                Value::Map(map)
            }
        }
    }

    /// A small change of `v`, or `v` itself.
    fn nudge(&mut self, v: &Value) -> Value {
        if self.below(8) == 0 {
            return v.clone();
        }
        match v {
            Value::Integer(i) => match self.below(4) {
                0 => Value::Integer(i.wrapping_add(self.below(3) as i64 - 1)),
                1 => Value::Double(*i as f64),
                // The doubles either side of the integer's rounding.
                2 => Value::Double((*i as f64).next_up()),
                _ => Value::Double((*i as f64).next_down()),
            },
            Value::Double(d) => {
                let r = self.below(3);
                if r == 0 && d.is_finite() && d.fract() == 0.0 && d.abs() < 9.2e18 {
                    Value::Integer(*d as i64)
                } else if r == 1 {
                    Value::Double(d.next_up())
                } else {
                    Value::Double(d.next_down())
                }
            }
            Value::String(s) => Value::String(self.edit_string(s)),
            Value::Reference(s) => Value::Reference(self.edit_string(s)),
            Value::Bytes(b) => {
                let mut b = b.clone();
                match self.below(3) {
                    0 => b.push(self.pick(&[0x00, 0x01, 0xFF])),
                    1 => {
                        b.pop();
                    }
                    _ => {
                        if let Some(last) = b.last_mut() {
                            *last = last.wrapping_add(1);
                        }
                    }
                }
                Value::Bytes(b)
            }
            Value::Timestamp(t) => {
                // The same second with nanoseconds one apart or anywhere in the second (every byte of them).
                let nanos = match self.below(3) {
                    0 if t.nanos() < 999_999_999 => t.nanos() + 1,
                    0 => t.nanos() - 1,
                    _ => self.below(1_000_000_000) as u32,
                };
                Value::Timestamp(Timestamp::new(t.seconds(), nanos).expect("timestamp"))
            }
            Value::Vector(xs) => {
                let mut xs = xs.clone();
                if xs.is_empty() || self.below(2) == 0 {
                    xs.push(self.double());
                } else {
                    let last = xs.len() - 1;
                    xs[last] = xs[last].next_up();
                }
                Value::Vector(xs)
            }
            Value::Array(xs) => {
                let mut xs = xs.clone();
                match self.below(3) {
                    0 => xs.push(self.value(1)),
                    1 => {
                        xs.pop();
                    }
                    _ => {
                        if !xs.is_empty() {
                            let i = self.below(xs.len() as u64) as usize;
                            xs[i] = self.nudge(&xs[i]);
                        }
                    }
                }
                Value::Array(xs)
            }
            Value::Map(m) => {
                let mut m = m.clone();
                let key = self.pick(&MAP_KEYS).to_string();
                match self.below(3) {
                    0 => {
                        m.insert(key, self.value(1));
                    }
                    1 => {
                        m.remove(&key);
                    }
                    _ => {
                        if let Some((k, v)) = m.iter().next().map(|(k, v)| (k.clone(), v.clone())) {
                            m.insert(k, self.nudge(&v));
                        }
                    }
                }
                Value::Map(m)
            }
            _ => self.value(2),
        }
    }

    fn edit_string(&mut self, s: &str) -> String {
        let mut chars: Vec<char> = s.chars().collect();
        match self.below(3) {
            0 => chars.push(self.char()),
            1 => {
                chars.pop();
            }
            _ => {
                if chars.is_empty() {
                    chars.push(self.char());
                } else {
                    let i = self.below(chars.len() as u64) as usize;
                    chars[i] = self.char();
                }
            }
        }
        chars.into_iter().collect()
    }
}

fn sign(o: Ordering) -> i32 {
    match o {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

/// `order-fuzz <femu_cli> [--seeds 1,2,3] [--pairs N]`
/// The kinds a PICT row names, in the order `Gen::value_of` takes them.
const KINDS: [&str; 12] =
    ["Null", "Boolean", "Integer", "Double", "Timestamp", "String", "Bytes", "Reference", "GeoPoint", "Vector", "Array", "Map"];

/// Pairs for each row of a PICT table (verification/pict/order-value-pairs.tsv): TypeA, TypeB, Nearness
/// (independent, nudged, same) and Depth. Each row gives `per_row` pairs from a seed of its own.
fn pict_cases(path: &str, per_row: usize) -> Vec<(Value, Value)> {
    let text = std::fs::read_to_string(path).expect("read the PICT table");
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().expect("PICT header").split('\t').collect();
    let col = |name: &str| header.iter().position(|h| *h == name).unwrap_or_else(|| panic!("PICT column {name}"));
    let (ta, tb, near, depth) = (col("TypeA"), col("TypeB"), col("Nearness"), col("Depth"));
    let kind = |name: &str| KINDS.iter().position(|k| *k == name).unwrap_or_else(|| panic!("PICT kind {name}")) as u64;
    let mut cases = Vec::new();
    for (row, line) in lines.filter(|l| !l.is_empty()).enumerate() {
        let f: Vec<&str> = line.split('\t').collect();
        let d: u32 = f[depth].parse().expect("PICT depth");
        let mut gen = Gen(XorShift64(0xA076_1D64_78BD_642F ^ (row as u64 + 1).wrapping_mul(0x2545_F491_4F6C_DD1D)));
        for _ in 0..per_row {
            let a = gen.value_of(kind(f[ta]), d);
            let b = match f[near] {
                "same" => a.clone(),
                "nudged" => gen.nudge(&a),
                _ => gen.value_of(kind(f[tb]), d),
            };
            cases.push((b.clone(), a.clone()));
            cases.push((a, b));
        }
    }
    cases
}

pub fn run(c_cli: &str, args: &[String]) {
    let mut seeds: Vec<u64> = vec![1, 2, 3, 4, 5];
    let mut pairs = 20_000usize;
    let mut pict: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pict" => {
                pict = Some(args[i + 1].clone());
                i += 2;
            }
            "--seeds" => {
                seeds = args[i + 1].split(',').map(|s| s.parse().expect("seed")).collect();
                i += 2;
            }
            "--pairs" => {
                pairs = args[i + 1].parse().expect("pairs");
                i += 2;
            }
            other => panic!("unknown order-fuzz argument {other}"),
        }
    }
    let mut failures = 0usize;
    // With --pict, one run over the table's rows (seed 0 names it in the report) instead of the random seeds.
    let runs: Vec<u64> = if pict.is_some() { vec![0] } else { seeds };
    for seed in runs {
        let mut nudged = 0usize;
        let cases: Vec<(Value, Value)> = if let Some(path) = &pict {
            pict_cases(path, 20)
        } else {
            let mut gen = Gen(XorShift64(0x9E37_79B9_7F4A_7C15 ^ seed.wrapping_mul(0x2545_F491_4F6C_DD1D)));
            let mut cases: Vec<(Value, Value)> = Vec::with_capacity(pairs);
            while cases.len() < pairs {
                let a = gen.value(3);
                let b = if gen.below(2) == 0 {
                    nudged += 1;
                    gen.nudge(&a)
                } else {
                    gen.value(3)
                };
                cases.push((b.clone(), a.clone()));
                cases.push((a, b));
            }
            cases
        };
        let lines: Vec<String> = cases
            .iter()
            .map(|(a, b)| {
                format!("{}\t{}", to_hex(&encode_pb_value(a).encode_to_vec()), to_hex(&encode_pb_value(b).encode_to_vec()))
            })
            .collect();
        let mut child = Command::new(c_cli)
            .arg("diff-pb-order")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn femu_cli diff-pb-order");
        let mut stdin = child.stdin.take().expect("stdin");
        let writer = std::thread::spawn(move || {
            for line in lines {
                writeln!(stdin, "{line}").expect("write pair");
            }
        });
        let out = child.wait_with_output().expect("wait femu_cli diff-pb-order");
        writer.join().expect("writer");
        assert!(out.status.success(), "femu_cli diff-pb-order exited with {}", out.status);
        let answers: Vec<String> = BufReader::new(&out.stdout[..]).lines().map(|l| l.expect("line")).collect();
        assert_eq!(answers.len(), cases.len(), "femu_cli answered {} of {} pairs", answers.len(), cases.len());
        let mut seed_failures = 0usize;
        let mut ties = 0usize;
        for ((a, b), answer) in cases.iter().zip(&answers) {
            let parts: Vec<&str> = answer.split('\t').collect();
            let want = sign(a.canonical_cmp(b));
            if want == 0 {
                ties += 1;
            }
            let got = if parts[0] == "OK" { parts[1].parse::<i32>().expect("cmp").signum() } else { 99 };
            if got != want {
                seed_failures += 1;
                if seed_failures <= 5 {
                    eprintln!("[order-fuzz] seed {seed}: C {answer} Rust {want}\n  left  = {a:?}\n  right = {b:?}");
                }
            }
        }
        if let Some(path) = &pict {
            println!("[diff-oracle] order-fuzz {path}: {} pairs ({ties} equal), {seed_failures} differences", cases.len());
        } else {
            println!(
                "[diff-oracle] order-fuzz seed {seed}: {} pairs ({nudged} nudged values, {ties} equal), {seed_failures} differences",
                cases.len()
            );
        }
        failures += seed_failures;
    }
    if failures > 0 {
        eprintln!("[diff-oracle] order-fuzz: {failures} differences");
        std::process::exit(1);
    }
}
