//! Realtime Database unit 1: keys, the key order, paths, numbers, push ids, server values and the multipath update
//! check, against `fireemu_core_database`. The C side is `femu_cli diff-rtdb` (tools/femu_cli_rtdb.inc).

use std::cmp::Ordering;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use fireemu_core_database::key::{key_as_int, name_compare, utf16_cmp, validate_key};
use fireemu_core_database::push_id::PushIdGenerator;
use fireemu_core_database::server_value::resolve;
use fireemu_core_database::{Json, Limits, Node, Number, Path, ServerValueContext, Tree};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ord(o: Ordering) -> i32 {
    match o {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

fn kind_name(result: Result<(), fireemu_core_database::DatabaseError>) -> String {
    match result {
        Ok(()) => "Ok".to_owned(),
        Err(e) => format!("{:?}", e.kind),
    }
}

fn num_text(n: Number) -> String {
    match n {
        Number::Int(i) => format!("i:{i}"),
        Number::Double(d) => format!("d:{:016x}", d.to_bits()),
    }
}

fn path_answer(result: fireemu_core_database::Result<Path>) -> String {
    match result {
        Err(e) => format!("{:?}", e.kind),
        Ok(p) => format!(
            "Ok\t{}\t{}\t{}\t{}\t{}",
            hex(p.to_string().as_bytes()),
            p.depth(),
            p.byte_len(),
            u8::from(p.is_info()),
            u8::from(p.is_priority())
        ),
    }
}

/// Keys whose pairs probe every branch of `name_compare`: integer bounds, leading zeros, signs, strings, and the
/// UTF-16 order against the code point order.
fn interesting_keys() -> Vec<String> {
    let mut keys: Vec<String> = [
        "0", "1", "-1", "-0", "00", "-00", "000", "01", "001", "007", "7", "9", "10", "99", "100",
        "2147483646", "2147483647", "2147483648", "-2147483647", "-2147483648", "-2147483649",
        "02147483647", "-02147483648", "00000000002147483647", "00000000002147483648", "9999999999",
        "-9999999999", "10000000000", "12345678901", "4294967296", "+1", "+0", "--1", "-", "1-", " 1", "1 ",
        "1a", "a1", "0x1", "1e3", "1.5", "a", "A", "b", "Z", "_", "~", "aa", "ab", "a b", "with space",
        "\u{7f}x", "\u{80}", "\u{9f}", "\u{a0}", "\u{ff}", "\u{100}", "\u{7ff}", "\u{800}", "\u{d7ff}",
        "\u{e000}", "\u{f8ff}", "\u{ff61}", "\u{fffd}", "\u{ffff}", "\u{10000}", "\u{1f600}", "\u{10ffff}",
        "a\u{1f600}", "a\u{ffff}", "a\u{e000}", "\u{1f600}a", "\u{ff61}a", "日本語", "日本", "\u{ff11}",
        "\u{0661}", "Ａ", "あ", "ア",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    keys.push("a".repeat(768));
    keys.push(format!("{}1", "0".repeat(100)));
    keys.push(format!("-{}2147483648", "0".repeat(64)));
    keys
}

fn random_key(rng: &mut Rng) -> String {
    const ALPHABET: &[&str] = &[
        "0", "1", "2", "9", "-", "+", "a", "Z", "_", " ", "\u{80}", "\u{ff61}", "\u{e000}", "\u{1f600}",
        "\u{10000}", "\u{d7ff}", "日",
    ];
    let len = rng.below(12) as usize;
    (0..len).map(|_| *rng.pick(ALPHABET)).collect()
}

fn random_bytes(rng: &mut Rng) -> Vec<u8> {
    const BYTES: &[u8] = &[
        b'0', b'1', b'-', b'a', b'.', b'$', b'#', b'[', b']', b'/', 0x00, 0x1f, 0x7f, 0x80, 0xbf, 0xc2, 0xc0,
        0xe3, 0xed, 0xa0, 0xf0, 0xf4, 0x90, 0xff, 0x9f,
    ];
    let len = rng.below(10) as usize;
    (0..len).map(|_| *rng.pick(BYTES)).collect()
}

fn path_samples(rng: &mut Rng) -> Vec<Vec<u8>> {
    let segs: Vec<String> = vec![
        "".into(), "a".into(), "b".into(), ".info".into(), ".priority".into(), ".value".into(), ".sv".into(),
        "a.b".into(), "a$".into(), "#".into(), "[".into(), "x]".into(), "\u{0}".into(), "\u{1f}".into(),
        "\u{7f}".into(), "日本".into(), "\u{1f600}".into(), ".infox".into(), "-1".into(), "a".repeat(383),
        "b".repeat(384), "a".repeat(768), "a".repeat(767), "あ".repeat(256), "あ".repeat(255),
    ];
    let mut out = Vec::new();
    for s in ["", "/", "//", "/a//b/", "a/b", ".info", "/.info/x", "/.info/.priority", "/a/.priority",
        "/.priority", "/.priority/a", "/a/.info", "/.info/.info"] {
        out.push(s.as_bytes().to_vec());
    }
    for _ in 0..3000 {
        let n = rng.below(5) as usize;
        let mut text = String::new();
        if rng.below(2) == 0 {
            text.push('/');
        }
        for i in 0..n {
            if i > 0 {
                for _ in 0..=rng.below(2) {
                    text.push('/');
                }
            }
            text.push_str(rng.pick(&segs));
        }
        if rng.below(3) == 0 {
            text.push('/');
        }
        out.push(text.into_bytes());
    }
    // Many one-byte keys around the 768-byte limit.
    for keys in [383usize, 384, 385] {
        out.push(vec!["k"; keys].join("/").into_bytes());
    }
    for _ in 0..500 {
        out.push(random_bytes(rng));
    }
    out
}

fn number_pool() -> Vec<Number> {
    let mut pool: Vec<Number> = [0i64, 1, -1, 2, 7, -8, 11, i64::MAX, i64::MIN, i64::MAX - 1, i64::MIN + 1,
        1 << 53, (1 << 53) + 1, -(1 << 53) - 1, 1 << 60, (1 << 60) + 1, 1_792_408_481_564]
        .iter()
        .map(|i| Number::Int(*i))
        .collect();
    for d in [0.0f64, -0.0, 0.5, -0.5, 1.0, -1.0, 1.5, -1.5, 2.5, 1e300, -1e300, f64::MAX, f64::MIN,
        f64::MIN_POSITIVE, 4.9e-324, -4.9e-324, 9_223_372_036_854_775_808.0, -9_223_372_036_854_775_808.0,
        9.3e18, -9.3e18, 9_007_199_254_740_992.0, 9_007_199_254_740_993.0, 1_152_921_504_606_846_976.0,
        9_223_372_036_854_774_784.0, -9_223_372_036_854_777_856.0, 0.1, 1e-300, 1e308] {
        pool.push(Number::from_f64(d).unwrap());
    }
    pool
}

fn random_number(rng: &mut Rng) -> Number {
    match rng.below(3) {
        0 => Number::Int(rng.next() as i64),
        1 => Number::Int((rng.next() as i64) >> rng.below(63)),
        _ => loop {
            let d = f64::from_bits(rng.next());
            if d.is_finite() {
                break Number::Double(d);
            }
        },
    }
}

/// One `.sv` value as Json and as the C description.
fn sv_cases(rng: &mut Rng) -> Vec<(Json, String)> {
    let nums = number_pool();
    let mut cases = vec![
        (Json::string("timestamp"), format!("t:{}", hex(b"timestamp"))),
        (Json::string("Timestamp"), format!("t:{}", hex(b"Timestamp"))),
        (Json::string("timestam"), format!("t:{}", hex(b"timestam"))),
        (Json::string("timestamps"), format!("t:{}", hex(b"timestamps"))),
        (Json::string(""), "t:".to_owned()),
        (Json::string("increment"), format!("t:{}", hex(b"increment"))),
        (Json::Null, "n".to_owned()),
        (Json::Bool(true), "b".to_owned()),
        (Json::Array(vec![]), "a".to_owned()),
        (Json::object(Vec::<(&str, Json)>::new()), "o:0:-".to_owned()),
        (Json::object([("increment", Json::Null)]), "o:1:n".to_owned()),
        (Json::object([("increment", Json::Bool(false))]), "o:1:b".to_owned()),
        (Json::object([("increment", Json::string("1"))]), "o:1:t".to_owned()),
        (Json::object([("increment", Json::Array(vec![]))]), "o:1:a".to_owned()),
        (Json::object([("increment", Json::object([("x", Json::int(1))]))]), "o:1:o".to_owned()),
        (Json::object([("other", Json::int(1))]), "o:1:-".to_owned()),
        (Json::object([("increment", Json::int(1)), ("x", Json::int(1))]), "o:2:v:i:1".to_owned()),
    ];
    for n in nums.iter().copied().chain((0..40).map(|_| random_number(rng))) {
        cases.push((Json::Number(n), format!("v:{}", num_text(n))));
        cases.push((Json::object([("increment", Json::Number(n))]), format!("o:1:v:{}", num_text(n))));
    }
    cases
}

pub fn run_diff_rtdb(c_cli: &str) {
    let mut rng = Rng(0x5eed_0dbd_1234_5678);
    let limits = Limits::default();
    let mut requests: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();

    // Keys: every pair of the interesting keys, random pairs, and bytes that are not UTF-8.
    let keys = interesting_keys();
    let mut key_pairs: Vec<(String, String)> = Vec::new();
    for a in &keys {
        for b in &keys {
            key_pairs.push((a.clone(), b.clone()));
        }
    }
    for _ in 0..20000 {
        key_pairs.push((random_key(&mut rng), random_key(&mut rng)));
    }
    let int_text = |k: &str| key_as_int(k).map_or("-".to_owned(), |v| v.to_string());
    for (a, b) in &key_pairs {
        requests.push(format!("K\t{}\t{}", hex(a.as_bytes()), hex(b.as_bytes())));
        expected.push(format!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            kind_name(validate_key(a)),
            int_text(a),
            kind_name(validate_key(b)),
            int_text(b),
            ord(name_compare(a, b)),
            ord(utf16_cmp(a, b))
        ));
    }
    let key_lines = requests.len();
    // Bytes: the reference holds only UTF-8, so the rest must be an invalid non-integer key in C.
    let mut byte_keys: Vec<Vec<u8>> = Vec::new();
    for _ in 0..3000 {
        byte_keys.push(random_bytes(&mut rng));
    }
    let byte_start = requests.len();
    for k in &byte_keys {
        requests.push(format!("K\t{}\t{}", hex(k), hex(b"a")));
        expected.push(match std::str::from_utf8(k) {
            Ok(s) => format!(
                "{}\t{}\tOk\t-\t{}\t{}",
                kind_name(validate_key(s)),
                int_text(s),
                ord(name_compare(s, "a")),
                ord(utf16_cmp(s, "a"))
            ),
            Err(_) => "INVALID-UTF8".to_owned(),
        });
    }
    let byte_end = requests.len();

    // Paths, and joins of parsed bases with relative paths.
    let paths = path_samples(&mut rng);
    for p in &paths {
        requests.push(format!("P\t{}", hex(p)));
        expected.push(match std::str::from_utf8(p) {
            Ok(s) => path_answer(Path::parse(s, &limits)),
            Err(_) => "INVALID-UTF8".to_owned(),
        });
    }
    let bases: Vec<&str> = vec!["", "/a", "/a/b", "/.info", "/a/.priority", "/.priority"];
    let mut joins = 0usize;
    for base in &bases {
        let base_path = Path::parse(base, &limits).unwrap();
        for rel in paths.iter().take(600) {
            let Ok(rel_text) = std::str::from_utf8(rel) else { continue };
            requests.push(format!("J\t{}\t{}", hex(base.as_bytes()), hex(rel)));
            expected.push(path_answer(
                Path::parse(rel_text, &limits).and_then(|r| Path::parse(&base_path.join(&r).to_string(), &limits)),
            ));
            joins += 1;
        }
    }

    // Numbers: every pair of the pool and random pairs.
    let pool = number_pool();
    let mut num_pairs: Vec<(Number, Number)> = Vec::new();
    for a in &pool {
        for b in &pool {
            num_pairs.push((*a, *b));
        }
    }
    for _ in 0..20000 {
        num_pairs.push((random_number(&mut rng), random_number(&mut rng)));
    }
    for (a, b) in &num_pairs {
        requests.push(format!("N\t{}\t{}", num_text(*a), num_text(*b)));
        expected.push(format!(
            "{}\t{}\t{}",
            ord(a.total_cmp(*b)),
            u8::from(a.same_form(*b)),
            num_text(a.increment(*b))
        ));
    }

    // Push ids: random states (exhausted and carrying random parts included) and runs of times.
    let mut push_runs = 0usize;
    for i in 0..2000u64 {
        let last_time = match i % 5 {
            0 => rng.below(1 << 50),
            1 => (1 << 48) - 1 - rng.below(3),
            2 => u64::MAX - rng.below(2),
            3 => rng.below(2000),
            _ => rng.next(),
        };
        let mut random = [0u8; 12];
        for (j, slot) in random.iter_mut().enumerate() {
            *slot = match i % 3 {
                0 => 63,
                1 if j < 6 => rng.below(64) as u8,
                1 => 63,
                _ => rng.below(64) as u8,
            };
        }
        let seed = rng.next();
        let times: Vec<u64> = (0..1 + rng.below(6))
            .map(|_| match rng.below(4) {
                0 => last_time,
                1 => last_time.wrapping_add(rng.below(3)),
                2 => last_time.wrapping_sub(rng.below(3)),
                _ => rng.next() >> rng.below(64),
            })
            .collect();
        let mut gen = PushIdGenerator::from_state(last_time, random, seed);
        let current = gen.current();
        // The oracle runs as a release build, where the time counter wraps at u64::MAX as the C counter does.
        let ids: Vec<String> = times.iter().map(|t| gen.next(*t)).collect();
        let random_hex: String = random.iter().map(|d| format!("{d:02x}")).collect();
        requests.push(format!(
            "G\t{last_time}\t{random_hex}\t{seed}\t{}",
            times.iter().map(u64::to_string).collect::<Vec<_>>().join(",")
        ));
        expected.push(format!("{current}\t{}", ids.join(",")));
        push_runs += 1;
    }

    // Server values: each `.sv` value, with and without a sibling key, against stored values.
    let svs = sv_cases(&mut rng);
    let root = Path::root();
    let mut stored: Vec<(Option<Json>, String)> = vec![(None, "-".to_owned()), (Some(Json::string("x")), "s".to_owned())];
    for n in number_pool().into_iter().chain((0..10).map(|_| random_number(&mut rng))) {
        stored.push((Some(Json::Number(n)), num_text(n)));
    }
    let siblings: Vec<Option<&str>> = vec![None, Some(".priority"), Some(".value"), Some("extra"), Some(".sv2")];
    let mut sv_lines = 0usize;
    for (sv_json, sv_desc) in &svs {
        for (existing, existing_desc) in &stored {
            for sibling in &siblings {
                let now = rng.next() as i64 >> rng.below(64);
                let mut members = vec![(".sv", sv_json.clone())];
                if let Some(key) = sibling {
                    // A `.priority` sibling holds a plain number so that it resolves to itself.
                    members.push((key, Json::int(3)));
                }
                let request = Json::object(members);
                let node = existing.as_ref().map(|j| Node::from_json(j, &root, &limits).unwrap().unwrap());
                let answer = match resolve(&request, node.as_ref(), ServerValueContext { now_millis: now }) {
                    Err(e) => format!("{:?}", e.kind),
                    Ok(Json::Number(n)) => format!("Ok\t{}", num_text(n)),
                    Ok(Json::Object(map)) => match map.get(".value") {
                        Some(Json::Number(n)) => format!("Ok\t{}", num_text(*n)),
                        other => panic!("unexpected resolved value {other:?}"),
                    },
                    Ok(other) => panic!("unexpected resolved value {other:?}"),
                };
                requests.push(format!(
                    "S\t{sv_desc}\t{}\t{existing_desc}\t{now}",
                    sibling.map_or("-".to_owned(), |k| hex(k.as_bytes()))
                ));
                expected.push(answer);
                sv_lines += 1;
            }
        }
    }

    // Multipath updates: the status of setting every path to a number at the root of an empty tree.
    let update_paths = ["a", "b", "a/b", "a/c", "ab", "a!", "a/b/c", "/a//b/", "b/a", ".info/x", "a.b", "c", "a/b!"];
    let mut updates = 0usize;
    for _ in 0..3000 {
        let n = 1 + rng.below(4) as usize;
        let chosen: Vec<&str> = (0..n).map(|_| *rng.pick(&update_paths)).collect();
        let entries: Vec<(String, Json)> = chosen.iter().map(|p| ((*p).to_owned(), Json::int(1))).collect();
        let mut tree = Tree::default();
        let status = kind_name(tree.update(&root, &entries, ServerValueContext { now_millis: 0 }));
        requests.push(format!("D\t{}", chosen.iter().map(|p| hex(p.as_bytes())).collect::<Vec<_>>().join("\t")));
        expected.push(status);
        updates += 1;
    }

    let mut child = Command::new(c_cli)
        .arg("diff-rtdb")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-rtdb");
    let mut stdin = child.stdin.take().unwrap();
    let lines = requests.clone();
    let writer = std::thread::spawn(move || {
        for line in &lines {
            writeln!(stdin, "{line}").unwrap();
        }
    });
    let out = child.wait_with_output().expect("wait femu_cli diff-rtdb");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-rtdb failed: {:?}", out.status);
    let answers: Vec<String> = BufReader::new(&out.stdout[..]).lines().map(Result::unwrap).collect();
    assert_eq!(answers.len(), requests.len(), "femu_cli diff-rtdb answered {} of {} lines", answers.len(), requests.len());
    let mut divergences = 0usize;
    for (i, ((request, want), got)) in requests.iter().zip(&expected).zip(&answers).enumerate() {
        let agrees = if want == "INVALID-UTF8" {
            // Not UTF-8: the C core refuses it as a key (no integer), and as a path.
            if (byte_start..byte_end).contains(&i) {
                got.starts_with("InvalidKey\t-\t")
            } else {
                got == "InvalidKey"
            }
        } else {
            got == want
        };
        if !agrees {
            divergences += 1;
            if divergences <= 20 {
                eprintln!("[diff-oracle] rtdb divergence #{i}: {request}\n  reference: {want}\n  C:         {got}");
            }
        }
    }
    assert_eq!(divergences, 0, "{divergences} RTDB divergences");
    println!(
        "[diff-oracle] RTDB keys ({key_lines} name_compare pairs, {} byte keys), paths ({} parses, {joins} joins), numbers ({} pairs), push ids ({push_runs} runs), server values ({sv_lines}), multipath updates ({updates}) matched `fireemu_core_database` 100% (0 divergences).",
        byte_end - byte_start,
        paths.len(),
        num_pairs.len()
    );
}
