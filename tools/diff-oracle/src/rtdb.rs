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
    run_diff_rtdb_tree(c_cli);
    run_diff_rtdb_query(c_cli);
    run_diff_rtdb_json(c_cli);
    run_diff_rtdb_regex(c_cli);
}

// --- Unit 2: the tree, through the script of native/rtdb/femu_rtdb_script.h ---

use fireemu_core_database::server_value::has_server_value;
use fireemu_core_database::{Content, Format, Leaf, Priority};

fn esc(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

fn num_script(n: Number) -> String {
    match n {
        Number::Int(i) => i.to_string(),
        Number::Double(d) => format!("D{:016x}", d.to_bits()),
    }
}

/// A value in the script's notation.
fn jt(json: &Json) -> String {
    match json {
        Json::Null => "null".to_owned(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => num_script(*n),
        Json::String(s) => format!("\"{}\"", esc(s.as_bytes())),
        Json::Array(items) => format!("[{}]", items.iter().map(jt).collect::<Vec<_>>().join(",")),
        Json::Object(map) => format!(
            "{{{}}}",
            map.iter().map(|(k, v)| format!("\"{}\":{}", esc(k.as_bytes()), jt(v))).collect::<Vec<_>>().join(",")
        ),
    }
}

#[derive(Clone)]
enum PathArg {
    Parsed(String),
    Keys(Vec<String>),
}

impl PathArg {
    fn keys(keys: &[&str]) -> Self {
        PathArg::Keys(keys.iter().map(|k| (*k).to_owned()).collect())
    }
    fn col(&self) -> String {
        match self {
            PathArg::Parsed(text) => format!("p:{}", esc(text.as_bytes())),
            PathArg::Keys(keys) => format!("k:{}", keys.iter().map(|k| esc(k.as_bytes())).collect::<Vec<_>>().join("/")),
        }
    }
    fn path(&self, limits: &Limits) -> fireemu_core_database::Result<Path> {
        match self {
            PathArg::Parsed(text) => Path::parse(text, limits),
            PathArg::Keys(keys) => Ok(Path::from_keys(keys.iter().cloned())),
        }
    }
}

enum Op {
    New(Option<(usize, usize, usize)>),
    Time(i64),
    Set(PathArg, Json),
    SetChild(PathArg, String, Json),
    Update(PathArg, Vec<(String, Json)>),
    ReplaceRoot(Json),
    Get(PathArg, bool),
    Shallow(PathArg),
    Info(PathArg),
    Keys(PathArg),
    Bytes(PathArg),
    Depth(PathArg),
    FromJson(PathArg, Json),
    WithinLimit(usize, usize, Json),
    HasSv(Json),
    Save,
    View(PathArg, bool),
    Restore,
}

struct Mirror {
    tree: Tree,
    saved: Option<Tree>,
    now: i64,
}

fn priority_text(priority: Option<&Priority>) -> String {
    match priority {
        None => "null".to_owned(),
        Some(p) => jt(&p.to_json()),
    }
}

fn format_of(export: bool) -> Format {
    if export {
        Format::Export
    } else {
        Format::Plain
    }
}

impl Mirror {
    fn new() -> Self {
        Mirror { tree: Tree::default(), saved: None, now: 0 }
    }

    /// The script line of `op` and the reference's answer.
    fn run(&mut self, op: &Op) -> (String, String) {
        let limits = *self.tree.limits();
        let context = ServerValueContext { now_millis: self.now };
        let with_path = |arg: &PathArg, f: &mut dyn FnMut(&Path) -> String| match arg.path(&limits) {
            Ok(path) => f(&path),
            Err(e) => format!("path:{:?}", e.kind),
        };
        let written = |result: fireemu_core_database::Result<Option<Node>>| match result {
            Err(e) => format!("{:?}", e.kind),
            Ok(node) => format!("Ok\t{}", node.map_or("null".to_owned(), |n| jt(&n.to_json(Format::Export)))),
        };
        match op {
            Op::New(custom) => {
                let limits = custom.map_or(Limits::default(), |(d, p, s)| Limits {
                    max_depth: d,
                    max_path_bytes: p,
                    max_string_bytes: s,
                });
                self.tree = Tree::new(limits);
                self.saved = None;
                let line = custom.map_or("N".to_owned(), |(d, p, s)| format!("N\t{d}\t{p}\t{s}"));
                (line, "ok".to_owned())
            }
            Op::Time(now) => {
                self.now = *now;
                (format!("T\t{now}"), "ok".to_owned())
            }
            Op::Set(arg, value) => {
                let tree = &mut self.tree;
                let answer = with_path(arg, &mut |path| written(tree.set(path, value, context)));
                (format!("W\t{}\t{}", arg.col(), jt(value)), answer)
            }
            Op::SetChild(arg, key, value) => {
                let tree = &mut self.tree;
                let answer = with_path(arg, &mut |path| written(tree.set(&path.child(key), value, context)));
                (format!("C\t{}\t{}\t{}", arg.col(), esc(key.as_bytes()), jt(value)), answer)
            }
            Op::Update(arg, entries) => {
                let tree = &mut self.tree;
                let answer = with_path(arg, &mut |path| kind_name(tree.update(path, entries, context)));
                let mut line = format!("U\t{}", arg.col());
                for (relative, value) in entries {
                    line.push_str(&format!("\t{}\t{}", esc(relative.as_bytes()), jt(value)));
                }
                (line, answer)
            }
            Op::ReplaceRoot(value) => {
                let answer = match Node::from_json(value, &Path::root(), &limits) {
                    Err(e) => format!("{:?}", e.kind),
                    Ok(node) => {
                        self.tree.replace_root(node);
                        "Ok".to_owned()
                    }
                };
                (format!("O\t{}", jt(value)), answer)
            }
            Op::Get(arg, export) => {
                let tree = &self.tree;
                let answer = with_path(arg, &mut |path| jt(&tree.get_json(path, format_of(*export))));
                (format!("G\t{}\t{}", arg.col(), if *export { "e" } else { "p" }), answer)
            }
            Op::View(arg, export) => {
                let saved = &self.saved;
                let answer = with_path(arg, &mut |path| match saved {
                    Some(saved) => jt(&saved.get_json(path, format_of(*export))),
                    None => "?".to_owned(),
                });
                (format!("V\t{}\t{}", arg.col(), if *export { "e" } else { "p" }), answer)
            }
            Op::Shallow(arg) => {
                let tree = &self.tree;
                let answer = with_path(arg, &mut |path| jt(&tree.get(path).map_or(Json::Null, Node::shallow)));
                (format!("H\t{}", arg.col()), answer)
            }
            Op::Info(arg) => {
                let tree = &self.tree;
                let answer = with_path(arg, &mut |path| match tree.get(path) {
                    None => "-".to_owned(),
                    Some(node) => {
                        let priority = priority_text(node.priority.as_deref());
                        match &node.content {
                            Content::Children(_) => format!("children\t{priority}"),
                            Content::Leaf(Leaf::Bool(b)) => format!("leaf\t{b}\t{priority}"),
                            Content::Leaf(Leaf::Number(n)) => format!("leaf\t{}\t{priority}", num_script(*n)),
                            Content::Leaf(Leaf::String(s)) => format!("leaf\t\"{}\"\t{priority}", esc(s.as_bytes())),
                        }
                    }
                });
                (format!("I\t{}", arg.col()), answer)
            }
            Op::Keys(arg) => {
                let tree = &self.tree;
                let answer = with_path(arg, &mut |path| {
                    let mut keys: Vec<&String> = match tree.get(path).map(|n| &n.content) {
                        Some(Content::Children(children)) => children.keys().collect(),
                        _ => Vec::new(),
                    };
                    keys.sort_by(|a, b| name_compare(a, b));
                    let listed: Vec<String> = keys.iter().map(|k| format!("\"{}\"", esc(k.as_bytes()))).collect();
                    format!("[{}]\t{}", listed.join(","), keys.len())
                });
                (format!("K\t{}", arg.col()), answer)
            }
            Op::Bytes(arg) => {
                let tree = &self.tree;
                let answer = with_path(arg, &mut |path| tree.get(path).map_or(0, Node::retained_bytes).to_string());
                (format!("B\t{}", arg.col()), answer)
            }
            Op::Depth(arg) => {
                let tree = &self.tree;
                let answer = with_path(arg, &mut |path| tree.get(path).map_or(0, Node::depth).to_string());
                (format!("Z\t{}", arg.col()), answer)
            }
            Op::FromJson(arg, value) => {
                let answer = with_path(arg, &mut |path| match Node::from_json(value, path, &limits) {
                    Err(e) => format!("{:?}", e.kind),
                    Ok(node) => format!(
                        "Ok\t{}\t{}",
                        node.as_ref().map_or("null".to_owned(), |n| jt(&n.to_json(Format::Plain))),
                        node.as_ref().map_or("null".to_owned(), |n| jt(&n.to_json(Format::Export)))
                    ),
                });
                (format!("F\t{}\t{}", arg.col(), jt(value)), answer)
            }
            Op::WithinLimit(depth, bytes, value) => {
                // A path of `depth` keys and `bytes` bytes: the first key takes what the others leave.
                let mut keys = vec!["k".to_owned(); *depth];
                if *depth > 0 {
                    keys[0] = "k".repeat(bytes - (2 * depth - 2));
                }
                let at = Path::from_keys(keys);
                assert_eq!((at.depth(), at.byte_len()), (*depth, *bytes));
                let answer = u8::from(Node::within_path_limit(value, &at, &limits)).to_string();
                (format!("L\t{depth}\t{bytes}\t{}", jt(value)), answer)
            }
            Op::HasSv(value) => (format!("M\t{}", jt(value)), u8::from(has_server_value(value)).to_string()),
            Op::Save => {
                self.saved = Some(self.tree.clone());
                ("S".to_owned(), "ok".to_owned())
            }
            Op::Restore => match self.saved.take() {
                Some(saved) => {
                    self.tree = saved;
                    ("R".to_owned(), "ok".to_owned())
                }
                None => ("R".to_owned(), "?".to_owned()),
            },
        }
    }
}

fn dbl(d: f64) -> Json {
    Json::Number(Number::Double(d))
}

fn obj(entries: Vec<(&str, Json)>) -> Json {
    Json::object(entries)
}

fn increment(n: Json) -> Json {
    obj(vec![(".sv", obj(vec![("increment", n)]))])
}

/// The rows of verification/pict/rtdb-tree-write.tsv as script operations.
fn pict_tree_ops() -> Vec<Op> {
    let table = std::fs::read_to_string("verification/pict/rtdb-tree-write.tsv").expect("rtdb-tree-write.tsv");
    let mut ops = Vec::new();
    for row in table.lines().skip(1) {
        let cols: Vec<&str> = row.split('\t').collect();
        let [existing, value, kind, relation] = cols.as_slice() else {
            panic!("malformed PICT row {row:?}");
        };
        let node: Vec<&str> = match *kind {
            "child" | "priority" => vec!["t"],
            "deep" => vec!["a", "b", "t"],
            "root" => vec![],
            other => panic!("unknown path kind {other}"),
        };
        let mut target = node.clone();
        if *kind == "priority" {
            target.push(".priority");
        }
        let parent: Vec<&str> = node[..node.len().saturating_sub(1)].to_vec();
        let last = node.last().copied().unwrap_or("t");
        ops.push(Op::New(None));
        ops.push(Op::Time(1000));
        let setup = match *existing {
            "absent" if node.is_empty() => None,
            "absent" => Some((vec![], obj(vec![("other", Json::int(1))]))),
            "leaf" => Some((node.clone(), Json::int(7))),
            "leafPrio" => Some((node.clone(), obj(vec![(".value", Json::int(7)), (".priority", Json::int(1))]))),
            "children" => Some((node.clone(), obj(vec![("x", Json::int(1)), ("y", obj(vec![("z", Json::int(2))]))]))),
            "childrenPrio" => Some((
                node.clone(),
                obj(vec![("x", Json::int(1)), ("y", obj(vec![("z", Json::int(2))])), (".priority", Json::string("p"))]),
            )),
            "underLeaf" => Some((parent.clone(), Json::string("leafy"))),
            "underLeafPrio" => {
                Some((parent.clone(), obj(vec![(".value", Json::string("leafy")), (".priority", Json::int(3))])))
            }
            "onlyChildOfPrio" => Some((parent.clone(), obj(vec![(last, Json::int(5)), (".priority", Json::int(4))]))),
            other => panic!("unknown existing state {other}"),
        };
        if let Some((at, json)) = setup {
            ops.push(Op::Set(PathArg::keys(&at), json));
        }
        // The value, and the same value in another number form where it has one.
        let (written, other) = match *value {
            "null" => (Json::Null, Json::Null),
            "bool" => (Json::Bool(true), Json::Bool(true)),
            "int" => (Json::int(1), dbl(1.0)),
            "double" => (dbl(3.0), Json::int(3)),
            "string" => (Json::string("s"), Json::string("s")),
            "emptyObject" => (obj(vec![]), obj(vec![])),
            "nullMember" => (obj(vec![("x", Json::Null)]), obj(vec![("x", Json::Null)])),
            "children" => (
                obj(vec![("x", Json::int(1)), ("y", obj(vec![("z", Json::int(2))]))]),
                obj(vec![("x", dbl(1.0)), ("y", obj(vec![("z", Json::int(2))]))]),
            ),
            "array" => (
                Json::Array(vec![Json::int(1), Json::Null, Json::int(2)]),
                Json::Array(vec![Json::int(1), Json::Null, dbl(2.0)]),
            ),
            "wrapper" => (obj(vec![(".value", Json::int(7))]), obj(vec![(".value", dbl(7.0))])),
            "wrapperPrio" => (
                obj(vec![(".value", Json::int(7)), (".priority", Json::int(1))]),
                obj(vec![(".value", dbl(7.0)), (".priority", dbl(1.0))]),
            ),
            "childrenPrio" => (
                obj(vec![("x", Json::int(1)), (".priority", Json::string("p"))]),
                obj(vec![("x", dbl(1.0)), (".priority", Json::string("p"))]),
            ),
            "svTimestamp" => (obj(vec![(".sv", Json::string("timestamp"))]), Json::int(1000)),
            "svIncrement" => (increment(Json::int(1)), increment(dbl(1.0))),
            "svIncrementPrio" => (
                obj(vec![(".sv", obj(vec![("increment", Json::int(1))])), (".priority", increment(Json::int(1)))]),
                obj(vec![(".sv", obj(vec![("increment", dbl(0.5))])), (".priority", increment(dbl(0.5)))]),
            ),
            "badValueSibling" => {
                let v = obj(vec![(".value", Json::int(1)), ("x", Json::int(2))]);
                (v.clone(), v)
            }
            "badPriority" => {
                let v = obj(vec![("x", Json::int(1)), (".priority", Json::Bool(true))]);
                (v.clone(), v)
            }
            "badKey" => {
                let v = obj(vec![("a.b", Json::int(1))]);
                (v.clone(), v)
            }
            "badSv" => {
                let v = obj(vec![(".sv", Json::string("nope"))]);
                (v.clone(), v)
            }
            other => panic!("unknown value {other}"),
        };
        match *relation {
            "fresh" => {}
            "sameForm" => ops.push(Op::Set(PathArg::keys(&target), written.clone())),
            "otherForm" => ops.push(Op::Set(PathArg::keys(&target), other)),
            other => panic!("unknown relation {other}"),
        }
        ops.push(Op::Set(PathArg::keys(&target), written));
        ops.push(Op::Get(PathArg::keys(&[]), true));
        ops.push(Op::Info(PathArg::keys(&node)));
        ops.push(Op::Keys(PathArg::keys(&parent)));
        ops.push(Op::Bytes(PathArg::keys(&[])));
        ops.push(Op::Depth(PathArg::keys(&[])));
    }
    ops
}

const TREE_KEYS: &[&str] = &["a", "b", "c", "0", "1", "2", "10", "-1", "01", "é", "😀", "\u{e000}", "a b"];

fn tree_key(rng: &mut Rng) -> String {
    (*rng.pick(TREE_KEYS)).to_owned()
}

fn tree_leaf(rng: &mut Rng) -> Json {
    match rng.below(12) {
        0 => Json::Bool(rng.below(2) == 0),
        1 => Json::int(rng.below(5) as i64),
        2 => Json::int(*rng.pick(&[i64::MAX, i64::MIN, -1, 1 << 53, (1 << 53) + 1])),
        3 => dbl(*rng.pick(&[0.0, -0.0, 1.0, 1.5, -2.0, 4.0, 9.007199254740992e15, 1e300, 5e-324])),
        4 => dbl(rng.below(5) as f64),
        5 => Json::string(*rng.pick(&["", "s", "text", "é😀", "a\tb\n\"\\", "\u{0}"])),
        _ => Json::int(rng.below(3) as i64),
    }
}

fn tree_priority(rng: &mut Rng) -> Json {
    match rng.below(8) {
        0 => Json::Null,
        1 => Json::string(*rng.pick(&["p", "", "q"])),
        2 => dbl(1.5),
        3 => increment(Json::int(1)),
        4 => obj(vec![(".sv", Json::string("timestamp"))]),
        5 => rng.pick(&[Json::Bool(true), obj(vec![]), Json::Array(vec![Json::int(1)])]).clone(),
        _ => Json::int(rng.below(4) as i64),
    }
}

fn tree_sv(rng: &mut Rng) -> Json {
    match rng.below(10) {
        0 => Json::string("timestamp"),
        1 => Json::string("nope"),
        2 => obj(vec![("increment", Json::string("x"))]),
        3 => obj(vec![("increment", Json::int(1)), ("more", Json::int(1))]),
        4 => obj(vec![("increment", dbl(*rng.pick(&[0.5, -0.0, 1e308, -1e308])))]),
        5 => obj(vec![("increment", Json::int(*rng.pick(&[i64::MAX, i64::MIN, -1])))]),
        _ => obj(vec![("increment", Json::int(rng.below(4) as i64))]),
    }
}

fn tree_value(rng: &mut Rng, depth: u32) -> Json {
    let roll = rng.below(if depth >= 3 { 12 } else { 24 });
    match roll {
        0 => Json::Null,
        1..=11 => match rng.below(10) {
            0 => {
                let mut members = vec![(".value".to_owned(), tree_leaf(rng))];
                if rng.below(4) != 0 {
                    members.push((".priority".to_owned(), tree_priority(rng)));
                }
                if rng.below(12) == 0 {
                    members.push((tree_key(rng), tree_leaf(rng)));
                }
                Json::object(members)
            }
            1 => {
                let mut members = vec![(".sv".to_owned(), tree_sv(rng))];
                if rng.below(3) == 0 {
                    members.push((".priority".to_owned(), tree_priority(rng)));
                }
                if rng.below(12) == 0 {
                    members.push((tree_key(rng), tree_leaf(rng)));
                }
                Json::object(members)
            }
            2 => obj(vec![(".value", obj(vec![(".sv", tree_sv(rng))])), (".priority", tree_priority(rng))]),
            _ => tree_leaf(rng),
        },
        12..=14 => Json::Array((0..rng.below(4)).map(|_| tree_value(rng, depth + 1)).collect()),
        _ => {
            let mut members: Vec<(String, Json)> =
                (0..rng.below(4)).map(|_| (tree_key(rng), tree_value(rng, depth + 1))).collect();
            if rng.below(5) == 0 {
                members.push((".priority".to_owned(), tree_priority(rng)));
            }
            if rng.below(40) == 0 {
                members.push(((*rng.pick(&["a.b", "x$", "", "a/b", "\u{7f}"])).to_owned(), tree_leaf(rng)));
            }
            Json::object(members)
        }
    }
}

fn tree_path_text(rng: &mut Rng, max: u64) -> String {
    let keys: Vec<String> = (0..rng.below(max + 1)).map(|_| tree_key(rng)).collect();
    keys.join("/")
}

fn tree_path(rng: &mut Rng) -> PathArg {
    let text = tree_path_text(rng, 3);
    match rng.below(40) {
        0 => return PathArg::Parsed(format!(".info/{text}")),
        1 => return PathArg::Parsed(format!("{text}/.priority/x")),
        2 => return PathArg::Parsed(format!("{text}//a.b")),
        3 => {
            // A built path: `.priority` in the middle or first, which a parsed path cannot hold.
            let mut keys: Vec<String> = text.split('/').filter(|k| !k.is_empty()).map(str::to_owned).collect();
            keys.insert(rng.below(keys.len() as u64 + 1) as usize, ".priority".to_owned());
            keys.push("x".to_owned());
            return PathArg::Keys(keys);
        }
        _ => {}
    }
    if rng.below(2) == 0 {
        PathArg::Parsed(format!("/{text}"))
    } else {
        PathArg::Keys(text.split('/').filter(|k| !k.is_empty()).map(str::to_owned).collect())
    }
}

fn tree_priority_path(rng: &mut Rng) -> PathArg {
    let text = tree_path_text(rng, 3);
    PathArg::Parsed(format!("/{text}/.priority"))
}

/// One random session: writes of every kind, each followed by reads of the whole tree and of a few places.
fn random_tree_session(rng: &mut Rng, ops: &mut Vec<Op>, writes: usize) {
    ops.push(Op::New(None));
    ops.push(Op::Time(rng.below(1 << 41) as i64));
    for _ in 0..writes {
        match rng.below(40) {
            0..=15 => ops.push(Op::Set(tree_path(rng), tree_value(rng, 0))),
            16..=19 => ops.push(Op::Set(tree_path(rng), Json::Null)),
            20..=23 => ops.push(Op::Set(tree_priority_path(rng), tree_priority(rng))),
            24..=32 => {
                let entries = (0..rng.below(5))
                    .map(|_| {
                        if rng.below(5) == 0 {
                            (format!("{}/.priority", tree_path_text(rng, 2)), tree_priority(rng))
                        } else {
                            let mut text = tree_path_text(rng, 3);
                            if rng.below(30) == 0 {
                                text = (*rng.pick(&[".info/x", "a.b", "", "/", "a//b/"])).to_owned();
                            }
                            let value = if rng.below(4) == 0 { Json::Null } else { tree_value(rng, 1) };
                            (text, value)
                        }
                    })
                    .collect();
                ops.push(Op::Update(PathArg::Parsed(format!("/{}", tree_path_text(rng, 2))), entries));
            }
            33 => ops.push(Op::SetChild(tree_path(rng), tree_key(rng), tree_value(rng, 1))),
            34 => ops.push(Op::SetChild(tree_path(rng), ".priority".to_owned(), tree_priority(rng))),
            35 => ops.push(Op::ReplaceRoot(tree_value(rng, 0))),
            36 => ops.push(Op::Save),
            37 => {
                ops.push(Op::View(tree_path(rng), true));
                ops.push(Op::Restore);
            }
            38 => ops.push(Op::FromJson(tree_path(rng), tree_value(rng, 0))),
            _ => {
                let value = tree_value(rng, 0);
                ops.push(Op::HasSv(value.clone()));
                let depth = rng.below(4) as usize;
                let bytes = if depth == 0 { 0 } else { 2 * depth - 1 + rng.below(6) as usize };
                ops.push(Op::WithinLimit(depth, bytes, value));
            }
        }
        ops.push(Op::Get(PathArg::keys(&[]), true));
        let at = tree_path(rng);
        match rng.below(7) {
            0 => ops.push(Op::Get(at, false)),
            1 => ops.push(Op::Info(at)),
            2 => ops.push(Op::Keys(at)),
            3 => ops.push(Op::Bytes(at)),
            4 => ops.push(Op::Depth(at)),
            5 => ops.push(Op::Shallow(at)),
            _ => ops.push(Op::Get(tree_priority_path(rng), true)),
        }
    }
    ops.push(Op::Get(PathArg::keys(&[]), false));
    ops.push(Op::Bytes(PathArg::keys(&[])));
    ops.push(Op::Depth(PathArg::keys(&[])));
    ops.push(Op::Keys(PathArg::keys(&[])));
}

/// Sessions with small limits, where the path, depth and string checks decide most writes.
fn limited_tree_session(rng: &mut Rng, ops: &mut Vec<Op>) {
    ops.push(Op::New(Some((1 + rng.below(4) as usize, 2 + rng.below(8) as usize, rng.below(6) as usize))));
    for _ in 0..12 {
        if rng.below(4) == 0 {
            ops.push(Op::SetChild(tree_path(rng), tree_key(rng), tree_value(rng, 0)));
        } else if rng.below(4) == 0 {
            ops.push(Op::Set(tree_path(rng), Json::Null));
        } else {
            ops.push(Op::Set(tree_path(rng), tree_value(rng, 0)));
        }
        ops.push(Op::Get(PathArg::keys(&[]), true));
        let value = tree_value(rng, 0);
        let depth = rng.below(4) as usize;
        let bytes = if depth == 0 { 0 } else { 2 * depth - 1 + rng.below(8) as usize };
        ops.push(Op::WithinLimit(depth, bytes, value.clone()));
        ops.push(Op::FromJson(tree_path(rng), value));
    }
}

fn run_script_lines(c_cli: &str, lines: &[String]) -> Vec<String> {
    let mut child = Command::new(c_cli)
        .arg("diff-rtdb")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-rtdb");
    let mut stdin = child.stdin.take().unwrap();
    let owned = lines.to_vec();
    let writer = std::thread::spawn(move || {
        for line in &owned {
            writeln!(stdin, "@{line}").unwrap();
        }
    });
    let out = child.wait_with_output().expect("wait femu_cli diff-rtdb");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-rtdb failed on the tree script: {:?}", out.status);
    BufReader::new(&out.stdout[..]).lines().map(Result::unwrap).collect()
}

/// The tree against `fireemu_core_database::Tree`: the PICT table, random sessions, and sessions with small limits.
/// With `FEMU_RTDB_GOLDEN_OUT` set, the PICT rows and the first sessions are also written with the reference's
/// answers, for the C unit test (test/data/rtdb/tree-scripts.golden).
pub fn run_diff_rtdb_tree(c_cli: &str) {
    let mut ops = pict_tree_ops();
    let pict_ops = ops.len();
    let mut rng = Rng(0x7265_6574_6462_7432);
    let sessions = 600usize;
    let limited = 300usize;
    let mut golden_ops = 0usize;
    for session in 0..sessions {
        random_tree_session(&mut rng, &mut ops, 24);
        if session < 24 {
            limited_tree_session(&mut rng, &mut ops);
        }
        if session == 23 {
            golden_ops = ops.len();
        }
    }
    for _ in 0..limited {
        limited_tree_session(&mut rng, &mut ops);
    }
    let mut mirror = Mirror::new();
    let (lines, expected): (Vec<String>, Vec<String>) = ops.iter().map(|op| mirror.run(op)).unzip();
    if let Ok(path) = std::env::var("FEMU_RTDB_GOLDEN_OUT") {
        let mut text = String::from(
            "# Script lines (native/rtdb/femu_rtdb_script.h) and the answers of fireemu_core_database, written by\n# tools/diff-oracle (FEMU_RTDB_GOLDEN_OUT): the rows of verification/pict/rtdb-tree-write.tsv, then random sessions.\n",
        );
        for (line, want) in lines.iter().zip(&expected).take(golden_ops) {
            text.push_str(&format!("{line} => {want}\n"));
        }
        std::fs::write(&path, text).expect("write the golden script");
    }
    let answers = run_script_lines(c_cli, &lines);
    assert_eq!(answers.len(), lines.len(), "femu_cli answered {} of {} tree script lines", answers.len(), lines.len());
    let mut divergences = 0usize;
    for (i, ((line, want), got)) in lines.iter().zip(&expected).zip(&answers).enumerate() {
        if got != want {
            divergences += 1;
            if divergences <= 10 {
                let from = lines[..i].iter().rposition(|l| l == "N" || l.starts_with("N\t")).unwrap_or(0);
                eprintln!("[diff-oracle] rtdb tree divergence at line {i} (session from {from}):");
                for (l, w) in lines[from..=i].iter().zip(&expected[from..=i]) {
                    if !matches!(l.as_bytes()[0], b'G' | b'I' | b'K' | b'B' | b'Z' | b'H' | b'L' | b'M' | b'F') || l == line {
                        eprintln!("    {l} => {w}");
                    }
                }
                eprintln!("  reference: {want}\n  C:         {got}");
            }
        }
    }
    assert_eq!(divergences, 0, "{divergences} RTDB tree divergences");
    let writes = lines.iter().filter(|l| matches!(l.as_bytes()[0], b'W' | b'U' | b'C' | b'O')).count();
    println!(
        "[diff-oracle] RTDB tree: {} script lines ({pict_ops} from the PICT table, {sessions} random sessions, {} with small limits; {writes} writes) matched `fireemu_core_database::Tree` 100% (0 divergences).",
        lines.len(),
        limited + 24
    );
}

// --- Unit 3: node hashes and queries, through the script of native/rtdb/femu_rtdb_query_script.h ---

use fireemu_core_database::hash::{children_hash_without_priority, etag, node_hash};
use fireemu_core_database::{Limit, OrderBy, QueryParams};

/// One end of a range as the script writes it: the kind letter, the value and the key name.
type BoundSpec = Option<(char, Json, Option<String>)>;

struct QuerySpec {
    order_col: String,
    order: OrderBy,
    start: BoundSpec,
    end: BoundSpec,
    limit: Option<Limit>,
    reversed_hash: bool,
}

impl QuerySpec {
    fn params(&self) -> QueryParams {
        let mut query = QueryParams::ordered_by(self.order.clone());
        if let Some((kind, value, key)) = &self.start {
            query = match kind {
                'a' => query.start_at(value.clone(), key.as_deref()),
                'x' => query.start_after(value.clone(), key.as_deref()),
                'e' => query.equal_to(value.clone(), key.as_deref()),
                other => panic!("unknown start kind {other}"),
            };
        }
        if let Some((kind, value, key)) = &self.end {
            query = match kind {
                'a' => query.end_at(value.clone(), key.as_deref()),
                'b' => query.end_before(value.clone(), key.as_deref()),
                other => panic!("unknown end kind {other}"),
            };
        }
        match self.limit {
            None => query,
            Some(Limit::First(n)) => query.limit_to_first(n),
            Some(Limit::Last(n)) => query.limit_to_last(n),
        }
    }

    fn cols(&self) -> String {
        let bound = |spec: &BoundSpec| match spec {
            None => "-\t-".to_owned(),
            Some((kind, value, key)) => format!(
                "{kind}:{}\t{}",
                jt(value),
                key.as_ref().map_or("-".to_owned(), |k| format!("={}", esc(k.as_bytes())))
            ),
        };
        let limit = match self.limit {
            None => "-".to_owned(),
            Some(Limit::First(n)) => format!("f{n}"),
            Some(Limit::Last(n)) => format!("l{n}"),
        };
        format!(
            "{}\t{}\t{}\t{limit}\t{}",
            self.order_col,
            bound(&self.start),
            bound(&self.end),
            if self.reversed_hash { "r" } else { "q" }
        )
    }
}

fn hash_text(hash: String) -> String {
    if hash.is_empty() {
        "-".to_owned()
    } else {
        hash
    }
}

/// `%H`: the node hash.
fn hash_line(tree: &Tree, arg: &PathArg) -> (String, String) {
    let limits = *tree.limits();
    let answer = match arg.path(&limits) {
        Ok(path) => hash_text(node_hash(tree.get(&path))),
        Err(e) => format!("path:{:?}", e.kind),
    };
    (format!("%H\t{}", arg.col()), answer)
}

/// `%E`: the ETag of a read, as adapter-database rest.rs `tag_at` computes it.
fn etag_line(tree: &Tree, arg: &PathArg) -> (String, String) {
    let limits = *tree.limits();
    let answer = match arg.path(&limits) {
        Ok(path) if path.is_priority() => {
            let parent = path.parent().unwrap_or_default();
            let priority = tree.get(&parent).and_then(|node| node.priority.as_ref());
            etag(priority.map(|p| Node::leaf(p.as_leaf())).as_ref())
        }
        Ok(path) => etag(tree.get(&path)),
        Err(e) => format!("path:{:?}", e.kind),
    };
    (format!("%E\t{}", arg.col()), answer)
}

/// `%Q`: validate, run and hash the selection.
fn query_line(tree: &Tree, arg: &PathArg, spec: &QuerySpec) -> (String, String) {
    let limits = *tree.limits();
    let line = format!("%Q\t{}\t{}", arg.col(), spec.cols());
    let path = match arg.path(&limits) {
        Ok(path) => path,
        Err(e) => return (line, format!("path:{:?}", e.kind)),
    };
    let query = spec.params();
    if let Err(e) = query.validate() {
        return (line, format!("{:?}", e.kind));
    }
    let mut selected = query.run(tree.get(&path));
    let keys: Vec<String> = selected.iter().map(|(key, _)| format!("\"{}\"", esc(key.as_bytes()))).collect();
    if spec.reversed_hash {
        selected.reverse();
    }
    let hash = hash_text(children_hash_without_priority(selected));
    (line, format!("Ok\t[{}]\t{hash}", keys.join(",")))
}

/// `%X`: compare_children of two children.
fn compare_line(tree: &Tree, arg: &PathArg, order_col: &str, order: &OrderBy, a: &str, b: &str) -> (String, String) {
    let limits = *tree.limits();
    let line = format!("%X\t{}\t{order_col}\t{}\t{}", arg.col(), esc(a.as_bytes()), esc(b.as_bytes()));
    let answer = match arg.path(&limits) {
        Err(e) => format!("path:{:?}", e.kind),
        Ok(path) => {
            let parent = tree.get(&path);
            match (parent.and_then(|n| n.child(a)), parent.and_then(|n| n.child(b))) {
                (Some(x), Some(y)) => {
                    ord(QueryParams::ordered_by(order.clone()).compare_children(a, x, b, y)).to_string()
                }
                _ => "?".to_owned(),
            }
        }
    };
    (line, answer)
}

/// The rows of verification/pict/rtdb-query-window.tsv: the tree and the query of the reference's replay of
/// fixtures/rtdb-query-pict.tsv (tests/properties.rs:346-463), with the edge and the bound key this table adds.
fn pict_query_lines(out: &mut Vec<(String, String)>) -> usize {
    let table = std::fs::read_to_string("verification/pict/rtdb-query-window.tsv").expect("rtdb-query-window.tsv");
    let mut rows = 0usize;
    for row in table.lines().skip(1).filter(|l| !l.trim().is_empty()) {
        let cols: Vec<&str> = row.split('\t').collect();
        let [order, bound, limit, keys, values, window_hash, edge, bound_key] = cols.as_slice() else {
            panic!("malformed PICT row {row:?}");
        };
        let key_set: Vec<&str> = match *keys {
            "numeric-tie" => vec!["2", "02", "10"],
            "utf16-boundary" => vec!["😀", "\u{e000}"],
            "ordinary" => vec!["a", "b", "c"],
            other => panic!("unknown key set {other}"),
        };
        let utf16_mixed = *keys == "utf16-boundary" && *values == "mixed";
        let value_set: Vec<Json> = match *values {
            "equal" => vec![Json::int(1); key_set.len()],
            "mixed" if utf16_mixed => vec![Json::string("😀"), Json::string("\u{e000}")],
            "mixed" => (0..key_set.len())
                .map(|i| match i % 3 {
                    0 => Json::Bool(false),
                    1 => Json::int(1),
                    _ => Json::string("😀"),
                })
                .collect(),
            "nested" => key_set
                .iter()
                .map(|_| obj(vec![("nested", obj(vec![(".value", Json::string("n")), (".priority", Json::int(4))]))]))
                .collect(),
            other => panic!("unknown value set {other}"),
        };
        let mut members: Vec<(String, Json)> = vec![(".priority".to_owned(), Json::int(77))];
        for (index, (key, value)) in key_set.iter().zip(value_set).enumerate() {
            let priority = Json::int((key_set.len() - index) as i64);
            let child = if *order == "value" {
                match value {
                    Json::Object(mut nested) => {
                        nested.insert(".priority".to_owned(), priority);
                        Json::Object(nested)
                    }
                    leaf => obj(vec![(".value", leaf), (".priority", priority)]),
                }
            } else {
                obj(vec![("v", value), (".priority", priority)])
            };
            members.push(((*key).to_owned(), child));
        }
        let root_value = Json::object(members);
        let by_key = *order == "key";
        let (order_col, order_by) = match *order {
            "key" => ("k".to_owned(), OrderBy::Key),
            "priority" => ("p".to_owned(), OrderBy::Priority),
            "value" => ("v".to_owned(), OrderBy::Value),
            "child" => ("ck:v".to_owned(), OrderBy::Child(Path::from_keys(["v"]))),
            other => panic!("unknown order {other}"),
        };
        let lower = if by_key {
            Json::string(if *keys == "utf16-boundary" { "😀" } else { "2" })
        } else if utf16_mixed {
            Json::string("😀")
        } else {
            Json::int(1)
        };
        let upper = if by_key {
            Json::string(if *keys == "utf16-boundary" { "\u{e000}" } else { "a" })
        } else if utf16_mixed {
            Json::string("\u{e000}")
        } else {
            Json::int(3)
        };
        let name = (*bound_key == "named").then(|| key_set[1].to_owned());
        let incl = *edge == "incl";
        let start_kind = if incl { 'a' } else { 'x' };
        // The reference's table ends a lone range and an inverted one before the value, a full one at it.
        let (start, end): (BoundSpec, BoundSpec) = match *bound {
            "none" => (None, None),
            "start" => (Some((start_kind, lower, name)), None),
            "end" => (None, Some((if incl { 'b' } else { 'a' }, lower, name))),
            "both" => (
                Some((start_kind, lower, name.clone())),
                Some((if incl { 'a' } else { 'b' }, upper, name)),
            ),
            "inverted" => (
                Some((start_kind, upper, name.clone())),
                Some((if incl { 'b' } else { 'a' }, lower, name)),
            ),
            other => panic!("unknown bound {other}"),
        };
        let first_zero = *limit == "first0";
        let limit = match *limit {
            "none" => None,
            "first0" => Some(Limit::First(0)),
            "firstsmall" => Some(Limit::First(2)),
            "lastsmall" => Some(Limit::Last(2)),
            "firstmax" => Some(Limit::First(u32::MAX)),
            "lastmax" => Some(Limit::Last(u32::MAX)),
            other => panic!("unknown limit {other}"),
        };
        let spec = QuerySpec {
            order_col,
            order: order_by,
            start,
            end,
            limit,
            reversed_hash: matches!(*window_hash, "priority-order" | "nested-priority"),
        };
        let mut tree = Tree::default();
        tree.set(&Path::root(), &root_value, ServerValueContext { now_millis: 0 }).unwrap();
        let root = PathArg::keys(&[]);
        out.push(("N".to_owned(), "ok".to_owned()));
        out.push((
            format!("W\tk:\t{}", jt(&root_value)),
            format!("Ok\t{}", jt(&tree.get_json(&Path::root(), Format::Export))),
        ));
        let (line, answer) = query_line(&tree, &root, &spec);
        if *window_hash == "empty" {
            assert!(answer == "Ok\t[]\t-", "PICT empty-window row {row}: {answer}");
        }
        if *order == "value" && *bound == "none" && !first_zero {
            assert!(answer != "Ok\t[]\t-", "PICT unbounded value row {row}: {answer}");
        }
        out.push((line, answer));
        out.push(hash_line(&tree, &root));
        out.push(etag_line(&tree, &PathArg::Parsed(format!("/{}/.priority", key_set[0]))));
        rows += 1;
    }
    rows
}

const QUERY_KEYS: &[&str] = &[
    "a", "b", "c", "aa", "0", "1", "2", "10", "-1", "01", "-0", "00", "2147483647", "2147483648", "é", "😀", "😁",
    "\u{e000}", "\u{ffff}", "\u{10000}", "a b", "Z",
];

fn query_leaf(rng: &mut Rng) -> Json {
    match rng.below(14) {
        0 => Json::Bool(false),
        1 => Json::Bool(true),
        2..=4 => Json::int(rng.below(4) as i64),
        5 => dbl(rng.below(4) as f64),
        6 => dbl(*rng.pick(&[0.0, -0.0, 0.5, 1.5, -1.5, 2.5, 1e300, -1e300, 5e-324])),
        7 => Json::int(*rng.pick(&[i64::MAX, i64::MIN, -1, 1 << 53, (1 << 53) + 1])),
        8 => dbl(*rng.pick(&[9.007199254740992e15, 9.223372036854775807e18, -9.223372036854775808e18])),
        9..=11 => Json::string(*rng.pick(&[
            "", "a", "b", "aa", "é", "😀", "\u{e000}", "\u{ffff}", "\u{10000}", "a\u{0}b", "a\u{1}",
        ])),
        _ => Json::string(*rng.pick(&["1", "2", "10", "true", "null"])),
    }
}

fn query_priority(rng: &mut Rng) -> Option<Json> {
    match rng.below(10) {
        0..=3 => None,
        4..=6 => Some(Json::int(rng.below(3) as i64)),
        7 => Some(dbl(*rng.pick(&[0.5, -0.0, 1.0, 2.0, -3.5]))),
        _ => Some(Json::string(*rng.pick(&["", "a", "b", "😀", "\u{e000}", "1"]))),
    }
}

/// A child of the queried node: a leaf or a node with the members the child orders read (`v`, `w/x`).
fn query_child(rng: &mut Rng) -> Json {
    let priority = query_priority(rng);
    if rng.below(3) == 0 {
        let leaf = query_leaf(rng);
        return match priority {
            None => leaf,
            Some(p) => obj(vec![(".value", leaf), (".priority", p)]),
        };
    }
    let mut members: Vec<(String, Json)> = Vec::new();
    if rng.below(5) != 0 {
        let v = match rng.below(8) {
            0 => obj(vec![("deep", query_leaf(rng))]),
            1 => obj(vec![(".value", query_leaf(rng)), (".priority", Json::int(rng.below(3) as i64))]),
            _ => query_leaf(rng),
        };
        members.push(("v".to_owned(), v));
    }
    if rng.below(2) == 0 {
        members.push(("w".to_owned(), obj(vec![("x", query_leaf(rng))])));
    }
    if members.is_empty() || rng.below(6) == 0 {
        members.push(("other".to_owned(), query_leaf(rng)));
    }
    if let Some(p) = priority {
        members.push((".priority".to_owned(), p));
    }
    Json::object(members)
}

fn query_order(rng: &mut Rng) -> (String, OrderBy) {
    match rng.below(12) {
        0..=2 => ("p".to_owned(), OrderBy::Priority),
        3..=4 => ("k".to_owned(), OrderBy::Key),
        5..=7 => ("v".to_owned(), OrderBy::Value),
        8..=9 => ("cp:v".to_owned(), OrderBy::Child(Path::from_keys(["v"]))),
        10 => ("cp:/w/x".to_owned(), OrderBy::Child(Path::from_keys(["w", "x"]))),
        _ => match rng.below(4) {
            0 => ("ck:".to_owned(), OrderBy::Child(Path::root())),
            1 => ("ck:.priority".to_owned(), OrderBy::Child(Path::from_keys([".priority"]))),
            2 => ("ck:v/deep".to_owned(), OrderBy::Child(Path::from_keys(["v", "deep"]))),
            _ => ("cp:missing".to_owned(), OrderBy::Child(Path::from_keys(["missing"]))),
        },
    }
}

fn query_bound(rng: &mut Rng, order: &OrderBy, kinds: &[char]) -> BoundSpec {
    if rng.below(5) < 2 {
        return None;
    }
    let by_key = matches!(order, OrderBy::Key);
    let value = match rng.below(40) {
        0 => Json::Array(vec![Json::int(1)]),
        1 => obj(vec![("a", Json::int(1))]),
        2 => Json::Bool(rng.below(2) == 0),
        3 if by_key => Json::int(1),
        4 if by_key => Json::Null,
        _ if by_key => Json::string(*rng.pick(QUERY_KEYS)),
        5..=8 => Json::Null,
        _ => query_leaf(rng),
    };
    let key = match rng.below(if by_key { 30 } else { 3 }) {
        0 => Some((*rng.pick(QUERY_KEYS)).to_owned()),
        1 if !by_key && rng.below(6) == 0 => {
            Some((*rng.pick(&["", "zz", "a\u{0}", "b\u{1f}", "a/b", ".priority"])).to_owned())
        }
        _ => None,
    };
    Some((*rng.pick(kinds), value, key))
}

fn random_query(rng: &mut Rng) -> QuerySpec {
    let (order_col, order) = query_order(rng);
    let mut start = query_bound(rng, &order, &['a', 'a', 'x', 'e']);
    let mut end = query_bound(rng, &order, &['a', 'b']);
    if matches!(start, Some(('e', _, _))) {
        end = None;
    }
    if rng.below(12) == 0 {
        // The same value on both sides, where the key names alone decide.
        if let Some((kind, value, key)) = start.clone() {
            let end_key = if matches!(order, OrderBy::Key) { None } else { Some((*rng.pick(QUERY_KEYS)).to_owned()) };
            end = Some((*rng.pick(&['a', 'b']), value.clone(), end_key));
            if kind == 'e' {
                start = Some(('a', value, key));
            }
        }
    }
    let n = match rng.below(8) {
        0 => 0,
        1 => 1,
        2 => u32::MAX,
        3 => 1000,
        _ => rng.below(6) as u32,
    };
    let limit = match rng.below(5) {
        0 | 1 => None,
        2 | 3 => Some(Limit::First(n)),
        _ => Some(Limit::Last(n)),
    };
    QuerySpec { order_col, order, start, end, limit, reversed_hash: rng.below(2) == 0 }
}

/// One session: a tree with a node of many children (and random writes on top), then hashes of every place
/// touched and queries of every kind.
fn random_query_session(rng: &mut Rng, out: &mut Vec<(String, String)>, queries: usize) {
    let mut mirror = Mirror::new();
    let mut ops = vec![Op::New(None), Op::Time(rng.below(1 << 41) as i64)];
    let count = match rng.below(6) {
        0 => rng.below(3),
        1 => 12 + rng.below(20),
        _ => 2 + rng.below(9),
    };
    let mut members: Vec<(String, Json)> =
        (0..count).map(|_| ((*rng.pick(QUERY_KEYS)).to_owned(), query_child(rng))).collect();
    if rng.below(4) == 0 {
        members.push((".priority".to_owned(), Json::int(rng.below(3) as i64)));
    }
    let at: Vec<&str> = if rng.below(3) == 0 { vec!["q"] } else { vec![] };
    ops.push(Op::Set(PathArg::keys(&at), Json::object(members)));
    for _ in 0..rng.below(4) {
        match rng.below(4) {
            0 => ops.push(Op::Set(tree_priority_path(rng), tree_priority(rng))),
            1 => ops.push(Op::Set(tree_path(rng), Json::Null)),
            _ => ops.push(Op::Set(tree_path(rng), tree_value(rng, 0))),
        }
    }
    for op in &ops {
        out.push(mirror.run(op));
    }
    let tree = &mirror.tree;
    let target = PathArg::keys(&at);
    let children: Vec<String> =
        match target.path(tree.limits()).ok().and_then(|p| tree.get(&p)).map(|n| &n.content) {
            Some(Content::Children(children)) => children.keys().cloned().collect(),
            _ => Vec::new(),
        };
    out.push(hash_line(tree, &PathArg::keys(&[])));
    out.push(etag_line(tree, &target));
    for key in children.iter().take(6) {
        let mut keys = at.clone();
        keys.push(key);
        out.push(hash_line(tree, &PathArg::keys(&keys)));
        if rng.below(3) == 0 {
            keys.push(".priority");
            out.push(etag_line(tree, &PathArg::Parsed(format!("/{}", keys.join("/")))));
        }
    }
    for _ in 0..3 {
        let path = tree_path(rng);
        out.push(if rng.below(2) == 0 { hash_line(tree, &path) } else { etag_line(tree, &path) });
        out.push(etag_line(tree, &tree_priority_path(rng)));
    }
    for _ in 0..queries {
        let spec = random_query(rng);
        let path = match rng.below(12) {
            0 => tree_path(rng),
            1 => PathArg::Parsed("/missing".to_owned()),
            _ => target.clone(),
        };
        out.push(query_line(tree, &path, &spec));
        if !children.is_empty() && rng.below(3) == 0 {
            let a = rng.pick(&children).clone();
            let b = if rng.below(8) == 0 { "nope".to_owned() } else { rng.pick(&children).clone() };
            out.push(compare_line(tree, &target, &spec.order_col, &spec.order, &a, &b));
        }
    }
}

/// Node hashes and queries against `fireemu_core_database`: the PICT table and random sessions. With
/// `FEMU_RTDB_QUERY_GOLDEN_OUT` set, the PICT rows and the first sessions are also written with the reference's
/// answers, for the C unit test (test/data/rtdb/query-scripts.golden).
pub fn run_diff_rtdb_query(c_cli: &str) {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let pict_rows = pict_query_lines(&mut pairs);
    let mut rng = Rng(0x7265_6574_6462_7133);
    let sessions = 1500usize;
    let mut golden = 0usize;
    for session in 0..sessions {
        random_query_session(&mut rng, &mut pairs, 30);
        if session == 39 {
            golden = pairs.len();
        }
    }
    if let Ok(path) = std::env::var("FEMU_RTDB_QUERY_GOLDEN_OUT") {
        let mut text = String::from(
            "# Script lines (native/rtdb/femu_rtdb_script.h; `%` lines native/rtdb/femu_rtdb_query_script.h) and the answers\n# of fireemu_core_database, written by tools/diff-oracle (FEMU_RTDB_QUERY_GOLDEN_OUT): the rows of\n# verification/pict/rtdb-query-window.tsv, then random sessions.\n",
        );
        for (line, want) in pairs.iter().take(golden) {
            text.push_str(&format!("{line} => {want}\n"));
        }
        std::fs::write(&path, text).expect("write the golden query script");
    }
    let mut child = Command::new(c_cli)
        .arg("diff-rtdb")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-rtdb");
    let mut stdin = child.stdin.take().unwrap();
    let lines: Vec<String> = pairs.iter().map(|(line, _)| line.clone()).collect();
    let writer = std::thread::spawn(move || {
        for line in &lines {
            // Tree script lines go in behind `@`; the query script lines carry their own `%`.
            if line.starts_with('%') {
                writeln!(stdin, "{line}").unwrap();
            } else {
                writeln!(stdin, "@{line}").unwrap();
            }
        }
    });
    let out = child.wait_with_output().expect("wait femu_cli diff-rtdb");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-rtdb failed on the query script: {:?}", out.status);
    let answers: Vec<String> = BufReader::new(&out.stdout[..]).lines().map(Result::unwrap).collect();
    assert_eq!(answers.len(), pairs.len(), "femu_cli answered {} of {} query script lines", answers.len(), pairs.len());
    let mut divergences = 0usize;
    for (i, ((line, want), got)) in pairs.iter().zip(&answers).enumerate() {
        if got != want {
            divergences += 1;
            if divergences <= 10 {
                let from = pairs[..i].iter().rposition(|(l, _)| l == "N").unwrap_or(0);
                eprintln!("[diff-oracle] rtdb query divergence at line {i} (session from {from}):");
                for (l, w) in &pairs[from..=i] {
                    if !l.starts_with('%') || l == line {
                        eprintln!("    {l} => {w}");
                    }
                }
                eprintln!("  reference: {want}\n  C:         {got}");
            }
        }
    }
    assert_eq!(divergences, 0, "{divergences} RTDB query divergences");
    let count = |prefix: &str| pairs.iter().filter(|(l, _)| l.starts_with(prefix)).count();
    let refused = pairs.iter().filter(|(l, w)| l.starts_with("%Q") && w == "InvalidQuery").count();
    let selecting = pairs.iter().filter(|(l, w)| l.starts_with("%Q") && w.starts_with("Ok\t[\"")).count();
    println!(
        "[diff-oracle] RTDB hashes and queries: {} script lines ({pict_rows} PICT rows, {sessions} random sessions; {} queries of which {refused} refused and {selecting} selecting children, {} node hashes, {} ETags, {} comparisons) matched `fireemu_core_database` 100% (0 divergences).",
        pairs.len(),
        count("%Q"),
        count("%H"),
        count("%E"),
        count("%X")
    );
}

// --- Unit 4: JSON in and out, through the script of native/rtdb/femu_rtdb_json_script.h ---

use fireemu_adapter_database::{body_text, json_parse, json_text};

fn json_compact(json: &Json) -> String {
    json_text::render(json, json_text::Style::Compact)
}

fn json_keys_text(keys: &[json_parse::KeyAt]) -> String {
    if keys.is_empty() {
        return "-".to_owned();
    }
    keys.iter()
        .map(|k| format!("{}:{}:{}:{}", hex(k.key.as_bytes()), k.line, k.column, k.depth))
        .collect::<Vec<_>>()
        .join(",")
}

/// The reference's answer to `R <mode> <text>`: the compact text, the flags the reading reports, the bytes read and
/// the keys.
fn json_read_answer(mode: char, text: &str) -> String {
    let done = |json: &Json, flags: String, consumed: usize, keys: String| {
        format!("{}\t{flags}\t{consumed}\t{keys}", json_compact(json))
    };
    let flag = |b: bool| if b { '1' } else { '0' };
    let none = || "-".to_owned();
    let plain = || "----".to_owned();
    let n = text.len();
    let answer: Result<String, json_parse::ParseError> = match mode {
        'p' => json_parse::parse(text).map(|j| done(&j, plain(), n, none())),
        'x' => json_parse::parse_prefix(text).map(|(j, at)| done(&j, plain(), at, none())),
        'k' => json_parse::parse_with_keys(text).map(|(j, keys)| done(&j, plain(), n, json_keys_text(&keys))),
        'c' => json_parse::parse_claims(text).map(|(j, iat)| {
            let keys = json_parse::parse_with_keys(text).map(|(_, keys)| keys).unwrap_or_default();
            done(&j, format!("---{}", flag(iat)), n, json_keys_text(&keys))
        }),
        'f' => json_parse::parse_frame(text).map(|(j, r)| done(&j, format!("{}---", flag(r)), n, none())),
        'F' => json_parse::parse_frame_with_keys(text)
            .map(|(j, keys, r)| done(&j, format!("{}---", flag(r)), n, json_keys_text(&keys))),
        'r' => json_parse::parse_replacing(text, '?').map(|(j, r)| done(&j, format!("{}---", flag(r)), n, none())),
        'a' => json_parse::parse_replacing_all(text, '?').map(|(j, r)| done(&j, format!("{}---", flag(r)), n, none())),
        'u' => json_parse::parse_member_union(text, '?').map(|j| done(&j, plain(), n, none())),
        'o' => json_parse::parse_official_members(text, '?', 0).map(|j| done(&j, plain(), n, none())),
        'O' => json_parse::parse_official_members(text, '?', 1).map(|j| done(&j, plain(), n, none())),
        'n' => json_parse::parse_noting_irregular(text, Some('?'), true).map(|b| {
            done(
                &b.json,
                format!("{}{}{}-", flag(b.replaced), flag(b.irregular), flag(b.mixed)),
                n,
                json_keys_text(&b.keys),
            )
        }),
        other => panic!("unknown JSON reading {other}"),
    };
    answer.unwrap_or_else(|_| "ERR".to_owned())
}

/// The reference's answer to `T <text>`: the value written at the root of a new tree, then read back plain, as an
/// export, in the wire form, and as a pretty export.
fn json_tree_answer(text: &str) -> String {
    let Ok(json) = json_parse::parse(text) else {
        return "ERR".to_owned();
    };
    let mut tree = Tree::default();
    match tree.set(&Path::root(), &json, ServerValueContext { now_millis: 1 }) {
        Err(e) => format!("{:?}", e.kind),
        Ok(_) => {
            let plain = json_text::output_json(tree.root(), Format::Plain);
            let export = json_text::output_json(tree.root(), Format::Export);
            let wire = json_text::wire_json(tree.root());
            format!(
                "Ok\t{}\t{}\t{}\t{}",
                json_compact(&plain),
                json_compact(&export),
                json_compact(&wire),
                hex(json_text::render(&export, json_text::Style::Pretty).as_bytes())
            )
        }
    }
}

/// The significant digits of a number text (`1.25E-7`, `0.00125`, `1250.0`), without leading and trailing zeros.
fn significant_digits(text: &str) -> String {
    let mantissa = text.trim_start_matches('-').split(['E', 'e']).next().unwrap_or("");
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let digits = digits.trim_start_matches('0').trim_end_matches('0');
    if digits.is_empty() { "0".to_owned() } else { digits.to_owned() }
}

/// The text Java's `Double.toString` writes for `value`, and whether the reference writes another. Java (JDK 19 and
/// later, by its specification) takes the decimal nearest the double among the shortest that read back to it, the one
/// with an even last digit when two are as near, and writes at least two digits, taking the nearest two-digit decimal
/// when one digit would do. The reference writes the digits of Rust's `{:e}`: the upper of two decimals as near
/// (`1.0000000000000003E15` for 1000000000000000.25, where Java writes `...02E15`), and a single digit with a zero
/// (`5.0E-324`, where Java writes `4.9E-324`). The C side follows Java; the digits here come from serde_json (Ryu),
/// which breaks a tie to the even digit as Java does.
fn java_double_expected(value: f64) -> (String, bool) {
    let reference = json_text::java_double(value);
    if !value.is_finite() || value == 0.0 {
        return (reference, false);
    }
    let magnitude = value.abs();
    let shortest = format!("{magnitude:e}");
    let one_digit = !shortest.split('e').next().unwrap_or("").contains('.');
    let two = format!("{magnitude:.1e}");
    if one_digit && two.as_bytes()[2] != b'0' && two.parse::<f64>() == Ok(magnitude) {
        assert!(magnitude < 1e-3, "a one-digit double with a nearer two-digit decimal is tiny: {two}");
        let (mantissa, exponent) = two.split_once('e').expect("an exponent");
        let sign = if value < 0.0 { "-" } else { "" };
        return (format!("{sign}{mantissa}E{exponent}"), true);
    }
    let ours = significant_digits(&reference);
    let even = significant_digits(&serde_json::to_string(&magnitude).expect("a finite double"));
    if ours == even {
        return (reference, false);
    }
    // A tie: the same digits but the last, which is one less and even.
    let (last_ours, last_even) = (ours.as_bytes()[ours.len() - 1], even.as_bytes()[even.len() - 1]);
    assert!(
        ours.len() == 17 && even.len() == 17 && ours[..16] == even[..16] && last_ours == last_even + 1 && last_even % 2 == 0,
        "the digits of {reference} and of serde_json ({even}) differ otherwise than by a tie"
    );
    let at = reference.find('E').unwrap_or(reference.len()) - 1;
    assert_eq!(reference.as_bytes()[at], last_ours, "the last digit of {reference}");
    let mut text = reference.clone();
    text.replace_range(at..=at, &char::from(last_even).to_string());
    assert_eq!(text.parse::<f64>(), Ok(value), "{text} reads back");
    (text, true)
}

/// Whether two answers are the same but for doubles written with other digits of the same value (see
/// `java_double_expected`): everything outside the number texts is equal and each pair of number texts reads as the
/// same double.
fn same_but_double_digits(want: &str, got: &str) -> bool {
    fn pieces(text: &str) -> Vec<(bool, &str)> {
        let bytes = text.as_bytes();
        let numeric = |b: u8| b.is_ascii_digit() || matches!(b, b'.' | b'E' | b'-');
        let mut out = Vec::new();
        let mut from = 0;
        for i in 1..=bytes.len() {
            if i == bytes.len() || numeric(bytes[i]) != numeric(bytes[from]) {
                out.push((numeric(bytes[from]), &text[from..i]));
                from = i;
            }
        }
        out
    }
    let (a, b) = (pieces(want), pieces(got));
    a.len() == b.len()
        && a.iter().zip(&b).all(|((na, ta), (nb, tb))| {
            ta == tb || (*na && *nb && matches!((ta.parse::<f64>(), tb.parse::<f64>()), (Ok(x), Ok(y)) if x.to_bits() == y.to_bits()))
        })
}

/// `same_but_double_digits` over the columns of an answer, a column in hex (the pretty text) compared as its text.
fn same_answer_but_double_digits(want: &str, got: &str) -> bool {
    let unhex = |column: &str| -> Option<String> {
        if column.is_empty() || column.len() % 2 != 0 || !column.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let bytes: Option<Vec<u8>> =
            (0..column.len() / 2).map(|i| u8::from_str_radix(&column[2 * i..2 * i + 2], 16).ok()).collect();
        String::from_utf8(bytes?).ok()
    };
    let (a, b): (Vec<&str>, Vec<&str>) = (want.split('\t').collect(), got.split('\t').collect());
    a.len() == b.len()
        && a.iter().zip(&b).all(|(x, y)| {
            x == y
                || same_but_double_digits(x, y)
                || matches!((unhex(x), unhex(y)), (Some(tx), Some(ty)) if same_but_double_digits(&tx, &ty))
        })
}

fn json_mode_letter(mode: &str) -> char {
    match mode {
        "parse" => 'p',
        "prefix" => 'x',
        "keys" => 'k',
        "claims" => 'c',
        "frame" => 'f',
        "replace" => 'r',
        "replaceAll" => 'a',
        "union" => 'u',
        "official" => 'o',
        "officialDeep" => 'O',
        "noting" => 'n',
        other => panic!("unknown mode {other}"),
    }
}

/// The body a row of verification/pict/rtdb-json-read.tsv stands for.
fn pict_json_text(shape: &str, text: &str, number: &str, layout: &str) -> String {
    let string = match text {
        "none" => None,
        "plain" | "loneInKey" => Some("abc"),
        "escapes" => Some(r#"a\n\t\"\\\/A\b\f\r"#),
        "multibyte" => Some("é€😀"),
        "pair" => Some(r"😀"),
        "loneHigh" => Some(r"x\ud83d"),
        "loneLow" => Some(r"\udc00y"),
        "nulEscape" => Some(r"a\u0000b"),
        "rawControl" => Some("a\u{1}b"),
        other => panic!("unknown text {other}"),
    };
    let num = match number {
        "none" => None,
        "int" => Some("42"),
        "i64Max" => Some("9223372036854775807"),
        "beyondI64" => Some("9223372036854775808"),
        "double" => Some("1.5"),
        "exponent" => Some("2.5E-3"),
        "huge" => Some("1e400"),
        "underflow" => Some("-1e-400"),
        "leadingZero" => Some("01"),
        other => panic!("unknown number {other}"),
    };
    let literal = string.map(|s| format!("\"{s}\""));
    let v1 = literal.clone().or_else(|| num.map(str::to_owned)).expect("a value");
    let v2 = num.map(str::to_owned).or(literal).expect("a value");
    let k = if text == "loneInKey" { r#""k\ud83d""# } else { r#""k""# };
    let body = match shape {
        "scalar" => v2,
        "array" => format!("[{v1},{v2}]"),
        "object" => format!(r#"{{{k}:{v1},"n":{v2}}}"#),
        "nested" => format!(r#"{{"a":{{{k}:[{v1},{{"b":{v2}}}]}},"c":null}}"#),
        "dupKey" => format!("{{{k}:{v1},{k}:{v2}}}"),
        "dupNull" => format!(r#"{{"a":{v1},"a":null,"b":{v2}}}"#),
        "valueWrapper" => format!(r#"{{".value":{v1},".priority":{v2}}}"#),
        "valueMixed" => format!(r#"{{".value":{v1},{k}:{v2}}}"#),
        "svMixed" => format!(r#"{{{k}:{v1},".sv":"timestamp"}}"#),
        "priority" => format!(r#"{{".priority":{v2},{k}:{v1}}}"#),
        "frame" => format!(r#"{{"t":"d","d":{{"r":1,"a":"p","b":{{"p":{v1},"d":{{{k}:{v2}}}}}}}}}"#),
        "authvar" => format!(r#"{{"d":{{"b":{{"authvar":{{{k}:{v1}}},"p":{v2}}}}}}}"#),
        "claims" => format!(r#"{{"iat":{v2},{k}:{v1}}}"#),
        other => panic!("unknown shape {other}"),
    };
    match layout {
        "tight" => body,
        "spaced" => format!(" {}\n", body.replace(',', " ,\n  ").replace(':', " :\t")),
        "trailingValue" => format!("{body} 1"),
        "trailingGarbage" => format!("{body}x"),
        other => panic!("unknown layout {other}"),
    }
}

/// The double a row of verification/pict/rtdb-java-double.tsv stands for.
fn pict_double(sign: &str, range: &str, digits: &str, neighbor: &str) -> f64 {
    let pattern = match digits {
        "one" => "1",
        "two" => "12",
        "nine" => "123456789",
        "sixteen" => "1234567890123456",
        "seventeen" => "12345678901234567",
        other => panic!("unknown digits {other}"),
    };
    let exponent = match range {
        "negExp3" => -100,
        "negExp2" => -10,
        "belowMilli" => -4,
        "atMilli" => -3,
        "fraction" => -1,
        "unit" => 0,
        "thousands" => 3,
        "belowTenMillion" => 6,
        "atTenMillion" => 7,
        "exp2" => 10,
        "exp3" => 100,
        "huge" => 307,
        _ => 0,
    };
    let magnitude: f64 = match range {
        "minSubnormal" => f64::from_bits(1),
        "subnormal" => f64::from_bits(if digits == "one" { 2 } else { 3 }),
        _ => format!("{}.{}0e{exponent}", &pattern[..1], &pattern[1..]).parse().expect("a double"),
    };
    let bits = match neighbor {
        "exact" => magnitude.to_bits(),
        "next" => magnitude.to_bits() + 1,
        "previous" => magnitude.to_bits() - 1,
        other => panic!("unknown neighbor {other}"),
    };
    let value = f64::from_bits(bits);
    if sign == "negative" {
        -value
    } else {
        value
    }
}

fn json_random_number(rng: &mut Rng) -> String {
    const POOL: &[&str] = &[
        "0", "-0", "1", "-1", "1.0", "1.5", "-2.5", "1e2", "1E-2", "1e400", "-1e400", "1e-400", "-0.0", "0e0",
        "9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809",
        "12345678901234567890", "0.1", "0.30000000000000004", "1e7", "1e-5", "0.001", "9999999.999999998",
        "2.2250738585072014e-308", "1.7976931348623157e308", "1.7976931348623159e308", "9007199254740993",
        "9007199254740993.0", "9007199254740993.0000000000000000000000001", "123456789.123456789e-5", "1e23",
        "8.41e21", "2e-3", "01", "1.", ".5", "+1", "1e", "0x10", "-",
    ];
    if rng.below(3) != 0 {
        return (*rng.pick(POOL)).to_owned();
    }
    let mut text = String::new();
    if rng.below(4) == 0 {
        text.push('-');
    }
    let whole_max = if rng.below(8) == 0 { 40 } else { 19 };
    let whole = 1 + rng.below(whole_max);
    for i in 0..whole {
        let digit = if i == 0 { 1 + rng.below(9) } else { rng.below(10) };
        text.push(char::from(b'0' + digit as u8));
    }
    if rng.below(2) == 0 {
        text.push('.');
        let fraction_max = if rng.below(8) == 0 { 60 } else { 18 };
        for _ in 0..=rng.below(fraction_max) {
            text.push(char::from(b'0' + rng.below(10) as u8));
        }
    }
    if rng.below(2) == 0 {
        text.push(if rng.below(2) == 0 { 'e' } else { 'E' });
        let exponent = rng.below(560) as i64 - 280;
        if exponent >= 0 && rng.below(2) == 0 {
            text.push('+');
        }
        text.push_str(&exponent.to_string());
    }
    text
}

fn json_random_string(rng: &mut Rng, key: bool) -> String {
    const KEYS: &[&str] = &[
        "a", "b", "c", "0", "1", "2", "10", "01", "-1", ".value", ".sv", ".priority", "iat", "d", "b", "p",
        "authvar", "", "é", "😀", "\u{e000}", r"k\ud83d", r"a", "a.b", "increment",
    ];
    const PIECES: &[&str] = &[
        "a", "b", " ", r"\n", r"A", r"é", "é", "€", "😀", r"😀", r"\ud83d", r"\udc00", r#"\""#,
        r"\\", r"\/", r"\u0000", "/", ".", "$", "#", "[", "]", "\u{7f}", r"\b", r"\f", r"\r", r"\t", "timestamp",
        r"𐀀", r"\x", "\u{1f}",
    ];
    if key && rng.below(6) != 0 {
        return format!("\"{}\"", rng.pick(KEYS));
    }
    let mut text = String::from("\"");
    for _ in 0..rng.below(5) {
        text.push_str(rng.pick(PIECES));
    }
    text.push('"');
    text
}

fn json_random_space(rng: &mut Rng, out: &mut String) {
    const SPACES: &[&str] = &["", "", "", "", " ", "\n", "\r\n", "\t", "  "];
    out.push_str(rng.pick(SPACES));
}

fn json_random_value(rng: &mut Rng, depth: u32, out: &mut String) {
    let choice = if depth >= 5 { rng.below(6) } else { rng.below(11) };
    match choice {
        0 => out.push_str("null"),
        1 => out.push_str(if rng.below(2) == 0 { "true" } else { "false" }),
        2 | 3 => out.push_str(&json_random_number(rng)),
        4 | 5 => out.push_str(&json_random_string(rng, false)),
        6 | 7 => {
            out.push('[');
            let count = rng.below(4);
            for i in 0..count {
                if i > 0 {
                    out.push(',');
                }
                json_random_space(rng, out);
                json_random_value(rng, depth + 1, out);
                json_random_space(rng, out);
            }
            out.push(']');
        }
        _ => {
            out.push('{');
            let count = rng.below(5);
            for i in 0..count {
                if i > 0 {
                    out.push(',');
                }
                json_random_space(rng, out);
                let key = json_random_string(rng, true);
                out.push_str(&key);
                json_random_space(rng, out);
                out.push(':');
                json_random_space(rng, out);
                if key == "\".sv\"" && rng.below(3) != 0 {
                    out.push_str(if rng.below(2) == 0 { "\"timestamp\"" } else { "{\"increment\":2}" });
                } else {
                    json_random_value(rng, depth + 1, out);
                }
                json_random_space(rng, out);
            }
            out.push('}');
        }
    }
}

/// A random body: mostly JSON, sometimes with one character taken away, added or changed.
fn json_random_text(rng: &mut Rng) -> String {
    const NOISE: &[char] = &[
        '{', '}', '[', ']', '"', ',', ':', '\\', '0', '1', '9', 'e', 'E', '+', '-', '.', 't', 'n', ' ', '\u{1}', 'é',
        'u', 'd',
    ];
    let mut text = String::new();
    json_random_space(rng, &mut text);
    json_random_value(rng, 0, &mut text);
    json_random_space(rng, &mut text);
    if rng.below(5) == 0 && !text.is_empty() {
        let mut chars: Vec<char> = text.chars().collect();
        let at = rng.below(chars.len() as u64) as usize;
        match rng.below(3) {
            0 => {
                chars.remove(at);
            }
            1 => chars.insert(at, *rng.pick(NOISE)),
            _ => chars[at] = *rng.pick(NOISE),
        }
        text = chars.into_iter().collect();
    }
    text
}

fn run_json_script_lines(c_cli: &str, lines: &[String]) -> Vec<String> {
    let mut child = Command::new(c_cli)
        .arg("diff-rtdb")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-rtdb");
    let mut stdin = child.stdin.take().unwrap();
    let owned = lines.to_vec();
    let writer = std::thread::spawn(move || {
        for line in &owned {
            writeln!(stdin, "&{line}").unwrap();
        }
    });
    let out = child.wait_with_output().expect("wait femu_cli diff-rtdb");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-rtdb failed on the JSON script: {:?}", out.status);
    BufReader::new(&out.stdout[..]).lines().map(Result::unwrap).collect()
}

fn hex_or_dash(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_owned()
    } else {
        hex(bytes)
    }
}

/// The JSON reader and renderer against `fireemu_adapter_database::{json_parse, json_text, body_text}`: the two
/// PICT tables, random bodies under every reading, the bodies written to a tree and read back in every form,
/// doubles in Java's form, and the decoding of bytes that are not UTF-8.
/// With `FEMU_RTDB_JSON_GOLDEN_OUT` set, the PICT rows and the first random lines are also written with the
/// expected answers, for the C unit test (test/data/rtdb/json-cases.golden).
pub fn run_diff_rtdb_json(c_cli: &str) {
    let mut rng = Rng(0x6a73_6f6e_7274_6434);
    let mut lines: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    let mut java_differences = 0usize;

    let push_text = |lines: &mut Vec<String>, expected: &mut Vec<String>, mode: char, text: &str, more: u64| {
        let column = hex_or_dash(text.as_bytes());
        lines.push(format!("R\t{mode}\t{column}"));
        expected.push(json_read_answer(mode, text));
        if more & 1 != 0 {
            lines.push(format!("P\t{column}"));
            expected.push(match json_parse::parse(text) {
                Ok(json) => hex(json_text::render(&json, json_text::Style::Pretty).as_bytes()),
                Err(_) => "ERR".to_owned(),
            });
        }
        if more & 2 != 0 {
            lines.push(format!("T\t{column}"));
            expected.push(json_tree_answer(text));
        }
    };
    let mut push_double = |lines: &mut Vec<String>, expected: &mut Vec<String>, value: f64| {
        let (text, differs) = java_double_expected(value);
        java_differences += usize::from(differs);
        lines.push(format!("D\t{:016x}", value.to_bits()));
        expected.push(text);
    };

    let table = std::fs::read_to_string("verification/pict/rtdb-json-read.tsv").expect("rtdb-json-read.tsv");
    for row in table.lines().skip(1) {
        let cols: Vec<&str> = row.split('\t').collect();
        let [mode, shape, text, number, layout] = cols.as_slice() else {
            panic!("malformed PICT row {row:?}");
        };
        let body = pict_json_text(shape, text, number, layout);
        push_text(&mut lines, &mut expected, json_mode_letter(mode), &body, 3);
    }
    let table = std::fs::read_to_string("verification/pict/rtdb-java-double.tsv").expect("rtdb-java-double.tsv");
    for row in table.lines().skip(1) {
        let cols: Vec<&str> = row.split('\t').collect();
        let [sign, range, digits, neighbor] = cols.as_slice() else {
            panic!("malformed PICT row {row:?}");
        };
        push_double(&mut lines, &mut expected, pict_double(sign, range, digits, neighbor));
    }
    let pict_lines = lines.len();

    // Random bodies under a random reading; some also rendered pretty and written to a tree.
    const MODES: &[char] = &['p', 'x', 'k', 'c', 'f', 'F', 'r', 'a', 'u', 'o', 'O', 'n'];
    let bodies = 40_000usize;
    let mut golden_lines = 0usize;
    for i in 0..bodies {
        let text = json_random_text(&mut rng);
        let mode = *rng.pick(MODES);
        let more = match rng.below(6) {
            0 => 1,
            1 | 2 => 2,
            _ => 0,
        };
        push_text(&mut lines, &mut expected, mode, &text, more);
        if i == 1_199 {
            golden_lines = lines.len();
        }
    }

    // Doubles: the boundaries of the plain notation, the extremes, powers of ten, random bits, short decimals.
    let doubles_from = lines.len();
    for text in [
        "1e10", "1e-5", "4.9e-324", "1e7", "9999999.999999998", "0.001", "9.999999999999998e-4", "1e-3", "1e-4",
        "1e6", "1.7976931348623157e308", "2.2250738585072014e-308", "2.225073858507201e-308", "0.1", "0.3", "1e21",
        "1e22", "1e23", "8.41e21", "5e-324", "1e-323", "1.5e-323", "2e-323", "9007199254740993", "0.5", "123456.7",
    ] {
        let value: f64 = text.parse().expect("a double");
        push_double(&mut lines, &mut expected, value);
        push_double(&mut lines, &mut expected, -value);
    }
    for value in [0.0, -0.0, f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
        push_double(&mut lines, &mut expected, value);
    }
    for exponent in -330i32..=310 {
        for mantissa in ["1", "9", "1.5", "9.999999999999999", "1.0000000000000002"] {
            let value: f64 = format!("{mantissa}e{exponent}").parse().expect("a double");
            push_double(&mut lines, &mut expected, value);
        }
    }
    for bits in 1u64..=3000 {
        push_double(&mut lines, &mut expected, f64::from_bits(bits));
    }
    for _ in 0..30_000 {
        let value = match rng.below(3) {
            0 => f64::from_bits(rng.next()),
            1 => format!("{}e{}", rng.below(100_000), rng.below(660) as i64 - 340).parse().expect("a double"),
            _ => (rng.below(2_000_000_000) as f64 - 1e9) / [1.0, 10.0, 100.0, 1e3, 1e6][rng.below(5) as usize],
        };
        push_double(&mut lines, &mut expected, value);
    }
    let doubles = lines.len() - doubles_from;

    // Bytes that are not UTF-8: the text they decode to, then that text read.
    let decoded_from = lines.len();
    const BYTES: &[u8] = &[
        b'{', b'}', b'[', b']', b'"', b':', b',', b'a', b'1', b' ', 0x80, 0xbf, 0xc2, 0xc3, 0xa9, 0xe0, 0xa0, 0xe2,
        0x82, 0xac, 0xed, 0x9f, 0xb0, 0xf0, 0x90, 0x9f, 0x98, 0xf4, 0x8f, 0xff, 0xc0, 0xf5, 0xef, 0xbb,
    ];
    let mut decodings = 0usize;
    let mut decode = |lines: &mut Vec<String>, expected: &mut Vec<String>, bytes: &[u8]| {
        let text = body_text::decode_as_official(bytes);
        let utf8 = matches!(text, std::borrow::Cow::Borrowed(_));
        lines.push(format!("Y\t{}", hex_or_dash(bytes)));
        expected.push(format!("{}\t{}", u8::from(utf8), hex(text.as_bytes())));
        lines.push(format!("R\tp\t{}", hex_or_dash(text.as_bytes())));
        expected.push(json_read_answer('p', &text));
        decodings += 1;
    };
    for a in 0u16..=255 {
        for b in [0x00u8, 0x41, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc2, 0xe0, 0xed, 0xf0, 0xf4, 0xff] {
            decode(&mut lines, &mut expected, &[a as u8, b, 0x80, 0x22]);
        }
    }
    for _ in 0..20_000 {
        let len = rng.below(14) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| *rng.pick(BYTES)).collect();
        decode(&mut lines, &mut expected, &bytes);
    }
    let _ = decoded_from;

    let answers = run_json_script_lines(c_cli, &lines);
    assert_eq!(answers.len(), lines.len(), "femu_cli answered {} of {} JSON script lines", answers.len(), lines.len());
    let mut divergences = 0usize;
    let mut other_digits = 0usize;
    let mut accepted: Vec<&String> = Vec::with_capacity(lines.len());
    for ((line, want), got) in lines.iter().zip(&expected).zip(&answers) {
        if got != want && !line.starts_with('D') && same_answer_but_double_digits(want, got) {
            // A body holding a double the reference writes with other digits than Java (the doubles themselves are
            // compared with Java's text in the `D` lines).
            other_digits += 1;
            accepted.push(got);
            continue;
        }
        accepted.push(want);
        if got != want {
            divergences += 1;
            if divergences <= 10 {
                let mut shown = line.clone();
                if let Some(column) = line.rsplit('\t').next() {
                    if !line.starts_with('D') && column != "-" {
                        let bytes: Vec<u8> = (0..column.len() / 2)
                            .map(|i| u8::from_str_radix(&column[2 * i..2 * i + 2], 16).unwrap_or(b'?'))
                            .collect();
                        shown = format!("{line}  ({})", esc(&bytes));
                    }
                }
                eprintln!("[diff-oracle] rtdb JSON divergence: {shown}\n  reference: {want}\n  C:         {got}");
            }
        }
    }
    assert_eq!(divergences, 0, "{divergences} RTDB JSON divergences");
    if let Ok(path) = std::env::var("FEMU_RTDB_JSON_GOLDEN_OUT") {
        let mut text = String::from(
            "# Lines of the JSON script (native/rtdb/femu_rtdb_json_script.h) and the expected answers, written by\n# tools/diff-oracle (FEMU_RTDB_JSON_GOLDEN_OUT): the rows of verification/pict/rtdb-json-read.tsv and\n# rtdb-java-double.tsv, then random bodies. The answers are those of fireemu_adapter_database, but for the\n# doubles Java writes otherwise than it does (4.9E-324), where they are Java's (the nearest two-digit decimal for the smallest doubles, the even digit of a tie).\n",
        );
        for (line, want) in lines.iter().zip(&accepted).take(golden_lines) {
            if line.len() + want.len() < 6000 {
                text.push_str(&format!("{line} => {want}\n"));
            }
        }
        std::fs::write(&path, text).expect("write the golden JSON cases");
    }
    println!(
        "[diff-oracle] RTDB JSON: {} script lines ({pict_lines} from the PICT tables, {bodies} random bodies under 12 readings, {doubles} doubles, {decodings} byte strings decoded and read) matched `fireemu_adapter_database` 100% (0 divergences; {java_differences} doubles compared with the digits Java writes where the reference writes others, and {other_digits} bodies holding such a double compared as values).",
        lines.len()
    );
}

// --- Unit 12b: the admission of the regular-expression literals of rules (the product: femu_rtdb_rules_regex_admit, asked through test/rtdb12b/femu_rtdb_regex_probe.h) ---

// The reference's check is private to its crate (`rules::regex_admission::check` is `pub(super)`), so its source is
// compiled here as a module of the oracle: the same code, called with any pattern. `regex_through_rules` below also
// asks the crate's public `Rules::compile`, which reaches the same check through the rules lexer.
#[allow(dead_code, unused_imports, clippy::all, clippy::pedantic)]
#[path = "../../../../firebase-emulator/crates/fireemu-core-database/src/rules/regex_admission.rs"]
mod regex_admission;

use fireemu_core_database::rules::{RuleSource, RuleSpec, Rules, SourceExpr};

const REGEX_RESOURCE: &str = "Illegal regular expression, could not determinize efficiently";
const REGEX_CASE_RANGE: &str = "Could not check regular expression: case-insensitive range ends at U+FFFF";
const REGEX_GRAMMAR: &str = "Could not check regular expression: admission grammar disagrees with the literal parser";

fn regex_kind(message: &str) -> Option<&'static str> {
    match message {
        REGEX_RESOURCE => Some("resource"),
        REGEX_CASE_RANGE => Some("case-range"),
        REGEX_GRAMMAR => Some("grammar"),
        "Could not check regular expression: admission invariant failed" => Some("invariant"),
        _ => None,
    }
}

/// The reference's answer for a literal.
fn regex_reference(pattern: &str, ci: bool) -> &'static str {
    match regex_admission::check(pattern, ci) {
        Ok(()) => "ok",
        Err(message) => regex_kind(message).unwrap_or_else(|| panic!("unexpected admission message: {message}")),
    }
}

/// Whether the rules lexer hands the admission check exactly this pattern when it stands between slashes: no slash,
/// no line terminator, nothing the lexer drops (format characters), and not ending in an escape of the closing slash.
fn regex_spellable(pattern: &str) -> bool {
    let plain = |c: char| {
        (' '..='~').contains(&c) && c != '/'
            || matches!(c, 'é' | 'İ' | 'ſ' | 'K' | 'ａ' | '中' | '、' | '😀' | '𝒳' | '\u{fffe}' | '\u{ffff}')
    };
    let trailing = pattern.chars().rev().take_while(|c| *c == '\\').count();
    pattern.chars().all(plain) && trailing % 2 == 0
}

/// The answer of the public `Rules::compile` for a rule that holds the literal: `None` when another check of the
/// rules answers first (the shape of the pattern, say), which is not this unit's.
fn regex_through_rules(pattern: &str, ci: bool) -> Option<&'static str> {
    let expr = format!("'x'.matches(/{pattern}/{})", if ci { "i" } else { "" });
    let source = RuleSource::Expr(SourceExpr {
        text: expr.clone(),
        positions: (0..=expr.chars().count()).map(|i| (1, i + 1)).collect(),
        second_units: Vec::new(),
    });
    let mut node = RuleSpec::default();
    node.read = Some(source);
    let mut root = RuleSpec::default();
    root.children.insert("t".to_owned(), node);
    match Rules::compile(&root) {
        Ok(_) => Some("ok"),
        Err(error) => regex_kind(&error.message),
    }
}

/// The literal of a row of verification/pict/rtdb-regex-admission.tsv.
fn regex_pict_pattern(row: &[&str]) -> (String, bool) {
    let (atom, repeat, count, flag, chars, anchors) = (row[0], row[1], row[2], row[3], row[4], row[5]);
    let (c1, c2) = match chars {
        "ascii-letter" => ("a", "k"),
        "ascii-other" => ("!", "-"),
        "bmp-cased" => ("é", "İ"),
        "bmp-uncased" => ("、", "中"),
        "astral" => ("😀", "𝒳"),
        "last-unit" => ("\u{fffe}", "\u{ffff}"),
        other => panic!("chars {other}"),
    };
    let body = match atom {
        "literal" => format!("{c1}{c2}"),
        "dot" => ".".to_owned(),
        "class" => format!("[{c1}-{c2}]"),
        "negclass" => format!("[^{c1}-{c2}]"),
        "digit" => "\\d".to_owned(),
        "nonword" => "\\W".to_owned(),
        "group" => format!("({c1}{c2})"),
        "alternation" => format!("({c1}|{c1}{c2})"),
        other => panic!("atom {other}"),
    };
    let n: u64 = match count {
        "na" | "zero" => 0,
        "one" => 1,
        "small" => 3,
        "below-guard" => 2499,
        "above-guard" => 5001,
        "huge" => 2_147_483_647,
        other => panic!("count {other}"),
    };
    let repeated = match repeat {
        "none" => body,
        "star" => format!("{body}*"),
        "plus" => format!("{body}+"),
        "optional" => format!("{body}?"),
        "exact" => format!("{body}{{{n}}}"),
        "atleast" => format!("{body}{{{n},}}"),
        "range" => format!("{body}{{{},{n}}}", n.min(1)),
        "nested" => format!("({body}{{2}}){{{n}}}"),
        other => panic!("repeat {other}"),
    };
    let pattern = match anchors {
        "both" => format!("^{repeated}$"),
        "none" => repeated,
        "start" => format!("^{repeated}"),
        "end" => format!("{repeated}$"),
        other => panic!("anchors {other}"),
    };
    (pattern, flag == "i")
}

/// The literals of the reference's tests (regex_admission/tests.rs and tests/regex_admission.rs) that a pattern spells.
fn regex_test_patterns() -> Vec<(String, bool)> {
    let observed = [
        (r"^((k*?|-{0,2}[\]a]*){2,3}(k+?[@-[]+[@-[]{0,2}){0}!+?)+(-{0}()[A-z]*|[ -~]{0,2}[^a-z]{2,3}){2,3}\d|[@-[]+(\-+b+)*?([A-Z]?[Z-a]+?){2,3}$", false),
        (r"k{0}([^a]{2}|[\d]{2,3}\.*)+?(a[`-{]?[A-Z]+|[0-9a-f]*[`-{]+){2,3}", true),
        (r"^([!-Z]+?[-a]+|[@-[]*?(.{0}[^a-z]{2}|k{2})+([\w-][Z-a]){0}){2,3}[\]a]+([^a-z]+){2}", true),
        (r"([^AZ\\a]{2}{2}\{+*Z??|.[i- ]){2}{2}[~]\D|IB|[a][\]][y-s\--I0-\-]", true),
    ];
    let plain = [
        "^a$", "^(a+?){2}$", r"\W", r"^a\/$", r"[\]a]", "(?a)", "a**", r"\D", "^[😀]$", "^a**$", "^a+?$", "^(|a)$",
        "^(a|))$", r"^[a-\d]$", r"^[\\a]$", r"^\W$", r"^\n$", "^\"$", "^a{2147483647}$", "^a{2147483648}$",
        "^a{0000000000000000000000000000000000000000000001}$", "^a{2,1}$", "^😀$", "^[\u{fffe}-\u{ffff}]$", "^$", "",
        "^abc$", "a|b", "^[A-Z]$", "^[Z-a]$", "^İ$", "^a{2147483647,}$", "^(a*){2147483647,}$", "^(){2147483647,}$",
        "^.$", r"^\D$", "^\u{ffff}$", "^a{2,3}$", "^(a*b?)+$", "^(a*b?){2}$", "^(a*b?){2499}$", "^(a*b?){2500}$",
        "^a{4999}$", "^a{5000}$", "^a{4998,}$", "^a{4999,}$", "^(a*){5000}$", "^(a*){2147483647}$", "^(){2147483647}$",
        "^[aa]$", "^()*$", "^a+$", "^a{1}$", "^ab$", "^a?$", "^a*$", "^a{0,2}$", "^a{2}$", "^(){2}$", "^a{1}b$",
    ];
    let mut out: Vec<(String, bool)> = observed.iter().map(|(p, ci)| ((*p).to_owned(), *ci)).collect();
    for pattern in plain {
        out.push((pattern.to_owned(), false));
        out.push((pattern.to_owned(), true));
    }
    out.push(("^(".to_owned() + &"(".repeat(999) + "a" + &")".repeat(1000) + "$", false));
    out.push(("^a".to_owned() + &"?".repeat(2000) + "$", false));
    out.push(("^a".to_owned() + &"?".repeat(2000) + "($", false));
    out.push(("^".to_owned() + &vec!["a"; 300].join("|") + "$", true));
    out.push(("^[".to_owned() + &"a".repeat(300) + "]$", true));
    out.push((format!("^[^{}]$", "a".repeat(3000)), false));
    out
}

/// The regular-expression literals of the expressions of a recorded rules file, as the rules lexer reads them
/// (parse.rs `regex`), with the flag `i`; a literal with a character the lexer drops or with other flags is left out.
fn regex_literals_of(text: &str, out: &mut Vec<(String, bool)>) {
    let chars: Vec<char> = text.chars().collect();
    let dropped = |c: char| {
        matches!(c, '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{8e2}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}' | '\n' | '\r' | '\u{2028}' | '\u{2029}')
    };
    let marker: Vec<char> = "matches(/".chars().collect();
    let mut i = 0;
    'scan: while i + marker.len() <= chars.len() {
        if chars[i..i + marker.len()] != marker[..] {
            i += 1;
            continue;
        }
        i += marker.len();
        let mut pattern = String::new();
        let mut in_class = false;
        loop {
            let Some(&c) = chars.get(i) else { continue 'scan };
            i += 1;
            if dropped(c) {
                continue 'scan;
            }
            match c {
                '\\' => {
                    let Some(&next) = chars.get(i) else { continue 'scan };
                    if dropped(next) {
                        continue 'scan;
                    }
                    pattern.push(c);
                    pattern.push(next);
                    i += 1;
                }
                '[' => {
                    in_class = true;
                    pattern.push(c);
                }
                ']' => {
                    in_class = false;
                    pattern.push(c);
                }
                '/' if !in_class => break,
                other => pattern.push(other),
            }
        }
        let mut flags = String::new();
        while let Some(&c) = chars.get(i) {
            if !c.is_ascii_alphabetic() {
                break;
            }
            flags.push(c);
            i += 1;
        }
        if flags.is_empty() || flags == "i" {
            out.push((pattern, flags == "i"));
        }
    }
}

fn regex_json_strings(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(items) => items.iter().for_each(|item| regex_json_strings(item, out)),
        serde_json::Value::Object(map) => map.values().for_each(|item| regex_json_strings(item, out)),
        _ => {}
    }
}

/// Every literal of the recorded rules files of the official emulator (the reference's tests/fixtures/rules-*.json),
/// with what the record says of it: `Some(true)` the file loaded, `Some(false)` it was refused for this literal
/// ("could not determinize efficiently", the only literal of its expression), `None` otherwise.
fn regex_fixture_literals() -> Vec<(String, bool, Option<bool>)> {
    let root = std::env::var("FEMU_REFERENCE_ROOT")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../../firebase-emulator").to_owned());
    let dir = format!("{root}/crates/fireemu-core-database/tests/fixtures");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .expect("the reference's fixtures")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("rules-") && name.ends_with(".json"))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let text = std::fs::read_to_string(format!("{dir}/{name}")).unwrap();
        let records: serde_json::Value = serde_json::from_str(&text).expect("fixture json");
        for record in records.as_array().expect("fixture array") {
            let mut texts = Vec::new();
            if let Some(expr) = record.get("expr") {
                regex_json_strings(expr, &mut texts);
            }
            if let Some(rules) = record.get("rules") {
                regex_json_strings(rules, &mut texts);
            }
            let mut literals = Vec::new();
            for text in &texts {
                regex_literals_of(text, &mut literals);
            }
            let loaded = record.get("load").and_then(serde_json::Value::as_u64) == Some(200);
            let refused = record.get("error").and_then(serde_json::Value::as_str).is_some_and(|e| e.contains(REGEX_RESOURCE));
            let single = literals.len() == 1;
            for (pattern, ci) in literals {
                let official = if loaded {
                    Some(true)
                } else if refused && single {
                    Some(false)
                } else {
                    None
                };
                out.push((pattern, ci, official));
            }
        }
    }
    out
}

const REGEX_CHARS: &[&str] = &[
    "a", "a", "a", "b", "b", "c", "k", "z", "A", "Z", "0", "9", "_", "-", "!", "~", " ", "@", "`", "{", "é", "İ", "ſ", "K", "ａ", "中",
    "😀", "\u{ffff}", "\u{fffe}", "\u{0}", "\u{7f}", "\u{d7ff}", "\u{e000}",
];

fn regex_count(rng: &mut Rng) -> String {
    match rng.below(40) {
        0..=7 => "0".to_owned(),
        8..=17 => "1".to_owned(),
        18..=25 => "2".to_owned(),
        26..=30 => "3".to_owned(),
        31..=33 => (4 + rng.below(40)).to_string(),
        34 => (4990 + rng.below(20)).to_string(),
        35 => (2490 + rng.below(20)).to_string(),
        36 => "2147483647".to_owned(),
        37 => "2147483648".to_owned(),
        38 => format!("000{}", rng.below(4)),
        _ => (100 + rng.below(2000)).to_string(),
    }
}

fn regex_class(rng: &mut Rng) -> String {
    let mut out = String::from("[");
    if rng.below(4) == 0 {
        out.push('^');
    }
    for _ in 0..1 + rng.below(3) {
        match rng.below(10) {
            0..=3 => out.push_str(rng.pick(REGEX_CHARS)),
            4..=6 => {
                out.push_str(rng.pick(REGEX_CHARS));
                out.push('-');
                out.push_str(rng.pick(REGEX_CHARS));
            }
            7 => out.push_str(rng.pick(&["\\d", "\\w", "\\D", "\\W"])),
            8 => out.push_str(rng.pick(&["\\]", "\\\\", "\\-", "\\a", "\\^"])),
            _ => {
                out.push_str(rng.pick(REGEX_CHARS));
                out.push('-');
            }
        }
    }
    out.push(']');
    out
}

fn regex_alternation(rng: &mut Rng, depth: u32) -> String {
    let mut out = String::new();
    for branch in 0..1 + rng.below(3) {
        if branch > 0 {
            out.push('|');
        }
        for _ in 0..1 + rng.below(4) {
            let atom = match rng.below(if depth == 0 { 16 } else { 22 }) {
                0..=6 => (*rng.pick(REGEX_CHARS)).to_owned(),
                7..=8 => ".".to_owned(),
                9..=11 => regex_class(rng),
                12 => (*rng.pick(&["\\d", "\\w", "\\D", "\\W"])).to_owned(),
                13 => (*rng.pick(&["\\.", "\\\\", "\\(", "\\*", "\\n", "\\/"])).to_owned(),
                14 => "()".to_owned(),
                15 => format!("{}{}", rng.pick(REGEX_CHARS), rng.pick(REGEX_CHARS)),
                _ => format!("({})", regex_alternation(rng, depth - 1)),
            };
            out.push_str(&atom);
            for _ in 0..rng.below(8).saturating_sub(5) + u64::from(rng.below(2) == 0) {
                match rng.below(9) {
                    0..=1 => out.push('?'),
                    2..=3 => out.push('*'),
                    4 => out.push('+'),
                    5..=6 => out.push_str(&format!("{{{}}}", regex_count(rng))),
                    7 => out.push_str(&format!("{{{},}}", regex_count(rng))),
                    _ => out.push_str(&format!("{{{},{}}}", regex_count(rng), regex_count(rng))),
                }
            }
        }
    }
    out
}

fn regex_random(rng: &mut Rng) -> (String, bool) {
    let depth = rng.below(4) as u32;
    let mut body = regex_alternation(rng, depth);
    // A broken shape now and then: a structural character put in or taken out.
    if rng.below(12) == 0 {
        let mut chars: Vec<char> = body.chars().collect();
        let at = rng.below(chars.len() as u64 + 1) as usize;
        if rng.below(3) == 0 && !chars.is_empty() {
            chars.remove(at.min(chars.len() - 1));
        } else {
            chars.insert(at, *rng.pick(&['(', ')', '[', ']', '{', '}', '|', '*', '+', '?', '^', '$', '\\', ',', '-', 's']));
        }
        body = chars.into_iter().collect();
    }
    let pattern = match rng.below(4) {
        0 => format!("^{body}$"),
        1 => body,
        2 => format!("^{body}"),
        _ => format!("{body}$"),
    };
    (pattern, rng.below(3) == 0)
}

/// Literals at the guard: counts on both sides of 5001 subsets for each way a determinization grows.
fn regex_boundary_patterns() -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for n in 4994..=5004u32 {
        for pattern in [
            format!("^a{{{n}}}$"),
            format!("^a{{{n},}}$"),
            format!("^a{{0,{n}}}$"),
            format!("^a{{{},{n}}}$", n - 3),
            format!("^(a?){{{n}}}$"),
            format!("^{}b?$", "a".repeat(n as usize)),
            format!("^({})*$", "a".repeat(n as usize)),
            format!("^(b|{})$", "a".repeat(n as usize)),
            format!("{}", "a".repeat(n as usize)),
            format!("^[a-c]{{{n}}}x*$"),
        ] {
            out.push((pattern.clone(), false));
            out.push((pattern, true));
        }
    }
    for n in 2494..=2504u32 {
        for pattern in [
            format!("^(ab){{{n}}}$"),
            format!("^(a*b?){{{n}}}$"),
            format!("^(ab){{{n},}}$"),
            format!("^(a|bc){{{n}}}$"),
            format!("^(a?b){{0,{n}}}$"),
            format!("^(a*b?){{{n},}}$"),
        ] {
            out.push((pattern.clone(), false));
            out.push((pattern, true));
        }
    }
    for k in 6..=14u32 {
        for pattern in [
            format!("^[ab]*a[ab]{{{k}}}$"),
            format!("^(a|b)*a(a|b){{{k}}}c?$"),
            format!("a.{{{k}}}"),
            format!("^.*a.{{{k}}}$"),
            format!("^(a|aa){{{k}}}(b|bb){{{k}}}$"),
            format!("^((a|b){{{k}}}){{{k}}}$"),
            format!("^(a{{{k}}}|b{{{k},}}){{{k}}}$"),
            format!("^([^a]{{{k}}}|\\W){{2,}}$"),
            format!("x{{{k}}}|y{{{k}}}"),
            format!("^(\\d{{{k}}}-?){{{k}}}$"),
            format!("[a-z]{{{k}}}[0-9]{{{k}}}"),
            format!("^(.{{{k}}})*a$"),
        ] {
            out.push((pattern.clone(), false));
            out.push((pattern, true));
        }
    }
    out
}

/// The admission of regular-expression literals against the reference's `regex_admission::check`: the PICT table,
/// the literals of the reference's tests and of the recorded rules files, literals at the guard, and random ones.
/// With `FEMU_RTDB_REGEX_GOLDEN_OUT` set, all but the tail of the random ones are also written with the reference's
/// answers, for the C unit test (test/data/rtdb/regex-admission.golden).
pub fn run_diff_rtdb_regex(c_cli: &str) {
    let mut cases: Vec<(String, bool)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut sections: Vec<(&str, usize)> = Vec::new();
    let mut push = |cases: &mut Vec<(String, bool)>, case: (String, bool)| {
        if seen.insert(case.clone()) {
            cases.push(case);
        }
    };
    let table = std::fs::read_to_string("verification/pict/rtdb-regex-admission.tsv").expect("rtdb-regex-admission.tsv");
    for line in table.lines().skip(1) {
        let row: Vec<&str> = line.split('\t').collect();
        push(&mut cases, regex_pict_pattern(&row));
    }
    sections.push(("the rows of verification/pict/rtdb-regex-admission.tsv", cases.len()));
    for case in regex_test_patterns() {
        push(&mut cases, case);
    }
    sections.push(("the literals of the reference's tests", cases.len()));
    let fixtures = regex_fixture_literals();
    for (pattern, ci, _) in &fixtures {
        push(&mut cases, (pattern.clone(), *ci));
    }
    sections.push(("the literals of the recorded rules files of the official emulator 4.11.2", cases.len()));
    for case in regex_boundary_patterns() {
        push(&mut cases, case);
    }
    sections.push(("literals at the guard", cases.len()));
    let mut rng = Rng(0x7265_6765_7831_3262);
    // The reference takes seconds and gigabytes for some of these, and the product up to its bound of 100,000,000
    // steps (seconds) for others, so `make diff-test` asks 3,000 (the ones test/data/rtdb/regex-admission.golden also
    // holds). FEMU_RTDB_REGEX_RANDOM=30000 asks the full set of the verification (with FEMU_RTDB_REGEX_ANSWERS, the
    // reference's answers are kept between runs).
    let random: usize = std::env::var("FEMU_RTDB_REGEX_RANDOM").ok().and_then(|n| n.parse().ok()).unwrap_or(3_000);
    for i in 0..random {
        push(&mut cases, regex_random(&mut rng));
        if i == 2999 {
            sections.push(("random literals", cases.len()));
        }
    }

    // The reference's answers. Its check bounds neither its time nor its memory (one literal can hold gigabytes), so
    // it runs in worker processes that a watchdog stops at a bound; what a small bound stops is asked again, one
    // at a time, under a large one. The first 40000 literals the rules lexer passes on unchanged are also asked
    // through `Rules::compile`.
    let mut through_left = 40_000usize;
    let jobs: Vec<RegexJob> = cases
        .iter()
        .map(|(pattern, ci)| {
            let through = through_left > 0 && regex_spellable(pattern);
            through_left -= usize::from(through);
            RegexJob { pattern: pattern.clone(), ci: *ci, through }
        })
        .collect();
    // FEMU_RTDB_REGEX_ANSWERS names a file that keeps the reference's answers from one run to the next (they
    // depend on the reference alone): line 1 is `# oracle-sha256=<digest>` identifying this oracle binary, followed by
    // `<pattern in hex> TAB <0|1> TAB <answer> TAB <through>`. Stale caches from another oracle binary are discarded,
    // and any `unanswered` entries are always retried.
    let oracle_id = {
        use sha2::{Digest, Sha256};
        let exe = std::env::current_exe().expect("the oracle's own path");
        let bytes = std::fs::read(&exe).expect("read the oracle executable for cache identity");
        hex(&Sha256::digest(&bytes))
    };
    let expected_header = format!("# oracle-sha256={oracle_id}");
    let cache_path = std::env::var("FEMU_RTDB_REGEX_ANSWERS").ok();
    let mut cached: std::collections::HashMap<(String, bool), (String, String)> = std::collections::HashMap::new();
    // Keep the same exclusive lock from identity validation through the final worker write. Otherwise a
    // competing oracle can reset the header between validation and append, mixing two sets of answers.
    let sink = std::sync::Mutex::new(cache_path.as_ref().map(|path| {
        use std::io::{Read, Seek};
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .expect("open the answers file");
        file.lock().expect("lock the answers file");
        let mut text = String::new();
        file.read_to_string(&mut text).expect("read the answers file");
        let mut lines = text.lines();
        if lines.next() == Some(expected_header.as_str()) && text.ends_with('\n') {
            for line in lines {
                let cols: Vec<&str> = line.split('\t').collect();
                if cols.len() == 4 && matches!(cols[1], "0" | "1") && cols[2] != "unanswered" {
                    cached.insert((cols[0].to_owned(), cols[1] == "1"), (cols[2].to_owned(), cols[3].to_owned()));
                }
            }
        } else {
            if !text.is_empty() {
                eprintln!("[diff-oracle] rtdb regex: ignoring stale or incomplete cache");
            }
            file.set_len(0).expect("discard stale answers");
            file.rewind().expect("rewind the answers file");
            writeln!(file, "{expected_header}").expect("write cache oracle identity header");
        }
        file
    }));
    let mut replies: Vec<Option<(&'static str, RegexThrough)>> = vec![None; jobs.len()];
    let mut known = vec![false; jobs.len()];
    for (i, job) in jobs.iter().enumerate() {
        if let Some((kind, through)) = cached.get(&(hex(job.pattern.as_bytes()), job.ci)) {
            if !job.through || through != "-" {
                known[i] = true;
                replies[i] = Some((regex_static(kind), regex_through_of(through)));
            }
        }
    }
    let fresh: Vec<usize> = (0..jobs.len()).filter(|&i| !known[i]).collect();
    eprintln!("[diff-oracle] rtdb regex: {} literals, {} of them not yet answered by the reference", jobs.len(), fresh.len());
    let workers = std::env::var("FEMU_RTDB_RULES_JOBS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(6)
        .min(6);
    for (&i, reply) in fresh.iter().zip(regex_ask_workers(&jobs, &fresh, workers, 4 << 20, 20, &sink, false)) {
        replies[i] = reply;
    }
    let stopped: Vec<usize> = fresh.iter().copied().filter(|&i| replies[i].is_none()).collect();
    eprintln!("[diff-oracle] rtdb regex: {} literals stopped at 4 GiB or 20 s, asked again one at a time", stopped.len());
    for (&i, reply) in stopped.iter().zip(regex_ask_workers(&jobs, &stopped, 1, 24 << 20, 120, &sink, true)) {
        replies[i] = reply;
    }
    drop(sink);
    // An unanswered literal cannot contribute to a complete comparison.
    let unanswered: Vec<usize> = (0..jobs.len()).filter(|&i| replies[i].is_none()).collect();
    let expected: Vec<&'static str> = replies.iter().map(|reply| reply.map_or("unanswered", |(kind, _)| kind)).collect();

    // What the records say must be what the reference says.
    let index: std::collections::HashMap<&(String, bool), usize> = cases.iter().enumerate().map(|(i, case)| (case, i)).collect();
    let (mut loaded, mut refused) = (0usize, 0usize);
    for (pattern, ci, official) in &fixtures {
        let want = expected[index[&(pattern.clone(), *ci)]];
        match official {
            Some(true) => {
                loaded += 1;
                assert_eq!(want, "ok", "the official emulator loaded /{pattern}/ (i: {ci}); the reference answers {want}");
            }
            Some(false) => {
                refused += 1;
                assert_eq!(want, "resource", "the official emulator refused /{pattern}/ (i: {ci}); the reference answers {want}");
            }
            None => {}
        }
    }

    if let Ok(path) = std::env::var("FEMU_RTDB_REGEX_GOLDEN_OUT") {
        let mut text = String::from(
            "# Regular-expression literals of rules and the answers of the reference's regex_admission::check, written by\n# tools/diff-oracle (FEMU_RTDB_REGEX_GOLDEN_OUT): <pattern, UTF-8 in hex> TAB <flag i: 0|1> TAB\n# <ok|resource|case-range|grammar>.\n",
        );
        let mut from = 0;
        for (title, to) in &sections {
            text.push_str(&format!("# --- {title} ---\n"));
            for ((pattern, ci), want) in cases[from..*to].iter().zip(&expected[from..*to]) {
                if pattern.len() <= 8000 && *want != "unanswered" {
                    text.push_str(&format!("{}\t{}\t{want}\n", hex(pattern.as_bytes()), u8::from(*ci)));
                }
            }
            from = *to;
        }
        std::fs::write(&path, text).expect("write the golden admissions");
    }

    let mut child = Command::new(c_cli)
        .arg("diff-rtdb")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-rtdb");
    let mut stdin = child.stdin.take().unwrap();
    let lines: Vec<String> = cases.iter().map(|(p, ci)| format!("R\t{}\t{}", hex(p.as_bytes()), u8::from(*ci))).collect();
    let writer = std::thread::spawn(move || {
        for line in &lines {
            writeln!(stdin, "{line}").unwrap();
        }
    });
    let out = child.wait_with_output().expect("wait femu_cli diff-rtdb");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-rtdb failed on the admissions: {:?}", out.status);
    let answers: Vec<String> = BufReader::new(&out.stdout[..]).lines().map(Result::unwrap).collect();
    assert_eq!(answers.len(), cases.len(), "femu_cli answered {} of {} admissions", answers.len(), cases.len());
    // Permitted C `limit` refusals: `(pattern, case_insensitive, expected_reference_answer, reason)`.
    // Any unpinned `limit` fails; any pin that no longer matches fails as stale.
    const PERMITTED_C_LIMITS: &[(&str, bool, &str, &str)] = &[];
    let mut matched_limit_pins = vec![false; PERMITTED_C_LIMITS.len()];
    let find_limit_pin = |pattern: &str, ci: bool, want: &str| -> Option<usize> {
        PERMITTED_C_LIMITS
            .iter()
            .position(|&(p, p_ci, p_want, reason)| p == pattern && p_ci == ci && p_want == want && !reason.trim().is_empty())
    };
    let (mut divergences, mut loose, mut limited) = (0usize, 0usize, 0usize);
    for (((pattern, ci), want), got) in cases.iter().zip(&expected).zip(&answers) {
        // (Patterns are printed escaped: the generators put control characters in them.)
        assert!(matches!(got.as_str(), "ok" | "resource" | "case-range" | "grammar" | "invariant" | "limit"), "invalid RTDB regex C answer for {pattern:?} (i: {ci}): {got:?}");
        if got == "limit" {
            let pin_idx = find_limit_pin(pattern, *ci, want)
                .unwrap_or_else(|| panic!("unpinned RTDB regex C limit on {pattern:?} (i: {ci}); reference: {want}"));
            matched_limit_pins[pin_idx] = true;
            limited += 1;
            eprintln!("[diff-oracle] rtdb regex: pinned C bound on {pattern:?} (i: {ci}); reference: {want}");
            continue;
        }
        if *want == "unanswered" {
            eprintln!("[diff-oracle] rtdb regex: the reference did not answer {pattern:?} (i: {ci}) within its bound; C: {got}");
            continue;
        }
        if got != want {
            divergences += 1;
            if got == "ok" {
                loose += 1;
            }
            if divergences <= 40 {
                eprintln!("[diff-oracle] rtdb regex divergence: {pattern:?} (i: {ci})\n  reference: {want}\n  C:         {got}");
            }
        }
    }
    let stale_pins: Vec<_> = PERMITTED_C_LIMITS
        .iter()
        .zip(&matched_limit_pins)
        .filter_map(|(pin, &used)| (!used).then_some((pin.0, pin.1, pin.2)))
        .collect();
    assert!(stale_pins.is_empty(), "stale RTDB regex C limit pins: {stale_pins:?}");
    assert_eq!(divergences, 0, "{divergences} RTDB regex admission divergences ({loose} admitted by C alone; {limited} pinned C bounds)");

    let matched = cases.len() - unanswered.len() - limited;
    assert!(unanswered.is_empty(), "RTDB regex admission incomplete: {matched} matched, {limited} pinned, {} unresolved", unanswered.len());

    // The same answers through the crate's public interface.
    let (mut seam, mut other) = (0usize, 0usize);
    for (i, reply) in replies.iter().enumerate() {
        match reply {
            Some((_, RegexThrough::Answer(kind))) => {
                if answers[i] == "limit" && find_limit_pin(&cases[i].0, cases[i].1, kind).is_some() {
                    continue;
                }
                seam += 1;
                assert_eq!(*kind, answers[i], "Rules::compile answers {kind} for /{}/ (i: {}); C answers {}", cases[i].0, cases[i].1, answers[i]);
            }
            // The shape checks of the rules answered first.
            Some((_, RegexThrough::Other)) => other += 1,
            Some((_, RegexThrough::NotAsked)) if !jobs[i].through => {}
            _ => panic!("incomplete RTDB regex public-interface answer at index {i}"),
        }
    }
    let count = |kind: &str| expected.iter().filter(|want| **want == kind).count();
    println!(
        "[diff-oracle] RTDB regex admission: {} literals ({} PICT rows, {} from the reference's tests, {} from the recorded rules files of which the official emulator loaded {loaded} and refused {refused}, {} at the guard, {random} random draws; {} admitted, {} resource, {} case-range, {} grammar, {} invariant); {matched} matched the reference's `regex_admission::check` (0 divergences; {limited} refused by C at its own bound; {} more asked again under the large bound, {} left unanswered by the reference and not admitted by C); {seam} of them also matched through `Rules::compile` ({other} more were answered by the rules' shape checks first).",
        cases.len(),
        sections[0].1,
        sections[1].1 - sections[0].1,
        sections[2].1 - sections[1].1,
        sections[3].1 - sections[2].1,
        count("ok"),
        count("resource"),
        count("case-range"),
        count("grammar"),
        count("invariant"),
        stopped.len(),
        unanswered.len(),
    );
}

struct RegexJob {
    pattern: String,
    ci: bool,
    through: bool,
}

#[derive(Clone, Copy)]
enum RegexThrough {
    NotAsked,
    Other,
    Answer(&'static str),
}

fn regex_through_of(text: &str) -> RegexThrough {
    match text {
        "-" => RegexThrough::NotAsked,
        "other" => RegexThrough::Other,
        kind => RegexThrough::Answer(regex_static(kind)),
    }
}

fn regex_static(kind: &str) -> &'static str {
    ["ok", "resource", "case-range", "grammar", "invariant"].into_iter().find(|known| *known == kind).unwrap_or_else(|| panic!("worker answer {kind}"))
}

/// The worker of `regex_ask_workers`: a line `<pattern in hex> TAB <0|1> TAB <0|1>` in, a line
/// `<answer> TAB <answer through Rules::compile, other or ->` out.
pub fn run_rtdb_regex_worker() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let cols: Vec<&str> = line.split('\t').collect();
        let bytes: Vec<u8> = (0..cols[0].len() / 2).map(|i| u8::from_str_radix(&cols[0][2 * i..2 * i + 2], 16).unwrap()).collect();
        let pattern = String::from_utf8(bytes).unwrap();
        let ci = cols[1] == "1";
        let kind = regex_reference(&pattern, ci);
        let through = if cols[2] == "1" { regex_through_rules(&pattern, ci).unwrap_or("other") } else { "-" };
        writeln!(stdout, "{kind}\t{through}").unwrap();
        stdout.flush().unwrap();
    }
}

/// The reference's answers for `jobs[which]`, from `workers` processes of this program, each stopped (and its
/// literal left unanswered, `None`) when it holds more than `max_rss_kb` or spends more than `max_secs` on a literal.
fn regex_ask_workers(
    jobs: &[RegexJob],
    which: &[usize],
    workers: usize,
    max_rss_kb: u64,
    max_secs: u64,
    sink: &std::sync::Mutex<Option<std::fs::File>>,
    last: bool,
) -> Vec<Option<(&'static str, RegexThrough)>> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    let exe = std::env::current_exe().expect("the oracle's own path");
    let next = AtomicUsize::new(0);
    let done = AtomicBool::new(false);
    // Per worker: its process id and when its literal began.
    let running: Vec<Mutex<Option<(u32, std::time::Instant)>>> = (0..workers).map(|_| Mutex::new(None)).collect();
    let results: Vec<Mutex<Option<(&'static str, RegexThrough)>>> = which.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(100));
                let pids: Vec<(u32, std::time::Instant)> = running.iter().filter_map(|slot| *slot.lock().unwrap()).collect();
                if pids.is_empty() {
                    continue;
                }
                let list = pids.iter().map(|(pid, _)| pid.to_string()).collect::<Vec<_>>().join(",");
                let ps = Command::new("/bin/ps").args(["-o", "pid=,rss=", "-p", &list]).output().expect("ps");
                for row in String::from_utf8_lossy(&ps.stdout).lines() {
                    let mut cols = row.split_whitespace();
                    let (Some(pid), Some(rss)) = (cols.next().and_then(|c| c.parse::<u32>().ok()), cols.next().and_then(|c| c.parse::<u64>().ok())) else {
                        continue;
                    };
                    let late = pids.iter().any(|(p, since)| *p == pid && since.elapsed().as_secs() > max_secs);
                    if rss > max_rss_kb || late {
                        // Still this oracle's worker on the same literal: stop it.
                        let same = running.iter().any(|slot| slot.lock().unwrap().is_some_and(|(p, since)| p == pid && pids.contains(&(p, since))));
                        if same {
                            let _ = Command::new("/bin/kill").args(["-KILL", &pid.to_string()]).status();
                        }
                    }
                }
            }
        });
        let handles: Vec<_> = (0..workers)
            .map(|slot| {
                let (exe, next, running, results) = (&exe, &next, &running, &results);
                let record = move |job: &RegexJob, kind: &str, through: &str| {
                    if let Some(file) = sink.lock().unwrap().as_mut() {
                        writeln!(file, "{}\t{}\t{kind}\t{through}", hex(job.pattern.as_bytes()), u8::from(job.ci)).unwrap();
                    }
                };
                scope.spawn(move || {
                    let spawn = || {
                        let mut child = Command::new(exe).arg("rtdb-regex-worker").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("spawn the regex worker");
                        let stdin = child.stdin.take().unwrap();
                        let stdout = BufReader::new(child.stdout.take().unwrap());
                        (child, stdin, stdout)
                    };
                    let (mut child, mut stdin, mut stdout) = spawn();
                    loop {
                        let at = next.fetch_add(1, Ordering::Relaxed);
                        if at >= which.len() {
                            break;
                        }
                        let job = &jobs[which[at]];
                        if at % 2000 == 0 && at > 0 {
                            eprintln!("[diff-oracle] rtdb regex: {at} of {} asked", which.len());
                        }
                        *running[slot].lock().unwrap() = Some((child.id(), std::time::Instant::now()));
                        let sent = writeln!(stdin, "{}\t{}\t{}", hex(job.pattern.as_bytes()), u8::from(job.ci), u8::from(job.through)).and_then(|()| stdin.flush());
                        let mut reply = String::new();
                        let got = stdout.read_line(&mut reply).unwrap_or(0);
                        *running[slot].lock().unwrap() = None;
                        if sent.is_err() || got == 0 {
                            // Stopped by the watchdog (or died): no answer for this literal, and a new worker.
                            let _ = child.kill();
                            let _ = child.wait();
                            if last {
                                record(job, "unanswered", "-");
                            }
                            (child, stdin, stdout) = spawn();
                            continue;
                        }
                        let cols: Vec<&str> = reply.trim_end().split('\t').collect();
                        let through = regex_through_of(cols[1]);
                        record(job, cols[0], cols[1]);
                        *results[at].lock().unwrap() = Some((regex_static(cols[0]), through));
                    }
                    drop(stdin);
                    let _ = child.wait();
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        done.store(true, Ordering::Relaxed);
    });
    results.into_iter().map(|slot| slot.into_inner().unwrap()).collect()
}
