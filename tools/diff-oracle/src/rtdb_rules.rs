//! Realtime Database rules files (RTDB-12): the reference's `rules_file::compile` and the answer of
//! `PUT /.settings/rules.json` against `femu_cli diff-rtdb` (`!<rules, hex>` lines, tools/femu_cli_rtdb_rules.inc).
//!
//! Rules decide who may read and write, so the two sides are compared in both directions but not alike: a file the
//! reference refuses and the C side loads fails the run at once (the loose side); so does any other difference,
//! except a regular expression the C side refuses as undecided (its own bounds), which is counted and printed.

use fireemu_core_database::rules::RulesError;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

// The reader of rules files lives in the reference's adapter crate (with its HTTP server); only this file of it
// is needed, and it depends on nothing but the core crate.
#[allow(dead_code)]
#[path = "../../../../firebase-emulator/crates/fireemu-adapter-database/src/rules_file.rs"]
mod rules_file;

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
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What `PUT /.settings/rules.json` answers for `body` (rest.rs:687-717): `ok`, or `err`, the 400's text and the
/// load error.
fn reference(body: &[u8]) -> (String, bool) {
    let text = String::from_utf8_lossy(body).into_owned();
    match rules_file::compile(&text) {
        Ok(_) => ("ok".to_owned(), true),
        Err(error) => reference_refusal(error, rules_file::diagnostics(&text)),
    }
}

fn reference_refusal(error: RulesError, diagnostics: Result<(Vec<RulesError>, bool), RulesError>) -> (String, bool) {
    // The reference turns scoped thread spawn failures into RulesError in both wrappers.
    let transient = |error: &RulesError| {
        error.message.starts_with("Could not start reading the rules: ")
            || error.message.starts_with("Could not start checking the rules: ")
    };
    let reusable = !transient(&error) && !diagnostics.as_ref().err().is_some_and(transient);
    let detail = diagnostics.ok().map_or_else(
        || format!("{error}\n"),
        |(errors, truncated)| {
            let mut text = if errors.is_empty() {
                format!("{error}\n")
            } else {
                errors.iter().map(|e| format!("{e}\n")).collect()
            };
            if truncated {
                text.push_str("Additional diagnostics were truncated.\n");
            }
            text
        },
    );
    (format!("err\t{}\t{}", hex(detail.as_bytes()), hex(error.to_string().as_bytes())), reusable)
}

#[cfg(test)]
mod reference_tests {
    use super::*;

    #[test]
    fn transient_compile_and_diagnostics_refusals_are_not_reusable() {
        let error = |message: &str| RulesError { line: 1, column: 1, message: message.to_owned() };
        let (stable, reusable) = reference_refusal(error("Parse error."), Ok((Vec::new(), false)));
        assert!(reusable);
        for stage in ["reading", "checking"] {
            let message = format!("Could not start {stage} the rules: thread resource exhausted");
            let (answer, reusable) = reference_refusal(error(&message), Ok((Vec::new(), false)));
            assert!(answer.starts_with("err\t"));
            assert!(!reusable, "transient compile refusal at {stage}");
            assert_eq!(
                reference_refusal(error("Parse error."), Err(error(&message))),
                (stable.clone(), false),
                "transient diagnostics refusal at {stage}"
            );
        }
    }
}

// --- Expressions ---

const INTERESTING: &[&str] = &[
    "\"", "'", "\\", "/", "(", ")", "[", "]", "{", "}", ";", ":", "?", ".", ",", "#", "@", "`", "<", ">", "=", "!",
    "&", "|", "+", "-", "*", "%", "~", "^", "$", "_", " ", "\n", "\r", "\t", "\u{0}", "\u{1}", "\u{1f}", "\u{7f}",
    "\u{85}", "\u{a0}", "\u{ad}", "\u{200b}", "\u{200e}", "\u{2028}", "\u{2029}", "\u{feff}", "\u{fffd}", "\u{ffff}",
    "\u{1f600}", "\u{1bca0}", "\u{70f}", "é", "ａ", "K", "ſ", "ß", "İ", "0", "9", "a", "Z", "e", "x", "u", "n",
];

const VARIABLES: &[&str] = &[
    "auth", "auth.uid", "auth.token", "auth.token.email", "auth.provider", "data", "newData", "root", "now", "query",
    "query.orderByChild", "query.orderByKey", "query.orderByValue", "query.orderByPriority", "query.orderBy",
    "query.limitToFirst", "query.limitToLast", "query.startAt", "query.endAt", "query.equalTo", "query.endBefore",
    "query.startAfter", "$id", "$other", "$k", "foo", "this", "http", "OrderByKey", "OrderByValue",
    "OrderByPriority", "undefined", "NaN", "Infinity", "arguments", "eval", "auth.token.sub.x",
];

const LITERALS: &[&str] = &[
    "true", "false", "null", "0", "1", "42", "-1", "0.5", ".5", "1.", "1e3", "1E-2", "0x1f", "0X1F", "08", "017",
    "0b1", "1_0", "9007199254740993", "1e309", "0x", "1e", "''", "'a'", "\"b\"", "'a/b'", "'/a//b/'", "'.info'",
    "'a\\nb'", "'\\x41'", "'\\u0041'", "'\\ud83d'", "'\\ud83d\\ude00'", "'\\u{41}'", "'\\0'", "'\\8'", "'é'",
    "'\u{1f600}'", "'it\\'s'", "'a\\\nb'", "'$id'", "'m'", "'unterminated", "[1, 2]", "['a', 'b']", "[]", "{}",
    "{a: 1}", "[1,]",
];

const METHODS: &[&str] = &[
    ".val()", ".child('a')", ".child('a/b')", ".child($id)", ".child(auth.uid)", ".parent()", ".exists()",
    ".hasChild('x')", ".hasChildren()", ".hasChildren(['a', 'b'])", ".hasChildren([])", ".isString()",
    ".isNumber()", ".isBoolean()", ".getPriority()", ".length", ".contains('a')", ".beginsWith('a')",
    ".endsWith('a')", ".replace('a', 'b')", ".toLowerCase()", ".toUpperCase()", ".matches(/a/)", ".matches(/^a$/i)",
    ".matches('a')", ".matches()", ".foo", ".foo()", "[0]", "['a']", "[auth.uid]", "()", "(1)", ".val", ".child",
    ".isOrderByChild('m')", ".encodeURL('a')", ".val().length", ".uid", ".token", ".x.y", ".child('a', 'b')",
    ".child(1)", ".child()", ".val(1)", ".parent().parent()", ".constructor", ".__proto__", ".prototype",
];

const BINARY: &[&str] = &[
    "+", "-", "*", "/", "%", "==", "!=", "===", "!==", "<", "<=", ">", ">=", "&&", "||", "&&", "||", "==", "&", "|",
    "^", "<<", ">>", ">>>", "=", "+=", "-=", "&&=", "??", "**", " in ", " instanceof ", ",", "=>", "..", "::", "?.",
];

const UNARY: &[&str] = &["!", "!", "-", "+", "~", "++", "--", "typeof ", "void ", "delete ", "new ", "!!", "- -", "-+"];

const SPACES: &[&str] = &[
    " ", " ", " ", "", "", "  ", "\t", "\n", "\r\n", "/* c */", "// c\n", "\u{a0}", "\u{feff}", "\u{2028}", "\u{200b}",
    "/*", "\u{b}", "\u{c}", "\u{1680}", "\u{3000}",
];

fn regex_literal(rng: &mut Rng) -> String {
    let flags = rng.pick(&["", "", "", "i", "i", "g", "ii", "m", "x"]);
    format!("/{}/{flags}", regex_body(rng, 3))
}

fn expression(rng: &mut Rng, depth: u32) -> String {
    let space = |rng: &mut Rng| if rng.chance(15) { (rng.pick(SPACES)).to_owned() } else { String::new() };
    if depth == 0 || rng.chance(25) {
        return match rng.below(10) {
            0..=3 => (rng.pick(VARIABLES)).to_owned(),
            4..=6 => (rng.pick(LITERALS)).to_owned(),
            7 => format!("{}{}", rng.pick(VARIABLES), rng.pick(METHODS)),
            8 => format!("'x'.matches({})", regex_literal(rng)),
            _ => regex_literal(rng),
        };
    }
    match rng.below(12) {
        0..=3 => format!(
            "{}{}{}{}{}",
            expression(rng, depth - 1),
            space(rng),
            if rng.chance(85) { BINARY[rng.below(18) as usize] } else { rng.pick(BINARY) },
            space(rng),
            expression(rng, depth - 1)
        ),
        4 => format!("{}{}{}", rng.pick(UNARY), space(rng), expression(rng, depth - 1)),
        5 => format!("({}{}{})", space(rng), expression(rng, depth - 1), space(rng)),
        6 => format!(
            "{} ? {} : {}",
            expression(rng, depth - 1),
            expression(rng, depth - 1),
            expression(rng, depth - 1)
        ),
        7..=9 => format!("{}{}{}", expression(rng, depth - 1), space(rng), rng.pick(METHODS)),
        10 => format!("{}.child({})", rng.pick(&["data", "newData", "root"]), expression(rng, depth - 1)),
        _ => format!("{}[{}]", expression(rng, depth - 1), expression(rng, depth - 1)),
    }
}

/// Up to three small edits of `text`: a character dropped, inserted, doubled or swapped, or the text cut.
fn mutate(rng: &mut Rng, text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    for _ in 0..=rng.below(3) {
        let at = rng.below(chars.len() as u64 + 1) as usize;
        match rng.below(6) {
            0 if at < chars.len() => {
                chars.remove(at);
            }
            1 | 2 => {
                let inserted: Vec<char> = rng.pick(INTERESTING).chars().collect();
                chars.splice(at..at, inserted);
            }
            3 if at < chars.len() => {
                let c = chars[at];
                chars.insert(at, c);
            }
            4 if at + 1 < chars.len() => chars.swap(at, at + 1),
            5 if rng.chance(30) => chars.truncate(at),
            _ => {}
        }
    }
    chars.into_iter().collect()
}

/// `text` as a JSON string. `style` 0 writes it as `JSON.stringify` does; 1 escapes only what must be; 2 writes
/// some characters as `\uXXXX` escapes (a supplementary character as its pair), some escapes in upper case, and
/// now and then an escape JSON does not have.
fn json_string(rng: &mut Rng, text: &str, style: u64) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        let code = u32::from(c);
        if style == 2 && rng.chance(12) {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                if rng.chance(50) {
                    out.push_str(&format!("\\u{unit:04x}"));
                } else {
                    out.push_str(&format!("\\u{unit:04X}"));
                }
            }
            continue;
        }
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' if style != 1 => out.push_str("\\n"),
            '\r' if style != 1 => out.push_str("\\r"),
            '\t' if style != 1 => out.push_str("\\t"),
            '\u{8}' if style != 1 => out.push_str("\\b"),
            '\u{c}' if style != 1 => out.push_str("\\f"),
            _ if code < 0x20 && style != 1 => out.push_str(&format!("\\u{code:04x}")),
            _ => out.push(c),
        }
    }
    if style == 2 && rng.chance(4) {
        out.push_str(rng.pick(&["\\ud800", "\\udc00", "\\ud83d", "\\/", "\\x41", "\\u12", "\\uZZZZ", "\\", "\\ude00\\ud83d"]));
    }
    out.push('"');
    out
}

fn rule_file(rng: &mut Rng, expr: &str) -> String {
    let style = rng.pick(&[0u64, 0, 0, 1, 2]);
    let value = json_string(rng, expr, style);
    match rng.below(8) {
        0..=2 => format!("{{\"rules\":{{\"t\":{{\".read\":{value}}}}}}}"),
        3 => format!("{{\"rules\":{{\".write\":{value}}}}}"),
        4 => format!("{{\"rules\":{{\"$id\":{{\".validate\":{value}}}}}}}"),
        5 => format!("{{\"rules\":{{\"$id\":{{\"$other\":{{\".read\":{value},\".indexOn\":[\"m\"]}}}}}}}}"),
        6 => format!("{{\n  \"rules\": {{\n    \"a\": {{\n      \".write\": {value}\n    }}\n  }}\n}}\n"),
        _ => format!("{{\"rules\":{{\"$k\":{{\".read\":true,\".write\":{value}}},\"b\":{{\".read\":{value}}}}}}}"),
    }
}

// --- Regular expressions ---

const REGEX_ATOMS: &[&str] = &[
    "a", "b", "k", "ab", "abc", "-", "0", "9", "A", "Z", "_", " ", "é", "ａ", "K", "ſ", "ß", "\u{1f600}", "\u{ffff}",
    "\u{0}", ".", ".", "\\d", "\\w", "\\D", "\\W", "\\s", "\\S", "\\.", "\\-", "\\\\", "\\/", "\\]", "\\[", "\\(",
    "\\n", "\\b", "\\a", "\\1", "\\u0041", "\\x41", "\\$", "\\^", "[a-z]", "[A-z]", "[^a]", "[^a-z]", "[\\w-]",
    "[a-]", "[-a]", "[]a]", "[\\d]", "[\\D]", "[z-a]", "[a-a]", "[0-9a-f]", "[ -~]", "[@-[]", "[^]", "[]", "[a",
    "[\\]a]", "[a\\-z]", "[é-ａ]", "[\u{0}-\u{ffff}]", "[a-\u{ffff}]", "[\u{d7ff}-\u{e000}]", "[^\u{0}-\u{fffe}]",
    "[\u{1f600}]", "[a-zA-Z0-9_]", "[^\\W]", "[\\W\\d]", "()", "(|a)", "(a|)", "(a|b)", "(a|ab)", "(?:a)", "(?i)a",
    "(?=a)", "[[:alpha:]]", "$", "^", "|", "*", "+", "?", "{", "}", "{1}", ")", "(",
];

const COUNTS: &[&str] = &[
    "0", "1", "2", "3", "5", "7", "16", "50", "100", "700", "2499", "2500", "2501", "4998", "4999", "5000", "5001",
    "5002", "5003", "10000", "65536", "2147483647", "2147483648", "4294967296", "99999999999999999999", "007", "",
    "-1", "a",
];

fn quantifier(rng: &mut Rng) -> String {
    match rng.below(14) {
        0 | 1 => "?".to_owned(),
        2 | 3 => "*".to_owned(),
        4 | 5 => "+".to_owned(),
        6 => "*?".to_owned(),
        7 => "+?".to_owned(),
        8 | 9 => format!("{{{}}}", rng.pick(&COUNTS[..9])),
        10 => format!("{{{},}}", rng.pick(&COUNTS[..9])),
        11 => format!("{{{},{}}}", rng.pick(&COUNTS[..7]), rng.pick(&COUNTS[..9])),
        12 => format!("{{{}}}", rng.pick(COUNTS)),
        _ => format!("{{{},{}}}", rng.pick(COUNTS), rng.pick(COUNTS)),
    }
}

fn regex_body(rng: &mut Rng, depth: u32) -> String {
    let mut out = String::new();
    if rng.chance(35) {
        out.push('^');
    }
    out.push_str(&regex_part(rng, depth));
    if rng.chance(35) {
        out.push('$');
    }
    out
}

fn regex_part(rng: &mut Rng, depth: u32) -> String {
    let mut out = String::new();
    for _ in 0..=rng.below(4) {
        if depth > 0 && rng.chance(25) {
            let mut group = regex_part(rng, depth - 1);
            for _ in 0..rng.below(3) {
                group.push('|');
                group.push_str(&regex_part(rng, depth - 1));
            }
            out.push_str(&format!("({group})"));
        } else {
            let usual = if rng.chance(90) { REGEX_ATOMS.len() - 14 } else { REGEX_ATOMS.len() };
            out.push_str(rng.pick(&REGEX_ATOMS[..usual]));
        }
        if rng.chance(45) {
            out.push_str(&quantifier(rng));
            if rng.chance(8) {
                out.push_str(&quantifier(rng));
            }
        }
    }
    out
}

/// Patterns whose determinization lands on either side of the 5,001-subset guard.
fn guard_family(rng: &mut Rng) -> String {
    let near = |rng: &mut Rng, around: u64| around + rng.below(7) - 3;
    let n = match rng.below(5) {
        0 => near(rng, 5000),
        1 => near(rng, 2500),
        2 => near(rng, 1667),
        3 => near(rng, 1250),
        _ => 1 + rng.below(40),
    };
    let item = rng.pick(&[
        "a", "ab", "[ab]", "(a|b)", ".", "\\w", "\\W", "[^a]", "(a|aa)", "a?", "(ab|a)", "(a|b|c)", "\\d", "é", "(a*)",
        "(a+)", "(|a)", "a{2}", "[a-z]", "(a{0,2})", "(ab)?",
    ]);
    let (lead, trail) = (rng.pick(&["^", "", "^b", "b", ".", "^.*"]), rng.pick(&["$", "", "c$", "c", ".$", "(b|c)$"]));
    match rng.below(9) {
        0 | 1 => format!("{lead}{item}{{{n}}}{trail}"),
        2 => format!("{lead}{item}{{{n},}}{trail}"),
        3 => format!("{lead}{item}{{0,{n}}}{trail}"),
        4 => format!("{lead}{item}{{{},{n}}}{trail}", n / 2),
        5 => format!("{lead}{}{trail}", "a".repeat(n as usize)),
        6 => format!("{lead}({}|b){trail}", "ab".repeat(n as usize / 2)),
        7 => format!("{lead}{item}{{{n}}}{item}{{{},}}{trail}", rng.below(4)),
        _ => format!("{lead}({item}{{{}}}){{{}}}{trail}", 1 + rng.below(70), 1 + n / 70),
    }
}

// --- Whole files ---

const KEYS: &[&str] = &[
    "a", "b", "c", "users", "$x", "$y", "$", ".read", ".write", ".validate", ".indexOn", ".info", ".priority",
    ".value", ".key", "", "a.b", "a/b", "a#b", "a[b", "a]b", "a$b", "é", "\u{1f600}", "\\ud800", "\\udc00",
    "\\ud83d\\ude00", "\\u0041", "\\u0000", "\\u001f", "\\u007f", "\\n", "$\\ud800", "$a.b", "rules", "0", "-1",
    "a b", "\u{7f}", "\u{80}",
];

const INDEX_NAMES: &[&str] = &[
    "a", "a/b", ".value", ".key", ".priority", "a/.priority", "/a/", "a//b", "", "$a", "a.b", ".value/a", "a#",
    "a[", "é", "\\ud800", "\\u0000", "a/.priority/", ".priority/a", "/", ".info",
];

fn file_value(rng: &mut Rng, key: &str, depth: u32) -> String {
    let filler = |rng: &mut Rng| (rng.pick(&["", "", "", " ", "\n", "\t", "/* c */", "// c\n", "\u{a0}", "/"])).to_owned();
    let rule = key == ".read" || key == ".write" || key == ".validate";
    if rule && rng.chance(85) {
        return match rng.below(8) {
            0 => "true".to_owned(),
            1 => "false".to_owned(),
            _ => {
                let expr = expression(rng, 2);
                json_string(rng, &expr, 0)
            }
        };
    }
    if key == ".indexOn" && rng.chance(85) {
        return match rng.below(4) {
            0 => format!("\"{}\"", rng.pick(INDEX_NAMES)),
            _ => {
                let names: Vec<String> = (0..rng.below(4))
                    .map(|_| match rng.below(12) {
                        0 => "1".to_owned(),
                        1 => "[\"a\"]".to_owned(),
                        2 => "null".to_owned(),
                        _ => format!("\"{}\"", rng.pick(INDEX_NAMES)),
                    })
                    .collect();
                format!("[{}{}]", names.join(if rng.chance(90) { "," } else { " " }), if rng.chance(10) { "," } else { "" })
            }
        };
    }
    if depth == 0 || rng.chance(12) {
        return (rng.pick(&["{}", "{}", "true", "false", "null", "1", "\"a\"", "[]", "[1]", "tru", "nul", "-", "{", ""]))
            .to_owned();
    }
    let mut out = String::from("{");
    let count = rng.below(4);
    for i in 0..count {
        let usual = if rng.chance(80) { 11 } else { KEYS.len() };
        let key = rng.pick(&KEYS[..usual]);
        out.push_str(&filler(rng));
        out.push_str(&format!("\"{key}\""));
        out.push_str(&filler(rng));
        out.push_str(if rng.chance(97) { ":" } else { "" });
        out.push_str(&filler(rng));
        out.push_str(&file_value(rng, key, depth - 1));
        out.push_str(&filler(rng));
        if i + 1 < count || rng.chance(10) {
            out.push_str(if rng.chance(95) { "," } else { ",," });
        }
    }
    out.push('}');
    out
}

fn whole_file(rng: &mut Rng) -> Vec<u8> {
    let body = file_value(rng, "rules", 3);
    let text = match rng.below(20) {
        0 => body,
        1 => format!("{{\"rules\":{body},\"x\":1}}"),
        2 => format!("{{\"rule\":{body}}}"),
        3 => format!("{{\"rules\":{body}}} x"),
        4 => format!("// c\n{{ /* c */ \"rules\" /* c */ : {body} , }}\n"),
        5 => format!("\u{feff}{{\"rules\":{body}}}"),
        6 => format!("{{'rules':{body}}}"),
        7 => format!("[{{\"rules\":{body}}}]"),
        _ => format!("{{\"rules\":{body}}}"),
    };
    let mut bytes = if rng.chance(25) { mutate(rng, &text).into_bytes() } else { text.into_bytes() };
    if rng.chance(8) {
        // Bytes that are not UTF-8: read as U+FFFD, one per maximal broken sequence.
        let broken: &[&[u8]] = &[
            &[0x80], &[0xC0, 0x80], &[0xC2], &[0xE0, 0x80, 0x80], &[0xED, 0xA0, 0x80], &[0xF0, 0x80], &[0xF4, 0x90, 0x80, 0x80],
            &[0xFF], &[0xE2, 0x82], &[0xF0, 0x9F, 0x98], &[0xF8, 0x88, 0x80, 0x80, 0x80], &[0xEF, 0xBF, 0xBF], &[0x00],
        ];
        for _ in 0..=rng.below(2) {
            let at = rng.below(bytes.len() as u64 + 1) as usize;
            let insert = broken[rng.below(broken.len() as u64) as usize];
            bytes.splice(at..at, insert.iter().copied());
        }
    }
    bytes
}

/// Nesting at the bounds: levels of the file (1,001) and of an expression (600).
fn deep_cases(out: &mut Vec<Vec<u8>>) {
    for depth in [1usize, 2, 999, 1000, 1001, 1002, 1003, 1500] {
        let open: String = "{\"a\":".repeat(depth);
        out.push(format!("{{\"rules\":{open}{{\".read\":true}}{}}}", "}".repeat(depth)).into_bytes());
        out.push(format!("{{\"rules\":{open}{{\".read\":\"foo\"}}{}}}", "}".repeat(depth)).into_bytes());
        out.push(format!("{{\"rules\":{open}{{}}{}", "}".repeat(depth)).into_bytes());
        let wild: String = (0..depth).map(|i| format!("{{\"$w{i}\":")).collect();
        out.push(format!("{{\"rules\":{wild}{{\".read\":\"$w0 == $w{}\"}}{}}}", depth - 1, "}".repeat(depth)).into_bytes());
    }
    for depth in [1usize, 100, 298, 299, 300, 301, 598, 599, 600, 601, 602, 1200, 5000] {
        let rule = |expr: String| format!("{{\"rules\":{{\".read\":\"{expr}\"}}}}").into_bytes();
        out.push(rule(format!("{}true{}", "(".repeat(depth), ")".repeat(depth))));
        out.push(rule(format!("{}true", "!".repeat(depth))));
        out.push(rule(format!("{}1 == 1", "-".repeat(depth))));
        out.push(rule(format!("true{}", " && true".repeat(depth))));
        out.push(rule(format!("1{} == 1", " + 1".repeat(depth))));
        out.push(rule(format!("1{} == 1", " - 1".repeat(depth))));
        out.push(rule(format!("data{}.exists()", ".parent()".repeat(depth))));
        out.push(rule(format!("data{}.exists()", ".child('a')".repeat(depth))));
        out.push(rule(format!("{}true{}", "true ? ".repeat(depth), " : false".repeat(depth))));
        out.push(rule(format!("{}1{} == 1", "[".repeat(depth), "]".repeat(depth))));
        out.push(rule(format!("data.child({}'a'{}).exists()", "data.child(".repeat(depth), ").val()".repeat(depth))));
        out.push(rule(format!("'x'.matches(/{}a{}/)", "(".repeat(depth), ")".repeat(depth))));
        out.push(rule(format!("'x'.matches(/{}a{}/)", "(".repeat(depth), ")?".repeat(depth))));
        out.push(rule(format!("'x'.matches(/a{}/)", "?".repeat(depth))));
        out.push(rule(format!("'x'.matches(/^{}$/)", "[ab]".repeat(depth))));
        out.push(rule(format!("'x'.matches(/^{}$/)", "a?".repeat(depth.min(1300)))));
        out.push(rule(format!("'x'.matches(/^{}$/i)", "(a|b)".repeat(depth))));
        out.push(rule(format!("'{}' == 'a'", "\\\\ud83d".repeat(depth))));
    }
    // Many siblings, many errors (the diagnostics stop at 64 errors, 4,096 expressions or levels).
    for count in [63usize, 64, 65, 66, 4095, 4096, 4097, 4200] {
        let named: Vec<String> = (0..count).map(|i| format!("\"k{i}\":{{\".read\":\"foo{i}\"}}")).collect();
        out.push(format!("{{\"rules\":{{{}}}}}", named.join(",")).into_bytes());
        let mixed: Vec<String> = (0..count)
            .map(|i| format!("\"k{i}\":{{\".read\":\"{}\"}}", if i + 1 == count { "foo" } else { "true" }))
            .collect();
        out.push(format!("{{\"rules\":{{{}}}}}", mixed.join(",")).into_bytes());
        let chain: String = (0..count.min(900)).map(|i| format!("\"k{i}\":{{\".write\":\"bar\",")).collect();
        out.push(format!("{{\"rules\":{{{chain}\".read\":\"foo\"{}}}}}", "}".repeat(count.min(900))).into_bytes());
    }
}

fn recorded_rules() -> Vec<String> {
    fn unescape(field: &str) -> Option<String> {
        let mut out = Vec::new();
        let bytes = field.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] != b'\\' {
                out.push(bytes[at]);
                at += 1;
                continue;
            }
            match bytes.get(at + 1)? {
                b'\\' => out.push(b'\\'),
                b't' => out.push(b'\t'),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b'x' => {
                    out.push(u8::from_str_radix(field.get(at + 2..at + 4)?, 16).ok()?);
                    at += 2;
                }
                _ => return None,
            }
            at += 2;
        }
        String::from_utf8(out).ok()
    }
    let Ok(table) = std::fs::read_to_string("test/data/rtdb/rules-load-records.tsv") else {
        return Vec::new();
    };
    table.lines().filter_map(|line| unescape(line.split('\t').nth(4)?)).collect()
}

fn ask_c_one(c_cli: &str, cases: &[Vec<u8>]) -> Vec<String> {
    let mut child = Command::new(c_cli)
        .arg("diff-rtdb")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-rtdb");
    let mut stdin = child.stdin.take().unwrap();
    let lines: Vec<String> = cases.iter().map(|case| format!("!{}", hex(case))).collect();
    let writer = std::thread::spawn(move || {
        for line in &lines {
            writeln!(stdin, "{line}").unwrap();
        }
    });
    let out = child.wait_with_output().expect("wait femu_cli diff-rtdb");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-rtdb failed on the rules lines: {:?}", out.status);
    BufReader::new(&out.stdout[..]).lines().map(Result::unwrap).collect()
}

/// How many workers ask each side (`FEMU_RTDB_RULES_JOBS`, default the machine's parallelism, at most 16). Every
/// case is answered on its own, so the answers and their order do not depend on it.
fn jobs() -> usize {
    let default = std::thread::available_parallelism().map_or(1, |n| n.get()).min(16);
    std::env::var("FEMU_RTDB_RULES_JOBS").ok().and_then(|s| s.parse().ok()).filter(|&n: &usize| n >= 1).unwrap_or(default)
}

/// Splits the cases into `jobs()` interleaved parts (case i goes to part i mod jobs), so that the expensive kinds,
/// which sit together in the list, are shared out; `answer` answers one part in its order, and the answers are put
/// back in the order of the cases.
fn interleaved<T, F>(cases: &[Vec<u8>], answer: F) -> Vec<T>
where
    T: Send,
    F: Fn(&[Vec<u8>]) -> Vec<T> + Sync,
{
    let n = jobs().min(cases.len()).max(1);
    let parts: Vec<Vec<Vec<u8>>> = (0..n).map(|j| cases.iter().skip(j).step_by(n).cloned().collect()).collect();
    let answers: Vec<Vec<T>> = std::thread::scope(|scope| {
        let handles: Vec<_> = parts.iter().map(|part| scope.spawn(|| answer(part))).collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut iters: Vec<_> = answers.into_iter().map(Vec::into_iter).collect();
    (0..cases.len()).map(|i| iters[i % n].next().expect("an answer for every case")).collect()
}

/// The C answers, from `jobs()` processes.
fn ask_c(c_cli: &str, cases: &[Vec<u8>]) -> Vec<String> {
    interleaved(cases, |part| ask_c_one(c_cli, part))
}

/// The reference's answers, from `jobs()` threads.
fn ask_reference(cases: &[Vec<u8>]) -> (Vec<String>, bool) {
    let mut reusable = true;
    let answers = interleaved(cases, |part| part.iter().map(|c| reference(c)).collect())
        .into_iter()
        .map(|(answer, cacheable)| {
            reusable &= cacheable;
            answer
        })
        .collect();
    (answers, reusable)
}

fn unhex(text: &str) -> String {
    let bytes: Vec<u8> = (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Rules files against the reference: expressions built from the grammar and broken by small edits, regular
/// expressions around the determinization guard, whole files (comments, trailing commas, duplicates, wildcards,
/// index names, bytes that are not UTF-8), nesting at the bounds, and the recorded files with small edits.
/// `FEMU_RTDB_RULES_SCALE` multiplies the number of random cases (default 1).
pub fn run_diff_rtdb_rules(c_cli: &str) {
    let scale: u64 = std::env::var("FEMU_RTDB_RULES_SCALE").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let seed: u64 = std::env::var("FEMU_RTDB_RULES_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x5EED_12);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
    let mut cases: Vec<Vec<u8>> = Vec::new();
    let mut kinds: Vec<(&str, usize)> = Vec::new();
    for _ in 0..20_000 * scale {
        let depth = 1 + rng.below(4) as u32;
        let mut expr = expression(&mut rng, depth);
        if rng.chance(35) {
            expr = mutate(&mut rng, &expr);
        }
        cases.push(rule_file(&mut rng, &expr).into_bytes());
    }
    kinds.push(("expressions", cases.len()));
    for _ in 0..12_000 * scale {
        let mut body = regex_body(&mut rng, 3);
        if rng.chance(10) {
            body = mutate(&mut rng, &body);
        }
        let flags = rng.pick(&["", "", "i", "i", "g"]);
        let subject = rng.pick(&["'x'", "data.val()", "auth.uid", "newData.child('a').val()"]);
        let not = if rng.chance(20) { "!" } else { "" };
        cases.push(rule_file(&mut rng, &format!("{not}{subject}.matches(/{body}/{flags})")).into_bytes());
    }
    kinds.push(("regular expressions", cases.len()));
    for _ in 0..1_500 * scale {
        let body = guard_family(&mut rng);
        let flags = if rng.chance(25) { "i" } else { "" };
        let expr = format!("'x'.matches(/{body}/{flags})");
        cases.push(format!("{{\"rules\":{{\".read\":{}}}}}", json_string(&mut rng, &expr, 0)).into_bytes());
    }
    kinds.push(("guard patterns", cases.len()));
    for _ in 0..15_000 * scale {
        cases.push(whole_file(&mut rng));
    }
    kinds.push(("whole files", cases.len()));
    deep_cases(&mut cases);
    kinds.push(("nesting and bounds", cases.len()));
    let recorded = recorded_rules();
    if !recorded.is_empty() {
        for _ in 0..8_000 * scale {
            let rules = &recorded[rng.below(recorded.len() as u64) as usize];
            cases.push(mutate(&mut rng, rules).into_bytes());
        }
    }
    kinds.push(("recorded files, edited", cases.len()));

    let answers = ask_c(c_cli, &cases);
    assert_eq!(answers.len(), cases.len(), "femu_cli answered {} of {} rules lines", answers.len(), cases.len());
    let wants = crate::rtdb_rules_cache::reference_answers(&cases, || ask_reference(&cases));
    let (mut loaded, mut refused, mut undecided, mut loose, mut other) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut kind = 0;
    let mut texts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (index, (case, got)) in cases.iter().zip(&answers).enumerate() {
        while index >= kinds[kind].1 {
            kind += 1;
        }
        let want = &wants[index];
        if want == "ok" {
            loaded += 1;
        } else {
            refused += 1;
            let first = unhex(want.split('\t').nth(2).unwrap());
            let message = first.splitn(3, ": ").nth(1).unwrap_or(&first).to_owned();
            // (Texts that name a part of the file are counted by their first words.)
            let class: String = message.split(['\'', '"']).next().unwrap().chars().take(48).collect();
            *texts.entry(class).or_default() += 1;
        }
        if got == want {
            continue;
        }
        let shown = String::from_utf8_lossy(case);
        let shown: String = shown.chars().take(400).collect();
        let got_text = got.split('\t').nth(1).map(unhex).unwrap_or_else(|| got.clone());
        let want_text = want.split('\t').nth(1).map(unhex).unwrap_or_else(|| want.clone());
        if got == "ok" {
            loose += 1;
            eprintln!("[diff-rtdb-rules] LOOSE ({}): {shown:?}\n  reference: {want_text:?}", kinds[kind].0);
        } else if got_text.contains("could not decide whether it determinizes efficiently") {
            undecided += 1;
            eprintln!("[diff-rtdb-rules] undecided ({}): {shown:?}\n  reference: {want_text:?}", kinds[kind].0);
        } else {
            other += 1;
            if other <= 40 {
                eprintln!(
                    "[diff-rtdb-rules] DIFFERENT ({}): {shown:?}\n  c:         {got_text:?}\n  reference: {want_text:?}",
                    kinds[kind].0
                );
            }
        }
    }
    let mut previous = 0;
    for (name, end) in &kinds {
        println!("[diff-rtdb-rules] {name}: {}", end - previous);
        previous = *end;
    }
    println!(
        "[diff-rtdb-rules] {} files: {loaded} loaded and {refused} refused by the reference ({} kinds of refusal); \
         {undecided} refused here as undecided",
        cases.len(),
        texts.len()
    );
    if std::env::var("FEMU_RTDB_RULES_TEXTS").is_ok() {
        for (text, count) in &texts {
            println!("[diff-rtdb-rules]   {count:6} {text}");
        }
    }
    assert!(loose == 0, "{loose} rules files load here that the reference refuses");
    assert!(other == 0, "{other} rules files are answered otherwise than by the reference");
    println!("[diff-rtdb-rules] ok");
}

/// The reference's answer to each rules file on standard input (one per line, hex), in the form `femu_cli
/// diff-rtdb` answers a `!` line. This is how expected answers of the C tests are recorded
/// (verification/rtdb-rules/record_cases.py).
pub fn run_rtdb_rules_answers() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line.expect("a line of hex");
        let bytes: Vec<u8> = (0..line.len() / 2).map(|i| u8::from_str_radix(&line[2 * i..2 * i + 2], 16).expect("hex")).collect();
        writeln!(out, "{}", reference(&bytes).0).expect("write the answer");
    }
}
