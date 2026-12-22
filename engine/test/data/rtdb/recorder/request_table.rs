//! (Recorder copy only.) Writes the reference's answers for `request::duration_nanos` and `request::percent_decode`
//! over a generated table (fireemu-fstar test/data/rtdb/request-table.tsv), to REQUEST_TABLE.
#![allow(clippy::all, clippy::pedantic)]

use fireemu_adapter_database::request::{duration_nanos, percent_decode, DurationError};
use std::fmt::Write as _;

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_owned();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn request_table() {
    let Ok(path) = std::env::var("REQUEST_TABLE") else { return };
    let mut texts: Vec<String> = Vec::new();
    // Characters around every class the reading cares about: Java's whitespace, the trim of parseDouble (up to
    // U+0020), alphabetic characters beyond ASCII (the unit split), and the micro sign.
    let mut chars: Vec<char> = Vec::new();
    for c in 0u32..=0x100 {
        if let Some(c) = char::from_u32(c) {
            chars.push(c);
        }
    }
    for c in [
        0x167f, 0x1680, 0x1681, 0x180e, 0x1fff, 0x2000, 0x2001, 0x2006, 0x2007, 0x2008, 0x200a, 0x200b, 0x200c, 0x2027,
        0x2028, 0x2029, 0x202a, 0x202f, 0x205e, 0x205f, 0x2060, 0x2fff, 0x3000, 0x3001, 0xfeff, 0xfffd, 0x3b1, 0x3bc,
        0x4e00, 0x10000, 0x1d400, 0x10ffff, 0x7ff, 0x800, 0xffff,
    ] {
        chars.push(char::from_u32(c).unwrap());
    }
    for c in &chars {
        for shape in ["1{}s", "{}1s", "1s{}", "1{}{}min", "{}", "1.{}5s", "s{}"] {
            texts.push(shape.replace("{}", &c.to_string()));
        }
    }
    let units = [
        "d", "day", "days", "h", "hr", "hrs", "hour", "hours", "m", "min", "mins", "minute", "minutes", "s", "sec",
        "secs", "second", "seconds", "ms", "milli", "millis", "millisecond", "milliseconds", "\u{b5}s", "micro",
        "micros", "microsecond", "microseconds", "ns", "nano", "nanos", "nanosecond", "nanoseconds", "D", "Min", "MS",
        "us", "\u{3bc}s", "x", "", "sx", "mss", "dayss",
    ];
    let numbers = [
        "1", "0", "-0", "+1", "-1", "++1", "+-1", "1.", ".5", "1.5", "00.5", "1e3", "1E3", "1e+3", "1e-3", "1e", "1e+",
        "e3", ".e3", ".", "1.5e2", "1_0", "1,5", "0x1p3", "0X1P3", "0x.8p1", "0x1.8p1", "0x1p-1", "0x1", "0x1p", "0xp1",
        "0x", "0x1.8", "0xG", "0x1p+3", "0x1P1", "0x1.p1", "0x.p1", "-0x1p3", "+0x1p3", "1d", "1f", "1D", "1F", "1.5f",
        "Infinity", "-Infinity", "NaN", "Inf", "1e400", "1e-400", "4.9e-324", "9007199254740992", "9007199254740993",
        "9007199254740994", "9223372036854775807", "9223372036854775808", "-9223372036854775808",
        "-9223372036854775809", "106751", "106752", "2562047", "2562048", "153722867", "153722868", "9223372036854",
        "9223372036855", "9223372036854775", "9223372036854776", "0.5", "0.49999999999999994", "1.5", "2.5", "-0.5",
        "-1.5", "1e15", "1e16", "1e18", "1e19", "123456789012345678901234567890", "0x1p52", "0x1p53", "0x1p63",
        "0x1p62", "0x1.fffffffffffffp1023", "0x1p1024", "0x1p-1074", "0x1p-1075", "0x0.0000000000001p-1022",
        "0x1.0000000000001p0", "0x1.00000000000008p0", "0x1.00000000000018p0", "0x1.000000000000081p0",
        "0x10000000000000000p0", "0xffffffffffffffffffp0", "0x0p0", "0x0.0p0", "0xAbCp0", "0xabcdefp0", "0x1p00000000003",
        "0x1p2147483648", "0x1p-2147483649", "1e2147483648", "1e-2147483649", " 1", "1 ", "\u{0}1", "1\u{0}", "\u{1f}1",
        "\u{20}1", "\u{21}1",
    ];
    for n in numbers {
        for u in units {
            texts.push(format!("{n}{u}"));
        }
    }
    let mut out = String::new();
    for t in &texts {
        let answer = match duration_nanos(t) {
            Ok(n) => format!("OK\t{n}"),
            Err(DurationError::Format) => "FORMAT\t-".to_owned(),
            Err(DurationError::Range) => "RANGE\t-".to_owned(),
        };
        let _ = writeln!(out, "D\t{}\t{answer}", hex(t.as_bytes()));
    }
    // Percent decoding: every byte alone and after a lead, and the boundaries of 3- and 4-byte sequences.
    let mut seqs: Vec<Vec<u8>> = Vec::new();
    for b in 0u32..=255 {
        seqs.push(vec![b as u8]);
        seqs.push(vec![b as u8, b'a']);
    }
    let edges = [0x00u8, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xff];
    for lead in 0xc0u32..=0xff {
        for b in 0u32..=255 {
            seqs.push(vec![lead as u8, b as u8]);
        }
        for &b1 in &edges {
            for &b2 in &edges {
                seqs.push(vec![lead as u8, b1, b2]);
                seqs.push(vec![lead as u8, b1, b2, 0x80]);
                seqs.push(vec![lead as u8, b1, b2, 0xbf, b'z']);
            }
        }
    }
    for s in &seqs {
        let mut text = String::new();
        for b in s {
            let _ = write!(text, "%{b:02X}");
        }
        let decoded = percent_decode(&text);
        let _ = writeln!(out, "P\t{}\t{}", hex(text.as_bytes()), hex(decoded.as_bytes()));
    }
    for raw in ["%", "%4", "%4g", "a%2", "%%41", "%41%", "+", "a+b", "%2B", "%zz%41", "%c3%a9", "%C3%A9", "%e2%82"] {
        let _ = writeln!(out, "P\t{}\t{}", hex(raw.as_bytes()), hex(percent_decode(raw).as_bytes()));
    }
    std::fs::write(path, out).unwrap();
}
