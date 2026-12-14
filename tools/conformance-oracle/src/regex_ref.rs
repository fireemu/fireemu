//! The Rules regex engine as the reference runs it (`core_regex.rs`). The input file holds lines `P <hex pattern>`
//! and `T <hex text>`; each pattern applies to the texts after it. For a pattern the result is `compile ok` or
//! `compile error`; for a text it is `full=<0|1|E> rep=<hex|E> split=<hex,...|E>`, where `rep` is `replace_all`
//! with the replacement "\x01$0\x02" and `split` lists the parts of `split()` in hex.

use crate::core_regex::Regex;
use crate::core_regex_piece::Piece;

fn unhex(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s == "-" {
        return Ok(String::new());
    }
    let bytes: Result<Vec<u8>, _> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16)).collect();
    String::from_utf8(bytes.map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

/// The `classes` mode: each line is a hex pattern; the result is, per pattern, the code points whose one-character
/// string the pattern matches in full, as `lo-hi` ranges (or `compile error`).
pub fn run_classes(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let Ok(re) = Regex::new(&unhex(line)?) else {
            out.push("compile error".to_string());
            continue;
        };
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        let mut buf = [0u8; 4];
        for cp in 0..=0x10FFFFu32 {
            let Some(c) = char::from_u32(cp) else { continue };
            if re.is_full_match(c.encode_utf8(&mut buf)) == Ok(true) {
                match ranges.last_mut() {
                    Some(last) if last.1 + 1 == cp || (last.1 == 0xD7FF && cp == 0xE000) => last.1 = cp,
                    _ => ranges.push((cp, cp)),
                }
            }
        }
        out.push(ranges.iter().map(|(a, b)| format!("{a:x}-{b:x}")).collect::<Vec<_>>().join(" "));
    }
    Ok(serde_json::Value::from(out))
}

pub fn run(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut current: Option<Result<Regex, ()>> = None;
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("P ") {
            let compiled = Regex::new(&unhex(p)?).map_err(|_| ());
            out.push(if compiled.is_ok() { "compile ok".to_string() } else { "compile error".to_string() });
            current = Some(compiled);
        } else if let Some(t) = line.strip_prefix("T ") {
            let subject = unhex(t)?;
            let Some(Ok(re)) = current.as_ref() else {
                out.push("skip".to_string());
                continue;
            };
            let full = match re.is_full_match(&subject) {
                Ok(true) => "1",
                Ok(false) => "0",
                Err(_) => "E",
            };
            let rep = match re.replace_all(&subject, "\u{1}$0\u{2}") {
                Ok(r) => hex(&r),
                Err(_) => "E".to_string(),
            };
            let pieces: Vec<Piece> = subject.chars().map(Piece::Char).collect();
            let split = match re.split_pieces(&pieces) {
                Ok(parts) => parts
                    .iter()
                    .map(|part| {
                        let s: String = part
                            .pieces
                            .iter()
                            .map(|p| match p {
                                Piece::Char(c) => *c,
                                Piece::Lone(_) => char::REPLACEMENT_CHARACTER,
                            })
                            .collect();
                        hex(&s)
                    })
                    .collect::<Vec<_>>()
                    .join(","),
                Err(_) => "E".to_string(),
            };
            out.push(format!("full={full} rep={rep} split={split}"));
        }
    }
    Ok(serde_json::Value::from(out))
}
