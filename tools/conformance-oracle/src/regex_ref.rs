//! The Rules regex engine as the reference runs it (`core_regex.rs`). The input file holds lines `P <hex pattern>`
//! and `T <hex text>`; each pattern applies to the texts after it. For a pattern the result is `compile ok` or
//! `compile error` with a category and hex-encoded cause and Display. W takes big-endian UTF-16 units. For a text it is `full=<0|1|E> rep=<hex|E> split=<hex,...|E>`, where `rep` is `replace_all`
//! with the replacement "\x01$0\x02" and `split` lists the parts of `split()` in hex.

use crate::core_regex::{Regex, RegexRuntimeError};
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

fn runtime(error: RegexRuntimeError) -> String {
    let kind = match error {
        RegexRuntimeError::StepBudgetExceeded { .. } => "steps",
        RegexRuntimeError::DepthBudgetExceeded { .. } => "depth",
    };
    format!("E:{kind}:{}", hex(&error.to_string()))
}

pub fn run(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut current = None;
    for line in text.lines() {
        if line.starts_with("P ") || line.starts_with("W ") {
            let compiled = if let Some(p) = line.strip_prefix("W ") {
                if !p.is_ascii() || p.len() % 4 != 0 {
                    return Err("expected UTF-16 units in hex".into());
                }
                let units = (0..p.len()).step_by(4)
                    .map(|i| u16::from_str_radix(&p[i..i + 4], 16))
                    .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
                Regex::from_pieces(&crate::core_regex_piece::pieces(&units))
            } else {
                Regex::new(&unhex(&line[2..])?)
            };
            match &compiled {
                Ok(_) => out.push("compile ok".to_string()),
                Err(e) => {
                    let category = if e.is_lone_surrogate_in_class() {
                        "surrogate"
                    } else if e.is_fireemu_limit() {
                        "limit"
                    } else {
                        "syntax"
                    };
                    out.push(format!("compile error {category} message={} display={}", hex(&e.0), hex(&e.to_string())));
                }
            }
            current = compiled.ok();
        } else if let Some(t) = line.strip_prefix("T ") {
            let subject = unhex(t)?;
            let Some(re) = current.as_ref() else {
                out.push("skip".to_string());
                continue;
            };
            let full = match re.is_full_match(&subject) {
                Ok(true) => "1".to_string(),
                Ok(false) => "0".to_string(),
                Err(e) => runtime(e),
            };
            let rep = match re.replace_all(&subject, "\u{1}$0\u{2}") {
                Ok(r) => hex(&r),
                Err(e) => runtime(e),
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
                Err(e) => runtime(e),
            };
            out.push(format!("full={full} rep={rep} split={split}"));
        }
    }
    Ok(serde_json::Value::from(out))
}
