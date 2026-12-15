//! UTF-8 validation oracle using Rust's `std::str::from_utf8`.
//!
//! Reads lines `v <hex>` (or `v -` for empty) on stdin and writes one line per input:
//! - `1 <utf16_units>` when valid UTF-8
//! - `0 <valid_up_to> <none|1|2|3>` when invalid (`std::str::Utf8Error::valid_up_to` and `error_len`)

use std::io::{BufRead, BufWriter, Write};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" || s.is_empty() {
        return Vec::new();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("hex digit");
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex digit");
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    out
}

pub fn run() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let line = line.expect("read stdin");
        let hex = line.strip_prefix("v ").expect("expected 'v <hex>' line");
        let bytes = unhex(hex);
        match std::str::from_utf8(&bytes) {
            Ok(s) => {
                let units = s.encode_utf16().count();
                writeln!(out, "1 {units}").expect("write stdout");
            }
            Err(e) => {
                let pos = e.valid_up_to();
                match e.error_len() {
                    None => writeln!(out, "0 {pos} none").expect("write stdout"),
                    Some(n) => writeln!(out, "0 {pos} {n}").expect("write stdout"),
                }
            }
        }
    }
    out.flush().expect("flush stdout");
}
