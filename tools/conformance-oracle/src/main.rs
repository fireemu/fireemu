//! Reference oracles for the differential conformance tests.
//!
//! Each subcommand reads the files named on the command line (or one path per line on stdin when
//! no file is named) and prints one JSON line per file:
//! `{"file": <path>, "ok": true, "value": <json>}` or `{"file": <path>, "ok": false, "error": <text>}`.

mod core_json;
mod core_websocket;
mod hpack_h2;
mod json_ref;
mod ws_ref;
mod toml_config;

use std::io::{BufRead, Write};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(mode) = args.next() else {
        eprintln!("usage: conformance-oracle <toml|hpack|json|f64|ws> [FILE...]");
        std::process::exit(2);
    };
    let mut files: Vec<String> = args.collect();
    if files.is_empty() {
        files = std::io::stdin().lock().lines().map_while(Result::ok).filter(|l| !l.is_empty()).collect();
    }
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    for file in &files {
        let bytes = match std::fs::read(file) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("{file}: {error}");
                std::process::exit(2);
            }
        };
        let result = match mode.as_str() {
            "toml" => toml_config::run(&bytes),
            "hpack" => hpack_h2::run(&bytes),
            "json" => json_ref::run(&bytes),
            "f64" => json_ref::run_f64(&bytes),
            "ws" => ws_ref::run(&bytes),
            other => {
                eprintln!("unknown mode {other}");
                std::process::exit(2);
            }
        };
        let line = match result {
            Ok(value) => serde_json::json!({"file": file, "ok": true, "value": value}),
            Err(error) => serde_json::json!({"file": file, "ok": false, "error": error}),
        };
        writeln!(out, "{line}").expect("write stdout");
    }
}
