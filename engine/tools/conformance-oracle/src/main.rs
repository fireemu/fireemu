//! Reference oracles for the differential conformance tests.
//!
//! Each subcommand reads the files named on the command line (or one path per line on stdin when
//! no file is named) and prints one JSON line per file:
//! `{"file": <path>, "ok": true, "value": <json>}` or `{"file": <path>, "ok": false, "error": <text>}`.

mod core_glob;
mod core_json;
mod core_jwt;
mod core_disposition;
mod core_loopback;
mod urls;
mod core_regex;
mod core_regex_piece;
mod core_time;
mod core_websocket;
mod hpack_h2;
mod json_ref;
mod misc_ref;
mod regex_ref;
mod ws_ref;
mod toml_config;
mod unicode_tables;
mod utf8_ref;

use std::io::{BufRead, Write};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(mode) = args.next() else {
        eprintln!("usage: conformance-oracle <toml|hpack|json|diagnostics|f64|ws|regex|regex-classes|time|glob|jwt|disposition|origin|urls|unicode-tables|utf8> [FILE...]");
        std::process::exit(2);
    };
    if mode == "seeded" { #[path = "seeded.rs"] mod seeded; return seeded::run().expect("seeded oracle failed"); }
    if mode == "pretty" { #[path = "pretty.rs"] mod pretty; return pretty::run().expect("invalid pretty stream"); }
    if mode == "toml-diag" { #[path = "toml_diag.rs"] mod toml_diag; return toml_diag::run().expect("invalid TOML diagnostic stream"); }
    if mode == "diagnostics" {
        json_ref::diagnostics().expect("invalid diagnostic stream");
        return;
    }
    if mode == "urls" {
        urls::run();
        return;
    }
    if mode == "unicode-tables" {
        unicode_tables::print();
        return;
    }
    if mode == "utf8" {
        utf8_ref::run();
        return;
    }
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
            "regex" => regex_ref::run(&bytes),
            "regex-classes" => regex_ref::run_classes(&bytes),
            "time" => misc_ref::run_time(&bytes),
            "glob" => misc_ref::run_glob(&bytes),
            "jwt" => misc_ref::run_jwt(&bytes),
            "disposition" => misc_ref::run_disposition(&bytes),
            "origin" => misc_ref::run_origin(&bytes),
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
