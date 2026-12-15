use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use toml_parser::parser::{parse_document, RecursionGuard, ValidateWhitespace};
use toml_parser::{Expected, ParseError, Source, Span};

fn structure(text: &str) -> Option<ParseError> {
    let source = Source::new(text);
    let tokens = source.lex().into_vec();
    let mut events = Vec::with_capacity(tokens.len());
    let mut error = None;
    let mut receiver = ValidateWhitespace::new(&mut events, source);
    let mut receiver = RecursionGuard::new(&mut receiver, 80);
    parse_document(&tokens, &mut receiver, &mut error);
    error
}

fn range(span: Span) -> [usize; 2] {
    [span.start(), span.end()]
}

fn diagnostic(error: ParseError) -> Value {
    let expected = error.expected().map(|items| {
        items
            .iter()
            .map(|item| match item {
                Expected::Literal(s) => json!({"literal": s}),
                Expected::Description(s) => json!({"description": s}),
                _ => panic!("unsupported TOML expectation"),
            })
            .collect::<Vec<_>>()
    });
    json!({"ok": false, "description": error.description(), "expected": expected,
        "context": error.context().map(range), "unexpected": error.unexpected().map(range)})
}

fn row(id: &str, bytes: &[u8]) -> Value {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return json!({"id": id, "utf8": false, "structure": null, "document": null});
    };
    let first = structure(text);
    let failure = match toml::de::DeTable::parse(text) {
        Err(e) => Some((
            if first.is_some() {
                "structure"
            } else {
                "table"
            },
            e,
        )),
        Ok(_) => toml::from_str::<toml::Value>(text)
            .err()
            .map(|e| ("value", e)),
    };
    let document = match failure {
        Some((stage, e)) => json!({"ok": false, "stage": stage, "message": e.message(),
            "span": e.span().map(|s| [s.start, s.end])}),
        None => json!({"ok": true}),
    };
    json!({"id": id, "utf8": true, "structure": first.map(diagnostic).unwrap_or(json!({"ok": true})), "document": document})
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        let (id, hex) = line.split_once('\t').ok_or("missing separator")?;
        if !hex.is_ascii() || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid hex".into());
        }
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()?;
        writeln!(out, "{}", row(id, &bytes))?;
    }
    out.flush()?;
    Ok(())
}
