//! REST write bodies holding byte sequences that are not UTF-8, against the answers recorded from
//! the official emulator (firebase-database-emulator v4.11.2, loopback, 2026-12-07) in
//! `invalid-utf8.official-4.11.2.tsv`: the shape the sequence sits in, the sequence, the method,
//! the body bytes (hex), the status and the data stored at the path (`ID` for the push id).
//!
//! The official emulator decodes the whole body as Java decodes UTF-8, each malformed sequence
//! read as one U+FFFD, and then reads the JSON: a sequence inside a string (a value or a key) is
//! stored as U+FFFD, one anywhere else breaks the JSON. The emulator profile answers as it does;
//! the strict profile refuses every such body (production has not answered it).

use std::borrow::Cow;

use fireemu_adapter_database::body_text::decode_as_official;
use fireemu_adapter_database::rest::{prepare_import, Database, Handled, HttpRequest, RestOptions};
use fireemu_core_database::Limits;
use proptest::prelude::*;

const NOW: i64 = 1_700_000_000_000;
const PARSE_ERROR: &str =
    "{\n  \"error\" : \"Invalid data; couldn't parse JSON object, array, or value.\"\n}\n";
const PATCH_ERROR: &str = "{\n  \"error\" : \"Invalid data; couldn't parse JSON object. Are you sending a JSON object with valid key names?\"\n}\n";

struct Row {
    label: String,
    method: &'static str,
    body: Vec<u8>,
    status: u16,
    stored: Option<String>,
}

fn rows() -> Vec<Row> {
    let table = include_str!("invalid-utf8.official-4.11.2.tsv");
    let rows: Vec<Row> = table
        .lines()
        .skip(1)
        .map(|line| {
            let [shape, sequence, method, body, status, stored] =
                <[&str; 6]>::try_from(line.split('\t').collect::<Vec<_>>()).unwrap();
            let method = match method {
                "PUT" => "PUT",
                "POST" => "POST",
                "PATCH" => "PATCH",
                other => panic!("method {other}"),
            };
            Row {
                label: format!("{shape} {sequence} {method}"),
                method,
                body: (0..body.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&body[at..at + 2], 16).unwrap())
                    .collect(),
                status: status.parse().unwrap(),
                stored: (stored != "-").then(|| stored.to_owned()),
            }
        })
        .collect();
    assert_eq!(rows.len(), 182);
    rows
}

fn call(db: &mut Database, method: &str, target: &str, body: Vec<u8>) -> (u16, String) {
    let request = HttpRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
        body,
    };
    match db.handle(&request, NOW) {
        Handled::Response { response, .. } => (
            response.status,
            String::from_utf8(response.body).expect("answers are UTF-8"),
        ),
        Handled::Stream { .. } => panic!("stream"),
    }
}

/// The data at `/u` as `format=export` reads it, the push id of a `POST` replaced by `ID`.
fn stored(db: &mut Database) -> String {
    let (status, text) = call(db, "GET", "/u.json?ns=t1&format=export", Vec::new());
    assert_eq!(status, 200, "{text}");
    let pushed = text
        .strip_prefix("{\"-")
        .and_then(|rest| rest.get(19..))
        .filter(|rest| rest.starts_with('"'));
    pushed.map_or_else(|| text.clone(), |rest| format!("{{\"ID{rest}"))
}

fn database(strict: bool) -> Database {
    Database::new(
        RestOptions {
            production_shapes: strict,
            ..RestOptions::default()
        },
        42,
    )
}

#[test]
fn the_emulator_profile_reads_invalid_utf8_as_the_official_emulator_does() {
    for row in rows() {
        let mut db = database(false);
        let (status, answer) = call(&mut db, row.method, "/u.json?ns=t1", row.body.clone());
        assert_eq!(status, row.status, "{}: {answer}", row.label);
        if let Some(expected) = &row.stored {
            assert_eq!(&stored(&mut db), expected, "{}", row.label);
        } else {
            let text = if row.method == "PATCH" {
                PATCH_ERROR
            } else {
                PARSE_ERROR
            };
            assert_eq!(answer, text, "{}", row.label);
            assert_eq!(stored(&mut db), "null", "{}", row.label);
        }
    }
}

#[test]
fn the_strict_profile_refuses_every_body_that_is_not_utf8() {
    for row in rows() {
        assert!(std::str::from_utf8(&row.body).is_err(), "{}", row.label);
        let mut db = database(true);
        let (status, answer) = call(&mut db, row.method, "/u.json?ns=t1", row.body.clone());
        let text = if row.method == "PATCH" {
            PATCH_ERROR
        } else {
            PARSE_ERROR
        };
        assert_eq!((status, answer.as_str()), (400, text), "{}", row.label);
        assert_eq!(stored(&mut db), "null", "{}", row.label);
    }
}

/// An import is a `PUT /.json` of the file's bytes (firebase-tools pipes the file to the
/// official emulator unchanged): decoded as the official emulator decodes it, a file installs
/// what the `PUT` stores.
#[test]
fn an_import_decodes_a_file_as_the_put_of_its_bytes() {
    let mut checked = 0;
    for row in rows().into_iter().filter(|row| row.method == "PUT") {
        let mut rest = database(false);
        let (status, _) = call(&mut rest, "PUT", "/.json?ns=t1", row.body.clone());
        let text = decode_as_official(&row.body).into_owned();
        let mut imported = database(false);
        let installed = prepare_import("t1", text, &Limits::default())
            .and_then(|import| imported.install_import(import, NOW));
        assert_eq!(
            installed.is_ok(),
            status == 200,
            "{}: {installed:?}",
            row.label
        );
        assert_eq!(
            imported.export_texts(),
            rest.export_texts(),
            "{}",
            row.label
        );
        checked += 1;
    }
    assert_eq!(checked, 68);
}

#[test]
fn each_malformed_sequence_is_one_replacement_as_java_decodes_it() {
    let cases: [(&[u8], &str); 24] = [
        (b"\xff", "\u{fffd}"),
        (b"\x80\x80", "\u{fffd}\u{fffd}"),
        (b"\xc3\"", "\u{fffd}\""),
        (b"\xe2\x82\"", "\u{fffd}\""),
        (b"\xf0\x9f\x94\"", "\u{fffd}\""),
        (b"\xc0\xaf", "\u{fffd}\u{fffd}"),
        (b"\xe0\x80\xaf", "\u{fffd}\u{fffd}\u{fffd}"),
        (b"\xf0\x80\x80\xaf", "\u{fffd}\u{fffd}\u{fffd}\u{fffd}"),
        // A surrogate code point encoded in three bytes is one malformed sequence for Java.
        (b"\xed\xa0\x80", "\u{fffd}"),
        (b"\xed\xa0\xbd\xed\xb4\xa5", "\u{fffd}\u{fffd}"),
        (b"\xf4\x90\x80\x80", "\u{fffd}\u{fffd}\u{fffd}\u{fffd}"),
        (b"\xe2\x82\xff", "\u{fffd}\u{fffd}"),
        (b"\xed\xa0", "\u{fffd}"),
        (b"a\xffb\xf0\x9f\x94\xa5", "a\u{fffd}b\u{1f525}"),
        (b"\xed\xbf\xbfa", "\u{fffd}a"),
        (b"\xed\xa0\"", "\u{fffd}\""),
        (b"\xe0\xa0", "\u{fffd}"),
        (b"\xed\"", "\u{fffd}\""),
        (b"\xf0\x8f", "\u{fffd}\u{fffd}"),
        (b"\xf4\x90", "\u{fffd}\u{fffd}"),
        (b"\xf1\x80\x80\xff", "\u{fffd}\u{fffd}"),
        // A lead byte after `ED A0` ends the sequence and begins the next character.
        (b"\xed\xa0\xc3\xa9", "\u{fffd}\u{e9}"),
        (b"\xed\xbf\xff", "\u{fffd}\u{fffd}"),
        // The boundaries that are characters (measured too: stored as they are).
        (
            b"\xed\x80\x80\xef\xbf\xbf\xf4\x8f\xbf\xbf",
            "\u{d000}\u{ffff}\u{10ffff}",
        ),
    ];
    for (bytes, expected) in cases {
        assert_eq!(decode_as_official(bytes), expected, "{bytes:x?}");
    }
    assert!(matches!(
        decode_as_official("é🔥".as_bytes()),
        Cow::Borrowed("é🔥")
    ));
}

proptest! {
    /// Java and the standard library replace alike, except a three-byte surrogate encoding,
    /// which the standard library reads as three malformed bytes and Java as one sequence.
    #[test]
    fn the_decoding_differs_from_the_standard_one_only_on_encoded_surrogates(
        bytes in proptest::collection::vec(
            prop_oneof![any::<u8>(), Just(0x80u8), Just(0xbf), Just(0xe0), Just(0xf0), Just(0xf4), Just(0x22)],
            0..24,
        ),
    ) {
        let decoded = decode_as_official(&bytes);
        let standard = String::from_utf8_lossy(&bytes);
        let has_surrogate = bytes.windows(2).any(|w| w[0] == 0xed && (0xa0..=0xbf).contains(&w[1]));
        if !has_surrogate {
            prop_assert_eq!(decoded.as_ref(), standard.as_ref());
        }
        // Every valid character is kept, and nothing but U+FFFD is added.
        let kept: String = decoded.chars().filter(|&c| c != '\u{fffd}').collect();
        let valid: String = standard.chars().filter(|&c| c != '\u{fffd}').collect();
        prop_assert_eq!(kept, valid);
        let replacements = |text: &str| text.chars().filter(|&c| c == char::REPLACEMENT_CHARACTER).count();
        prop_assert!(replacements(&decoded) <= replacements(&standard));
    }
}
