//! REST write bodies holding byte sequences that are not UTF-8, against the answers recorded from
//! the official emulator (firebase-database-emulator v4.11.2, loopback, 2026-12-07) in
//! `invalid-utf8.official-4.11.2.tsv`: the shape the sequence sits in, the sequence, the method,
//! the path written, the body bytes (hex), the status, and the data stored at the path (`ID` for
//! the push id) or, for a refusal, the error text.
//!
//! The official emulator decodes the whole body as Java decodes UTF-8, each malformed sequence
//! read as one U+FFFD, and then reads the JSON: a sequence inside a string (a value or a key) is
//! stored as U+FFFD, one anywhere else breaks the JSON, and every limit is measured on the
//! decoded text except the transport limit, which counts the bytes received. The emulator
//! profile answers as it does; the strict profile refuses every such body (production has not
//! answered it).

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use fireemu_adapter_database::body_text::decode_as_official;
use fireemu_adapter_database::rest::{Database, Handled, HttpRequest, ParsedRequest, RestOptions};
use fireemu_adapter_database::server::{serve, ServerConfig};
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const NOW: i64 = 1_700_000_000_000;
const PARSE_TEXT: &str = "Invalid data; couldn't parse JSON object, array, or value.";
const PATCH_TEXT: &str =
    "Invalid data; couldn't parse JSON object. Are you sending a JSON object with valid key names?";

/// Rows where the emulator profile answers otherwise than the official emulator for a reason
/// that holds for valid UTF-8 too, so is tracked apart from this reading: (shape, sequence or
/// `*`, method, whether the status is the same). For these rows the tests assert that the body
/// answers exactly as the valid UTF-8 body of the same text does, and the status where only
/// the text differs.
///
/// - A `PATCH` below `/u` with a 767-byte key: the official emulator measures the segments of
///   the written path without their separators (measured with ASCII keys too: `/u` takes 767
///   bytes and refuses 768, `/u/v` takes 766), fireemu counts the separators and refuses it.
const KNOWN_DIFFERENCES: [(&str, &str, &str, bool); 1] = [("keylen-u", "a764+ff", "PATCH", false)];

struct Row {
    label: String,
    key: (String, String, String),
    method: &'static str,
    path: &'static str,
    body: Vec<u8>,
    status: u16,
    result: String,
}

impl Row {
    /// The answer the official emulator gave: the stored data, or the error text.
    fn expected(&self) -> Answer {
        if self.status == 200 {
            Answer::Stored(self.result.clone())
        } else {
            Answer::Refused(self.status, error_body(&self.result))
        }
    }

    /// The entry of [`KNOWN_DIFFERENCES`] that covers this row: whether its status is the same.
    fn known_difference(&self) -> Option<bool> {
        KNOWN_DIFFERENCES
            .iter()
            .find(|(shape, sequence, method, _)| {
                self.key.0 == *shape
                    && (*sequence == "*" || self.key.1 == *sequence)
                    && self.key.2 == *method
            })
            .map(|(.., same_status)| *same_status)
    }

    fn target(&self) -> String {
        format!("{}?ns=t1", json_path(self.path))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Stored(String),
    Refused(u16, String),
}

fn status(answer: &Answer) -> u16 {
    match answer {
        Answer::Stored(_) => 200,
        Answer::Refused(status, _) => *status,
    }
}

fn error_body(text: &str) -> String {
    format!("{{\n  \"error\" : \"{text}\"\n}}\n")
}

fn json_path(path: &str) -> String {
    if path == "/" {
        "/.json".to_owned()
    } else {
        format!("{path}.json")
    }
}

fn rows() -> Vec<Row> {
    let table = include_str!("invalid-utf8.official-4.11.2.tsv");
    let rows: Vec<Row> = table
        .lines()
        .skip(1)
        .map(|line| {
            let [shape, sequence, method, path, body, status, result] =
                <[&str; 7]>::try_from(line.split('\t').collect::<Vec<_>>()).unwrap();
            let method = match method {
                "PUT" => "PUT",
                "POST" => "POST",
                "PATCH" => "PATCH",
                other => panic!("method {other}"),
            };
            let path = match path {
                "/" => "/",
                "/u" => "/u",
                other => panic!("path {other}"),
            };
            Row {
                label: format!("{shape} {sequence} {method}"),
                key: (shape.to_owned(), sequence.to_owned(), method.to_owned()),
                method,
                path,
                body: (0..body.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&body[at..at + 2], 16).unwrap())
                    .collect(),
                status: status.parse().unwrap(),
                result: result.to_owned(),
            }
        })
        .collect();
    assert_eq!(rows.len(), 260);
    for (shape, sequence, method, _) in KNOWN_DIFFERENCES {
        assert!(rows.iter().any(|row| row.key.0 == shape
            && (sequence == "*" || row.key.1 == sequence)
            && row.key.2 == method));
    }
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

/// The export read of `path`, the push id of a `POST` replaced by `ID`.
fn without_push_id(text: &str) -> String {
    let pushed = text
        .strip_prefix("{\"-")
        .and_then(|rest| rest.get(19..))
        .filter(|rest| rest.starts_with('"'));
    pushed.map_or_else(|| text.to_owned(), |rest| format!("{{\"ID{rest}"))
}

fn database(strict: bool) -> Database {
    Database::new(options(strict), 42)
}

fn options(strict: bool) -> RestOptions {
    RestOptions {
        production_shapes: strict,
        ..RestOptions::default()
    }
}

/// What the in-process database answers to `method` of `body` at `path`.
fn answer(strict: bool, method: &str, path: &str, body: Vec<u8>) -> Answer {
    let mut db = database(strict);
    let (status, text) = call(&mut db, method, &format!("{}?ns=t1", json_path(path)), body);
    let (read, stored) = call(
        &mut db,
        "GET",
        &format!("{}?ns=t1&format=export", json_path(path)),
        Vec::new(),
    );
    assert_eq!(read, 200, "{stored}");
    if status == 200 {
        Answer::Stored(without_push_id(&stored))
    } else {
        assert_eq!(stored, "null", "a refused write stores nothing");
        Answer::Refused(status, text)
    }
}

#[test]
fn the_emulator_profile_reads_invalid_utf8_as_the_official_emulator_does() {
    let mut differences = Vec::new();
    for row in rows() {
        let got = answer(false, row.method, row.path, row.body.clone());
        // Every body answers as the valid UTF-8 body of its decoded text does: the decoded
        // keys and strings are measured and validated as any other.
        let valid = decode_as_official(&row.body).into_owned().into_bytes();
        assert_eq!(
            got,
            answer(false, row.method, row.path, valid),
            "{}",
            row.label
        );
        match row.known_difference() {
            None if got != row.expected() => differences.push(format!("{}: {got:?}", row.label)),
            Some(true) => assert_eq!(status(&got), row.status, "{}", row.label),
            _ => {}
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}

#[test]
fn the_strict_profile_refuses_every_body_that_is_not_utf8() {
    for row in rows() {
        assert!(std::str::from_utf8(&row.body).is_err(), "{}", row.label);
        let text = if row.method == "PATCH" {
            PATCH_TEXT
        } else {
            PARSE_TEXT
        };
        assert_eq!(
            answer(true, row.method, row.path, row.body.clone()),
            Answer::Refused(400, error_body(text)),
            "{}",
            row.label
        );
    }
}

#[test]
fn root_put_counts_the_leading_slash_only_for_body_keys() {
    for (key, expected) in [
        ("a".repeat(767), 200),
        ("a".repeat(768), 400),
        ("a".repeat(769), 400),
        ("é".repeat(384), 400),
    ] {
        let body = format!(r#"{{"{key}":1}}"#);
        assert_eq!(
            status(&answer(false, "PUT", "/", body.into_bytes())),
            expected,
            "{} bytes",
            key.len()
        );
    }
}

#[test]
fn a_maximum_url_key_survives_export_and_import() {
    let mut db = database(false);
    for (length, expected) in [(768, 200), (769, 400)] {
        let target = format!("/{}.json?ns=t1", "a".repeat(length));
        assert_eq!(call(&mut db, "PUT", &target, b"1".to_vec()).0, expected);
    }
    let exports = db.export_texts();
    assert_eq!(exports.len(), 1);
    let mut copy = database(false);
    copy.import_text("t1", &exports[0].1, NOW).unwrap();
    assert_eq!(copy.export_texts(), exports);
}

/// A key whose malformed byte decodes to U+FFFD is measured in decoded bytes, exactly as the
/// valid key of the same text, at every length around the 768-byte path limit, below the root
/// and deeper, for every write method (the official emulator measures the decoded text too:
/// rows `keylen-*`).
#[test]
fn a_decoded_key_is_measured_as_the_valid_key_of_the_same_text() {
    for path in ["/", "/u", "/u/v"] {
        for length in 755..=770 {
            for method in ["PUT", "POST", "PATCH"] {
                let mut malformed = b"{\"".to_vec();
                malformed.extend(std::iter::repeat_n(b'a', length));
                let mut valid = malformed.clone();
                malformed.extend_from_slice(b"\xff\":1}");
                valid.extend_from_slice("\u{fffd}\":1}".as_bytes());
                assert_eq!(
                    answer(false, method, path, malformed),
                    answer(false, method, path, valid),
                    "{method} {path} {length}"
                );
            }
        }
    }
}

/// The string limit (10 MiB) is measured on the decoded text: measured on the official
/// emulator with a `PUT` of one string `"a..a<FF..FF>"` of the given body length.
#[test]
fn the_string_limit_measures_the_decoded_text() {
    // (body bytes, malformed bytes at the end of the string, official emulator status)
    let measured = [
        (10_485_762, 0, 200),
        (10_485_763, 0, 400),
        (10_485_760, 1, 200),
        (10_485_761, 1, 400),
        (10_485_762, 1, 400),
        (10_485_760, 2, 400),
    ];
    for (length, malformed, status) in measured {
        let mut body = vec![b'"'];
        body.extend(std::iter::repeat_n(b'a', length - 2 - malformed));
        body.extend(std::iter::repeat_n(0xff, malformed));
        body.push(b'"');
        let mut db = database(false);
        let (got, text) = call(&mut db, "PUT", "/s.json?ns=t1", body.clone());
        assert_eq!(got, status, "{length} {malformed}: {text}");
        if malformed > 0 {
            let (strict, _) = call(&mut database(true), "PUT", "/s.json?ns=t1", body);
            assert_eq!(strict, 400, "{length} {malformed}");
        }
    }
}

/// The parse of a body that is not UTF-8 happens before the database lock, as for a valid body:
/// [`ParsedRequest::new`] decodes and parses it, and the database reads that parse, which
/// travels with its request (no other request's parse can be handed in). The strict profile
/// refuses the body under the lock without reading the parse.
#[test]
fn a_body_that_is_not_utf8_is_parsed_before_the_lock() {
    let request = |body: &[u8]| HttpRequest {
        method: "PUT".to_owned(),
        target: "/u.json?ns=t1".to_owned(),
        headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
        body: body.to_vec(),
    };
    let sent = request(b"{\"k\":\"\xfe\xfe\"}");
    let parsed = ParsedRequest::new(&sent);
    assert!(parsed.body_is_parsed());
    assert!(std::ptr::eq(parsed.request(), &raw const sent));
    for (strict, expected) in [
        (false, (200, "{\"k\":\"\u{fffd}\u{fffd}\"}".to_owned())),
        (true, (400, error_body(PARSE_TEXT))),
    ] {
        let mut db = database(strict);
        match db.handle_parsed(ParsedRequest::new(&sent), NOW) {
            Handled::Response { response, .. } => assert_eq!(
                (response.status, String::from_utf8(response.body).unwrap()),
                expected
            ),
            Handled::Stream { .. } => panic!("stream"),
        }
    }
    let empty = request(b"");
    assert!(!ParsedRequest::new(&empty).body_is_parsed());
}

async fn start(strict: bool, max_body_bytes: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let database = Arc::new(Mutex::new(Database::new(options(strict), 3)));
    let config = ServerConfig {
        clock: Arc::new(|| NOW),
        max_body_bytes,
        ..ServerConfig::default()
    };
    tokio::spawn(serve(listener, database, config));
    address
}

/// One request over a socket: its status and body.
async fn exchange(address: &str, method: &str, target: &str, body: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let mut request = format!(
        "{method} {target} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer owner\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    stream.write_all(&request).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).expect("answers are UTF-8");
    let (head, body) = response.split_once("\r\n\r\n").expect("a response head");
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .expect("a status");
    (status, body.to_owned())
}

/// The rows through the HTTP server, whose parse runs before the database lock.
#[tokio::test]
async fn the_rows_answer_over_http_in_both_profiles() {
    for strict in [false, true] {
        let address = start(strict, ServerConfig::default().max_body_bytes).await;
        for row in rows() {
            let (status, text) = exchange(&address, row.method, &row.target(), &row.body).await;
            let (read, stored) = exchange(
                &address,
                "GET",
                &format!("{}?ns=t1&format=export", json_path(row.path)),
                b"",
            )
            .await;
            assert_eq!(read, 200, "{}: {stored}", row.label);
            let got = if status == 200 {
                Answer::Stored(without_push_id(&stored))
            } else {
                assert_eq!(stored, "null", "{}", row.label);
                Answer::Refused(status, text)
            };
            let expected = if strict {
                let text = if row.method == "PATCH" {
                    PATCH_TEXT
                } else {
                    PARSE_TEXT
                };
                Answer::Refused(400, error_body(text))
            } else if row.known_difference().is_some() {
                answer(false, row.method, row.path, row.body.clone())
            } else {
                row.expected()
            };
            assert_eq!(got, expected, "strict={strict} {}", row.label);
            let (cleared, _) = exchange(&address, "DELETE", "/.json?ns=t1", b"").await;
            assert_eq!(cleared, 200);
        }
    }
}

/// The transport limit counts the bytes received, not the decoded text: the official emulator
/// stored a 268435456-byte body whose 1.2 million malformed bytes decode to 2.4 MB more, and
/// refused 268435457 bytes. Here the limit is lowered to 64 bytes.
#[tokio::test]
async fn the_body_limit_counts_the_bytes_received() {
    let address = start(false, 64).await;
    let body = |length: usize| {
        let mut body = b"{\"k\":\"".to_vec();
        body.extend(std::iter::repeat_n(0xff, length - 8));
        body.extend_from_slice(b"\"}");
        body
    };
    let (status, text) = exchange(&address, "PUT", "/u.json?ns=t1", &body(64)).await;
    assert_eq!(status, 200, "{text}");
    let (read, stored) = exchange(&address, "GET", "/u/k.json?ns=t1", b"").await;
    assert_eq!((read, stored.chars().count()), (200, 58));
    let (status, text) = exchange(&address, "PUT", "/u.json?ns=t1", &body(65)).await;
    assert_eq!(status, 403, "{text}");
    assert_eq!(text, "Payload exceeded maximum allowed size of 64 bytes.");
    let strict_address = start(true, 64).await;
    let (strict_status, strict_text) =
        exchange(&strict_address, "PUT", "/u.json?ns=t1", &body(65)).await;
    assert_eq!(strict_status, 413, "{strict_text}");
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
