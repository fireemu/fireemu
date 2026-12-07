//! REST write bodies that repeat a key or mix `.value` / `.sv` with other members, against the
//! answers recorded from the official emulator (firebase-database-emulator v4.11.2, loopback,
//! 2026-12-06): `member-order.official-4.11.2.tsv` holds every sequence of up to three members
//! and `member-odd.official-4.11.2.tsv` repeated keys, odd metadata values and the path-length
//! limit (its last 36 rows, repeated `.value`, `.priority` and `.sv` in plain and escaped
//! spellings, at the root and nested, were measured on loopback on 2026-12-07 with PUT, POST and
//! PATCH alike); `member-sv.official-4.11.2.tsv` a `.sv` the official emulator refuses before a later
//! member replaces it (loopback, 2026-12-07). Production answered every member-order and
//! path-length row of RTDB-PRIORITY-20261207-01 (two rounds) as the official emulator does, so
//! both profiles read bodies as recorded, except that the strict profile still refuses a value
//! holding a lone surrogate escape.

use fireemu_adapter_database::rest::{Database, Handled, HttpRequest, RestOptions};

/// The emulator profile, then the strict one (`production_shapes`).
const PROFILES: [bool; 2] = [false, true];

const NOW: i64 = 1_700_000_000_000;
const PARSE_ERROR: &str =
    "{\n  \"error\" : \"Invalid data; couldn't parse JSON object, array, or value.\"\n}\n";
/// The official emulator's answer to every `PATCH` body it refuses (measured on loopback,
/// 2026-12-07: syntax errors, a non-object, and every member refusal of the member tables).
const PATCH_ERROR: &str = "{\n  \"error\" : \"Invalid data; couldn't parse JSON object. Are you sending a JSON object with valid key names?\"\n}\n";

fn open_database(strict: bool) -> Database {
    let mut db = Database::new(
        RestOptions {
            production_shapes: strict,
            ..RestOptions::default()
        },
        42,
    );
    let (status, answer) = call_as(
        &mut db,
        "PUT",
        "/.settings/rules.json?ns=t1",
        &[("Authorization", "Bearer owner")],
        r#"{"rules":{".read":true,".write":true}}"#,
    );
    assert_eq!(status, 200, "{answer}");
    db
}

fn call_as(
    db: &mut Database,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let request = HttpRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        body: body.as_bytes().to_vec(),
    };
    match db.handle(&request, NOW) {
        Handled::Response { response, .. } => {
            (response.status, String::from_utf8(response.body).unwrap())
        }
        Handled::Stream { .. } => panic!("unexpected stream for {method} {target}"),
    }
}

fn call(db: &mut Database, method: &str, target: &str, body: &str) -> (u16, String) {
    call_as(db, method, target, &[], body)
}

/// The stored value with the server time and the push id replaced as in the recordings.
fn read(db: &mut Database, path: &str, query: &str, id: Option<&str>) -> String {
    let (status, text) = call(db, "GET", &format!("{path}.json?ns=t1{query}"), "");
    assert_eq!(status, 200, "{path}: {text}");
    // A priority is stored as a double, so the server time reads `1.7E12` there.
    let text = text
        .replace(&NOW.to_string(), "\"TS\"")
        .replace("1.7E12", "\"TS\"");
    match id {
        Some(id) => text.replace(id, "ID"),
        None => text,
    }
}

fn push_id(answer: &str) -> String {
    answer
        .strip_prefix(r#"{"name":""#)
        .and_then(|rest| rest.strip_suffix(r#""}"#))
        .unwrap_or_else(|| panic!("not a push answer: {answer}"))
        .to_owned()
}

/// The member a letter of the recorded sequences stands for, at `index`.
fn member(kind: char, index: usize) -> String {
    match kind {
        'N' => format!(r#""n{index}":null"#),
        'C' => format!(r#""c{index}":{}"#, index + 1),
        'V' => r#"".value":7"#.to_owned(),
        'S' => r#"".sv":"timestamp""#.to_owned(),
        'P' => r#"".priority":3"#.to_owned(),
        'E' => format!(r#""e{index}":{{}}"#),
        'W' => r#"".value":null"#.to_owned(),
        other => panic!("unknown member kind {other}"),
    }
}

fn rows(table: &'static str) -> impl Iterator<Item = [&'static str; 3]> {
    table.lines().skip(1).map(|line| {
        let columns: Vec<_> = line.split('\t').collect();
        <[&str; 3]>::try_from(columns).unwrap_or_else(|_| panic!("three columns: {line}"))
    })
}

#[test]
fn members_are_read_in_order_as_the_official_emulator_reads_them() {
    for strict in PROFILES {
        let mut db = open_database(strict);
        let mut checked = 0;
        for (row, [members, status, stored]) in
            rows(include_str!("member-order.official-4.11.2.tsv")).enumerate()
        {
            let object = format!(
                "{{{}}}",
                members
                    .chars()
                    .enumerate()
                    .map(|(index, kind)| member(kind, index))
                    .collect::<Vec<_>>()
                    .join(",")
            );
            assert!(status == "200" || status == "400", "{members}: {status}");
            // A null `.value` alone is unrecorded in production: the strict profile reads it
            // as a null (`a_lone_null_value_is_a_null_under_strict_only`).
            let (accepted, stored) = if strict && members == "W" {
                (true, "null")
            } else {
                (status == "200", stored)
            };
            for method in ["PUT", "POST"] {
                for nested in [false, true] {
                    let label = format!("{members} {method} nested={nested} {object}");
                    let path = format!("/r{row}{method}{nested}");
                    let body = if nested {
                        format!(r#"{{"w":{object},"keep":1}}"#)
                    } else {
                        object.clone()
                    };
                    let (answered, answer) =
                        call(&mut db, method, &format!("{path}.json?ns=t1"), &body);
                    if !accepted {
                        assert_eq!((answered, answer.as_str()), (400, PARSE_ERROR), "{label}");
                        assert_eq!(read(&mut db, &path, "", None), "null", "{label}");
                        checked += 1;
                        continue;
                    }
                    assert_eq!(answered, 200, "{label}: {answer}");
                    let expected = match (nested, stored) {
                        (false, stored) => stored.to_owned(),
                        (true, "null") => r#"{"keep":1}"#.to_owned(),
                        (true, stored) => format!(r#"{{"keep":1,"w":{stored}}}"#),
                    };
                    let at = if method == "POST" {
                        format!("{path}/{}", push_id(&answer))
                    } else {
                        path
                    };
                    assert_eq!(read(&mut db, &at, "", None), expected, "{label}");
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 399 * 4);
    }
}

#[test]
fn repeated_keys_and_odd_metadata_are_read_as_the_official_emulator_reads_them() {
    for strict in PROFILES {
        let mut db = open_database(strict);
        let mut bodies = 0;
        for (row, [body, status, exported]) in
            rows(include_str!("member-odd.official-4.11.2.tsv")).enumerate()
        {
            if body.starts_with("len ") {
                continue;
            }
            bodies += 1;
            for method in ["PUT", "POST", "PATCH"] {
                let label = format!("{method} {body}");
                let path = format!("/q{row}{method}");
                let sent = if method == "PATCH" {
                    format!(r#"{{"k":{body}}}"#)
                } else {
                    body.to_owned()
                };
                let (answered, answer) =
                    call(&mut db, method, &format!("{path}.json?ns=t1"), &sent);
                if status != "200" {
                    // The recording holds the status only; a PATCH refusal carries the
                    // official emulator's PATCH text.
                    assert_eq!(answered, 400, "{label}: {answer}");
                    let text = if method == "PATCH" {
                        PATCH_ERROR
                    } else {
                        PARSE_ERROR
                    };
                    assert_eq!(answer, text, "{label}");
                    assert_eq!(read(&mut db, &path, "", None), "null", "{label}");
                    continue;
                }
                assert_eq!(answered, 200, "{label}: {answer}");
                let (expected, id) = match method {
                    "POST" => (format!(r#"{{"ID":{exported}}}"#), Some(push_id(&answer))),
                    "PATCH" => (format!(r#"{{"k":{exported}}}"#), None),
                    _ => (exported.to_owned(), None),
                };
                // Compared as values: the recording's members are sorted.
                let stored = read(&mut db, &path, "&format=export", id.as_deref());
                assert_eq!(
                    fireemu_adapter_database::json_parse::parse(&stored),
                    fireemu_adapter_database::json_parse::parse(&expected),
                    "{label}: {stored}"
                );
            }
        }
        assert_eq!(bodies, 71);
    }
}

/// The path-length limit of a push counts a member that a later member of the same key
/// replaces (or, being null, leaves in place): the official emulator measures while it reads.
#[test]
fn a_replaced_member_still_counts_for_the_push_length_limit() {
    for strict in PROFILES {
        let mut db = open_database(strict);
        let parent = format!("/{}", "k".repeat(737));
        let mut rows_checked = 0;
        for [label, status, _] in rows(include_str!("member-odd.official-4.11.2.tsv")) {
            let Some(case) = label.strip_prefix("len ") else {
                continue;
            };
            let (shape, n) = case.split_once(" n=").expect("a length row");
            let branch = format!(r#"{{"{}":1}}"#, "b".repeat(n.parse().unwrap()));
            let body = match shape {
                "dup-first" => format!(r#"{{"a":{branch},"a":0}}"#),
                "dup-last" => format!(r#"{{"a":0,"a":{branch}}}"#),
                "plain" => format!(r#"{{"a":{branch}}}"#),
                "dup-null" => format!(r#"{{"a":{branch},"a":null}}"#),
                "other-key" => format!(r#"{{"a":{branch},"z":0}}"#),
                other => panic!("unknown shape {other}"),
            };
            let (answered, answer) = call(&mut db, "POST", &format!("{parent}.json?ns=t1"), &body);
            assert_eq!(answered.to_string(), status, "{case}: {answer}");
            rows_checked += 1;
        }
        assert_eq!(rows_checked, 45);
    }
}

/// The member-order rows of RTDB-PRIORITY-20261207-01: a `PUT` of each body, read back as an
/// export. Production answered them as the official emulator does (both rounds agree); `TS` is
/// the server time. Both profiles answer as recorded.
#[test]
fn the_recorded_member_order_rows_answer_as_production_in_both_profiles() {
    // (row, body, status, stored as an export; `None` when refused, which stores nothing)
    let recorded: [(&str, &str, u16, Option<&str>); 11] = [
        ("dup-leaf", r#"{"a":1,"a":2}"#, 200, Some(r#"{"a":2}"#)),
        (
            "dup-object",
            r#"{"a":{"b":1},"a":{"c":2}}"#,
            200,
            Some(r#"{"a":{"c":2}}"#),
        ),
        (
            "dup-object-leaf",
            r#"{"a":{".priority":1,"b":2},"a":0}"#,
            200,
            Some(r#"{"a":0}"#),
        ),
        (
            "null-then-value",
            r#"{"x":null,".value":1}"#,
            200,
            Some("1"),
        ),
        ("value-then-null", r#"{".value":1,"x":null}"#, 400, None),
        ("child-then-value", r#"{"x":1,".value":2}"#, 400, None),
        ("value-then-child", r#"{".value":2,"x":1}"#, 400, None),
        (
            "child-then-sv",
            r#"{"x":1,".sv":"timestamp"}"#,
            200,
            Some(r#""TS""#),
        ),
        ("sv-then-child", r#"{".sv":"timestamp","x":1}"#, 400, None),
        ("sv-bogus-value", r#"{".sv":"bogus",".value":7}"#, 400, None),
        (
            "null-priority-only",
            r#"{"c":{".priority":null},"d":1}"#,
            200,
            Some(r#"{"d":1}"#),
        ),
    ];
    for strict in PROFILES {
        let mut db = open_database(strict);
        for (row, body, status, stored) in recorded {
            let label = format!("strict={strict} mo-{row} {body}");
            let path = format!("/mo/{row}");
            let (answered, answer) = call(&mut db, "PUT", &format!("{path}.json?ns=t1"), body);
            assert_eq!(answered, status, "{label}: {answer}");
            if status == 400 {
                assert_eq!(answer, PARSE_ERROR, "{label}");
            }
            assert_eq!(
                read(&mut db, &path, "&format=export", None),
                stored.unwrap_or("null"),
                "{label}"
            );
        }
    }
}

/// A body that is not UTF-8 is refused before it is read as JSON; a `PATCH` answers the PATCH
/// text there too, as the official emulator does (the single byte 0xFF, measured on loopback,
/// 2026-12-07), and `PUT` and `POST` the generic text.
#[test]
fn a_body_that_is_not_utf8_is_refused_with_the_text_of_its_method() {
    for strict in PROFILES {
        let mut db = open_database(strict);
        for (method, text) in [
            ("PATCH", PATCH_ERROR),
            ("PUT", PARSE_ERROR),
            ("POST", PARSE_ERROR),
        ] {
            let request = HttpRequest {
                method: method.to_owned(),
                target: "/u.json?ns=t1".to_owned(),
                headers: Vec::new(),
                body: vec![0xFF],
            };
            let Handled::Response { response, .. } = db.handle(&request, NOW) else {
                panic!("stream");
            };
            let answer = String::from_utf8(response.body).unwrap();
            assert_eq!(
                (response.status, answer.as_str()),
                (400, text),
                "strict={strict} {method}"
            );
        }
        assert_eq!(read(&mut db, "/u", "", None), "null", "strict={strict}");
    }
}

/// The entity tag of `target`'s data.
fn etag_of(db: &mut Database, target: &str) -> String {
    let request = HttpRequest {
        method: "GET".to_owned(),
        target: target.to_owned(),
        headers: vec![("X-Firebase-ETag".to_owned(), "true".to_owned())],
        body: Vec::new(),
    };
    match db.handle(&request, NOW) {
        Handled::Response { response, .. } => response
            .headers
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("etag"))
            .map(|(_, value)| value)
            .expect("an ETag"),
        Handled::Stream { .. } => panic!("stream"),
    }
}

/// A conditional `PUT` checks its entity tag before it reads the body: a stale entity tag answers `412` even
/// for a body that names no server value, and a matching one reaches the refusal.
#[test]
fn a_conditional_put_answers_a_stale_etag_before_a_body_it_refuses() {
    for strict in PROFILES {
        let mut db = open_database(strict);
        call(&mut db, "PUT", "/c.json?ns=t1", "1");
        let body = r#"{".sv":"bogus",".value":7}"#;
        let stale = call_as(
            &mut db,
            "PUT",
            "/c.json?ns=t1",
            &[("if-match", "stale")],
            body,
        );
        assert_eq!(stale.0, 412, "strict={strict}: {}", stale.1);
        let etag = etag_of(&mut db, "/c.json?ns=t1");
        let matching = call_as(
            &mut db,
            "PUT",
            "/c.json?ns=t1",
            &[("if-match", &etag)],
            body,
        );
        assert_eq!(matching, (400, PARSE_ERROR.to_owned()), "strict={strict}");
        assert_eq!(read(&mut db, "/c", "", None), "1", "strict={strict}");
    }
}

/// `{".value":null}` alone repeats no key and mixes no member, and production has not answered
/// it. The official emulator refuses it (`W` in `member-order.official-4.11.2.tsv`), which the
/// emulator profile follows; the strict profile keeps v0.79.0's reading, a null, so a `PUT`
/// deletes the node. Beside `.priority` it is refused in both profiles, and once a body repeats
/// a key or mixes members it is read as the official emulator reads it, in both.
#[test]
fn a_lone_null_value_is_a_null_under_strict_only() {
    // (method, body, emulator answer and export, strict answer and export)
    let rows: [(&str, &str, u16, &str, u16, &str); 7] = [
        (
            "PUT",
            r#"{".value":null}"#,
            400,
            r#"{"old":1}"#,
            200,
            "null",
        ),
        (
            "POST",
            r#"{".value":null}"#,
            400,
            r#"{"old":1}"#,
            200,
            r#"{"old":1}"#,
        ),
        (
            "PUT",
            r#"{"w":{".value":null},"keep":1}"#,
            400,
            r#"{"old":1}"#,
            200,
            r#"{"keep":1}"#,
        ),
        (
            "PUT",
            r#"{".priority":3,".value":null}"#,
            400,
            r#"{"old":1}"#,
            400,
            r#"{"old":1}"#,
        ),
        (
            "PUT",
            r#"{".value":null,".value":1}"#,
            400,
            r#"{"old":1}"#,
            400,
            r#"{"old":1}"#,
        ),
        (
            "PUT",
            r#"{"w":{".value":null},"keep":1,"keep":2}"#,
            400,
            r#"{"old":1}"#,
            400,
            r#"{"old":1}"#,
        ),
        (
            "PUT",
            r#"{"x":null,".value":null}"#,
            400,
            r#"{"old":1}"#,
            400,
            r#"{"old":1}"#,
        ),
    ];
    for strict in PROFILES {
        for (method, body, emulator, emulator_export, production, strict_export) in rows {
            let mut db = open_database(strict);
            call(&mut db, "PUT", "/r.json?ns=t1", r#"{"old":1}"#);
            let label = format!("strict={strict} {method} {body}");
            let (status, export) = if strict {
                (production, strict_export)
            } else {
                (emulator, emulator_export)
            };
            let (answered, answer) = call(&mut db, method, "/r.json?ns=t1", body);
            assert_eq!(answered, status, "{label}: {answer}");
            if answered == 400 {
                assert_eq!(answer, PARSE_ERROR, "{label}");
            }
            assert_eq!(
                read(&mut db, "/r", "&format=export", None),
                export,
                "{label}"
            );
        }
    }
}

/// A `.sv` that is not a server value is refused when it is read, even where a later member
/// replaces it (`member-sv.official-4.11.2.tsv`, the official emulator on loopback, 2026-12-07;
/// production refused `{".sv":"bogus",".value":7}` in RTDB-PRIORITY-20261207-01). The text of
/// a `PATCH` refusal is the emulator's own for a `PATCH` body.
#[test]
fn a_member_that_is_not_a_server_value_is_refused_before_a_later_member_replaces_it() {
    for strict in PROFILES {
        let mut db = open_database(strict);
        let mut bodies = 0;
        for (row, [body, status, exported]) in
            rows(include_str!("member-sv.official-4.11.2.tsv")).enumerate()
        {
            bodies += 1;
            for method in ["PUT", "POST", "PATCH"] {
                let label = format!("strict={strict} {method} {body}");
                let path = format!("/v{row}{method}");
                let sent = if method == "PATCH" {
                    format!(r#"{{"k":{body}}}"#)
                } else {
                    body.to_owned()
                };
                let (answered, answer) =
                    call(&mut db, method, &format!("{path}.json?ns=t1"), &sent);
                if status != "200" {
                    assert_eq!(answered, 400, "{label}: {answer}");
                    let text = if method == "PATCH" {
                        PATCH_ERROR
                    } else {
                        PARSE_ERROR
                    };
                    assert_eq!(answer, text, "{label}");
                    assert_eq!(read(&mut db, &path, "", None), "null", "{label}");
                    continue;
                }
                assert_eq!(answered, 200, "{label}: {answer}");
                let (expected, id) = match method {
                    "POST" => (format!(r#"{{"ID":{exported}}}"#), Some(push_id(&answer))),
                    "PATCH" => (format!(r#"{{"k":{exported}}}"#), None),
                    _ => (exported.to_owned(), None),
                };
                assert_eq!(
                    read(&mut db, &path, "&format=export", id.as_deref()),
                    expected,
                    "{label}"
                );
            }
        }
        assert_eq!(bodies, 25);
    }
}

/// The path-length rows of RTDB-PRIORITY-20261207-01: a `POST` whose generated child has a path
/// of `total` bytes (keys joined by one separator each). Production answered as the official
/// emulator: the limit is 768 bytes, a body that writes nothing (`null`) always gets a name, `{}`
/// fits at 768, a member below the child does not, and a branch a repeated key replaces is
/// measured (`replaced`). Both profiles answer as recorded.
#[test]
fn the_recorded_push_length_rows_answer_as_production_in_both_profiles() {
    let recorded: [(usize, &str, &str, u16); 13] = [
        (766, "member", r#"{"x":1}"#, 200),
        (766, "null-member", r#"{"x":null}"#, 200),
        (766, "replaced", r#"{"a":{"b":2},"a":0}"#, 400),
        (768, "number", "1", 200),
        (768, "null", "null", 200),
        (768, "empty", "{}", 200),
        (768, "null-member", r#"{"x":null}"#, 400),
        (768, "member", r#"{"x":1}"#, 400),
        (769, "number", "1", 400),
        (769, "null", "null", 200),
        (769, "empty", "{}", 400),
        (769, "null-member", r#"{"x":null}"#, 400),
        (769, "member", r#"{"x":1}"#, 400),
    ];
    for strict in PROFILES {
        let mut db = open_database(strict);
        for (total, row, body, status) in recorded {
            let label = format!("strict={strict} lg-{total}-{row} {body}");
            // The parent key, a separator and a 20-byte push id make `total` bytes.
            let parent = format!("/{}", "k".repeat(total - 21));
            let (answered, answer) = call(&mut db, "POST", &format!("{parent}.json?ns=t1"), body);
            assert_eq!(answered, status, "{label}: {answer}");
            if status == 200 {
                push_id(&answer);
            } else {
                assert_eq!(answer, PARSE_ERROR, "{label}");
            }
        }
    }
}

/// The body is read as the method the request is handled as: a `PATCH` overridden to `PUT`
/// (`X-HTTP-Method-Override`) answers what the `PUT` answers.
#[test]
fn an_overridden_method_reads_the_body_as_the_method_it_becomes() {
    for strict in PROFILES {
        for body in [
            r#"{"x":null,".value":1}"#,
            r#"{"a":1,"a":null}"#,
            r#"{".value":1,"x":null}"#,
        ] {
            let mut direct = open_database(strict);
            let mut overridden = open_database(strict);
            let want = call(&mut direct, "PUT", "/o.json?ns=t1", body);
            let got = call_as(
                &mut overridden,
                "PATCH",
                "/o.json?ns=t1",
                &[("X-HTTP-Method-Override", "PUT")],
                body,
            );
            assert_eq!(got, want, "{body}");
            // Without a pre-parsed body the request is read the same way.
            let mut unparsed = open_database(strict);
            let request = HttpRequest {
                method: "PATCH".to_owned(),
                target: "/o.json?ns=t1".to_owned(),
                headers: vec![("X-HTTP-Method-Override".to_owned(), "PUT".to_owned())],
                body: body.as_bytes().to_vec(),
            };
            let Handled::Response { response, .. } = unparsed.handle_parsed(&request, None, NOW)
            else {
                panic!("no response for {body}");
            };
            assert_eq!(
                (response.status, String::from_utf8(response.body).unwrap()),
                want,
                "{body}"
            );
            assert_eq!(
                read(&mut overridden, "/o", "", None),
                read(&mut direct, "/o", "", None),
                "{body}"
            );
        }
    }
}

/// A server value that replaces a branch does not hide the branch from the push length limit
/// (not in the recorded table; the recorded control replaces the branch with `0`).
#[test]
fn a_branch_replaced_by_a_server_value_still_counts_for_the_push_length_limit() {
    for strict in PROFILES {
        let parent = format!("/{}", "k".repeat(737));
        for (n, status) in [(7, 200), (8, 400)] {
            let branch = format!(r#"{{"{}":1}}"#, "b".repeat(n));
            for replacement in ["0", r#"{".sv":"timestamp"}"#, r#"{".value":0}"#] {
                let mut db = open_database(strict);
                let body = format!(r#"{{"a":{branch},"a":{replacement}}}"#);
                let (answered, answer) =
                    call(&mut db, "POST", &format!("{parent}.json?ns=t1"), &body);
                assert_eq!(answered, status, "n={n} {replacement}: {answer}");
            }
        }
    }
}

/// More of the official emulator's answers (`member-extra.official-4.11.2.tsv`): a `PATCH`
/// whose own members repeat (its root is a map of paths: the last one wins), children that
/// write nothing in arrays and nested objects, and the push length limit over replaced
/// branches of every shape.
#[test]
fn the_extra_recorded_cases_are_answered_as_the_official_emulator_answers_them() {
    for strict in PROFILES {
        let parent = format!("/{}", "k".repeat(737));
        let mut rows_checked = 0;
        for [case, status, exported] in rows(include_str!("member-extra.official-4.11.2.tsv")) {
            let mut db = open_database(strict);
            if let Some(body) = case.strip_prefix("patch-root ") {
                call(&mut db, "PUT", "/r.json?ns=t1", r#"{"a":5,"b":6}"#);
                let (answered, answer) = call(&mut db, "PATCH", "/r.json?ns=t1", body);
                assert_eq!(answered.to_string(), status, "{case}: {answer}");
                assert_eq!(
                    fireemu_adapter_database::json_parse::parse(&read(
                        &mut db,
                        "/r",
                        "&format=export",
                        None
                    ))
                    .unwrap(),
                    fireemu_adapter_database::json_parse::parse(exported).unwrap(),
                    "{case}"
                );
            } else if let Some(body) = case.strip_prefix("put ") {
                let (answered, answer) = call(&mut db, "PUT", "/r.json?ns=t1", body);
                assert_eq!(answered.to_string(), status, "{case}: {answer}");
                if status == "200" {
                    assert_eq!(
                        fireemu_adapter_database::json_parse::parse(&read(
                            &mut db,
                            "/r",
                            "&format=export",
                            None
                        ))
                        .unwrap(),
                        fireemu_adapter_database::json_parse::parse(exported).unwrap(),
                        "{case}"
                    );
                }
            } else if let Some(length) = case.strip_prefix("len ") {
                let (shape, n) = length.split_once(" n=").expect("a length row");
                let branch = format!(r#"{{"{}":1}}"#, "b".repeat(n.parse().unwrap()));
                let body = match shape {
                    "dup-sv" => format!(r#"{{"a":{branch},"a":{{".sv":"timestamp"}}}}"#),
                    "dup-value" => format!(r#"{{"a":{branch},"a":{{".value":0}}}}"#),
                    "arr-dup" => format!(r#"{{"a":[{branch}],"a":[0]}}"#),
                    "arr-plain" => format!(r#"{{"a":[{branch}]}}"#),
                    "obj-merge" => format!(r#"{{"a":{branch},"a":{{"c":1}}}}"#),
                    "arr-longer" => format!(r#"{{"a":[0],"a":[0,{branch}]}}"#),
                    "arr-scalar" => format!(r#"{{"a":[{branch}],"a":0}}"#),
                    "sv-first" => format!(r#"{{"a":{{".sv":"timestamp"}},"a":{branch}}}"#),
                    other => panic!("unknown shape {other}"),
                };
                let (answered, answer) =
                    call(&mut db, "POST", &format!("{parent}.json?ns=t1"), &body);
                assert_eq!(answered.to_string(), status, "{case}: {answer}");
            } else {
                panic!("unknown case {case}");
            }
            rows_checked += 1;
        }
        assert_eq!(rows_checked, 96);
    }
}

/// A third table of the official emulator's answers (`member-extra2.official-4.11.2.tsv`): a
/// lone surrogate in a body read member by member, children that hold nothing but a null
/// `.priority`, a method override in any case, and the push length limit over a key given
/// three values or values of different kinds.
#[test]
fn the_three_fold_recorded_cases_are_answered_as_the_official_emulator_answers_them() {
    for strict in PROFILES {
        let parent = format!("/{}", "k".repeat(737));
        let export = |db: &mut Database| {
            fireemu_adapter_database::json_parse::parse(&read(db, "/r", "&format=export", None))
                .unwrap()
        };
        let mut rows_checked = 0;
        let mut wrong: Vec<String> = Vec::new();
        for [case, status, exported] in rows(include_str!("member-extra2.official-4.11.2.tsv")) {
            let mut db = open_database(strict);
            if let Some(body) = case.strip_prefix("put ") {
                let (answered, answer) = call(&mut db, "PUT", "/r.json?ns=t1", body);
                // The strict profile refuses a value holding a lone surrogate escape, which
                // production has not answered, wherever the member stands.
                let lone = [
                    "\\ud8", "\\ud9", "\\uda", "\\udb", "\\udc", "\\udd", "\\ude", "\\udf",
                ]
                .iter()
                .any(|escape| body.contains(escape));
                if strict && lone {
                    if (answered, answer.as_str()) != (400, PARSE_ERROR) {
                        wrong.push(format!("strict {case}: {answered} {answer}"));
                    }
                } else if answered.to_string() != status {
                    wrong.push(format!("{case}: {answered} {answer}"));
                } else if status == "200" {
                    let stored = export(&mut db);
                    if stored != fireemu_adapter_database::json_parse::parse(exported).unwrap() {
                        wrong.push(format!("{case}: stored {stored:?}"));
                    }
                }
            } else if let Some(overridden) = case.strip_prefix("override ") {
                let (method, body) = overridden.split_once(' ').expect("a method and a body");
                call(&mut db, "PUT", "/r.json?ns=t1", r#"{"a":5,"b":6}"#);
                let (answered, answer) = call_as(
                    &mut db,
                    "POST",
                    "/r.json?ns=t1",
                    &[("X-HTTP-Method-Override", method)],
                    body,
                );
                assert_eq!(answered.to_string(), status, "{case}: {answer}");
                assert_eq!(
                    export(&mut db),
                    fireemu_adapter_database::json_parse::parse(exported).unwrap(),
                    "{case}"
                );
            } else if let Some(length) = case.strip_prefix("len ") {
                let (shape, n) = length.split_once(" n=").expect("a length row");
                let n: usize = n.parse().unwrap();
                let branch = format!(r#"{{"{}":1}}"#, "b".repeat(n));
                let body = match shape {
                    "obj3" => format!(r#"{{"a":{{"c":1}},"a":{branch},"a":0}}"#),
                    "obj3-nested" => {
                        format!(r#"{{"a":{{"x":{{"c":1}}}},"a":{{"x":{branch}}},"a":0}}"#)
                    }
                    "arr3-longer" => format!(r#"{{"a":[0],"a":[0,{branch}],"a":0}}"#),
                    "arr3-same" => format!(r#"{{"a":[0],"a":[{branch}],"a":0}}"#),
                    "arr3-first" => format!(r#"{{"a":[{branch},0],"a":[0],"a":0}}"#),
                    "arr-then-obj" => format!(r#"{{"a":[{branch}],"a":{{"c":1}}}}"#),
                    "obj-then-arr" => format!(r#"{{"a":{branch},"a":[0]}}"#),
                    "value-then-obj" => format!(r#"{{"a":{{".value":0}},"a":{branch},"a":0}}"#),
                    "long-other" => format!(
                        r#"{{"a":{{"{}":1}},"a":{{".value":0}},"{}":0}}"#,
                        "b".repeat(n),
                        "z".repeat(n + 4)
                    ),
                    other => panic!("unknown shape {other}"),
                };
                let (answered, answer) =
                    call(&mut db, "POST", &format!("{parent}.json?ns=t1"), &body);
                if answered.to_string() != status {
                    wrong.push(format!("{case}: {answered} {answer}"));
                }
            } else {
                panic!("unknown case {case}");
            }
            rows_checked += 1;
        }
        assert_eq!(wrong, Vec::<String>::new());
        assert_eq!(rows_checked, 104);
    }
}
