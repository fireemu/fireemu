//! REST write bodies that repeat a key or mix `.value` / `.sv` with other members, against the
//! answers recorded from the official emulator (firebase-database-emulator v4.11.2, loopback,
//! 2026-12-06): `member-order.official-4.11.2.tsv` holds every sequence of up to three members
//! and `member-odd.official-4.11.2.tsv` repeated keys, odd metadata values and the path-length
//! limit. The emulator profile answers as recorded; the strict profile keeps its own reading
//! (production is unrecorded).

use fireemu_adapter_database::rest::{Database, Handled, HttpRequest, RestOptions};

const NOW: i64 = 1_700_000_000_000;
const PARSE_ERROR: &str =
    "{\n  \"error\" : \"Invalid data; couldn't parse JSON object, array, or value.\"\n}\n";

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
    let mut db = open_database(false);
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
        let accepted = status == "200";
        assert!(accepted || status == "400", "{members}: {status}");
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

#[test]
fn repeated_keys_and_odd_metadata_are_read_as_the_official_emulator_reads_them() {
    let mut db = open_database(false);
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
            let (answered, answer) = call(&mut db, method, &format!("{path}.json?ns=t1"), &sent);
            if status != "200" {
                // The recording holds the status only; the text of a PATCH refusal is the
                // emulator's own for a PATCH body.
                assert_eq!(answered, 400, "{label}: {answer}");
                if method != "PATCH" {
                    assert_eq!(answer, PARSE_ERROR, "{label}");
                }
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
    assert_eq!(bodies, 35);
}

/// The path-length limit of a push counts a member that a later member of the same key
/// replaces (or, being null, leaves in place): the official emulator measures while it reads.
#[test]
fn a_replaced_member_still_counts_for_the_push_length_limit() {
    let mut db = open_database(false);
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

/// The strict profile does not take the official emulator's reading (production is unrecorded):
/// a repeated key keeps its last value, a null one included, and `.value` or `.sv` beside
/// another member is refused in any order.
#[test]
fn the_strict_profile_keeps_the_last_value_and_refuses_mixed_members() {
    let mut db = open_database(true);
    for (body, stored) in [
        (r#"{"a":1,"a":null,"b":2}"#, Some(r#"{"b":2}"#)),
        (r#"{"a":{"b":2},"a":0}"#, Some(r#"{"a":0}"#)),
        (r#"{"x":null,".value":1}"#, None),
        (r#"{".value":1,"x":null}"#, None),
        (r#"{"x":1,".sv":"timestamp"}"#, None),
    ] {
        let (status, answer) = call(&mut db, "PUT", "/s.json?ns=t1", body);
        match stored {
            Some(stored) => {
                assert_eq!(status, 200, "{body}: {answer}");
                assert_eq!(read(&mut db, "/s", "", None), stored, "{body}");
            }
            None => assert_eq!(status, 400, "{body}: {answer}"),
        }
    }
}

/// The body is read as the method the request is handled as: a `PATCH` overridden to `PUT`
/// (`X-HTTP-Method-Override`) answers what the `PUT` answers.
#[test]
fn an_overridden_method_reads_the_body_as_the_method_it_becomes() {
    for body in [
        r#"{"x":null,".value":1}"#,
        r#"{"a":1,"a":null}"#,
        r#"{".value":1,"x":null}"#,
    ] {
        let mut direct = open_database(false);
        let mut overridden = open_database(false);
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
        let mut unparsed = open_database(false);
        let request = HttpRequest {
            method: "PATCH".to_owned(),
            target: "/o.json?ns=t1".to_owned(),
            headers: vec![("X-HTTP-Method-Override".to_owned(), "PUT".to_owned())],
            body: body.as_bytes().to_vec(),
        };
        let Handled::Response { response, .. } = unparsed.handle_parsed(&request, None, NOW) else {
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

/// A server value that replaces a branch does not hide the branch from the push length limit
/// (not in the recorded table; the recorded control replaces the branch with `0`).
#[test]
fn a_branch_replaced_by_a_server_value_still_counts_for_the_push_length_limit() {
    let parent = format!("/{}", "k".repeat(737));
    for (n, status) in [(7, 200), (8, 400)] {
        let branch = format!(r#"{{"{}":1}}"#, "b".repeat(n));
        for replacement in ["0", r#"{".sv":"timestamp"}"#, r#"{".value":0}"#] {
            let mut db = open_database(false);
            let body = format!(r#"{{"a":{branch},"a":{replacement}}}"#);
            let (answered, answer) = call(&mut db, "POST", &format!("{parent}.json?ns=t1"), &body);
            assert_eq!(answered, status, "n={n} {replacement}: {answer}");
        }
    }
}

/// More of the official emulator's answers (`member-extra.official-4.11.2.tsv`): a `PATCH`
/// whose own members repeat (its root is a map of paths: the last one wins), children that
/// write nothing in arrays and nested objects, and the push length limit over replaced
/// branches of every shape.
#[test]
fn the_extra_recorded_cases_are_answered_as_the_official_emulator_answers_them() {
    let parent = format!("/{}", "k".repeat(737));
    let mut rows_checked = 0;
    for [case, status, exported] in rows(include_str!("member-extra.official-4.11.2.tsv")) {
        let mut db = open_database(false);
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
            let (answered, answer) = call(&mut db, "POST", &format!("{parent}.json?ns=t1"), &body);
            assert_eq!(answered.to_string(), status, "{case}: {answer}");
        } else {
            panic!("unknown case {case}");
        }
        rows_checked += 1;
    }
    assert_eq!(rows_checked, 96);
}

/// A third table of the official emulator's answers (`member-extra2.official-4.11.2.tsv`): a
/// lone surrogate in a body read member by member, children that hold nothing but a null
/// `.priority`, a method override in any case, and the push length limit over a key given
/// three values or values of different kinds.
#[test]
fn the_three_fold_recorded_cases_are_answered_as_the_official_emulator_answers_them() {
    let parent = format!("/{}", "k".repeat(737));
    let export = |db: &mut Database| {
        fireemu_adapter_database::json_parse::parse(&read(db, "/r", "&format=export", None))
            .unwrap()
    };
    let mut rows_checked = 0;
    let mut wrong: Vec<String> = Vec::new();
    for [case, status, exported] in rows(include_str!("member-extra2.official-4.11.2.tsv")) {
        let mut db = open_database(false);
        if let Some(body) = case.strip_prefix("put ") {
            let (answered, answer) = call(&mut db, "PUT", "/r.json?ns=t1", body);
            if answered.to_string() != status {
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
            let (answered, answer) = call(&mut db, "POST", &format!("{parent}.json?ns=t1"), &body);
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
