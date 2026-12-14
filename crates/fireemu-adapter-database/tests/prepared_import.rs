//! An import read once: [`prepare_import`] checks a file and builds its tree, and
//! [`Database::install_import`] puts that tree in place. Together they must do exactly what
//! [`Database::import_text`] (a `PUT /.json` as the owner) does, so `--import` can parse each
//! file once and still refuse a bad file before anything is installed.

use fireemu_adapter_database::realtime::Opened;
use fireemu_adapter_database::rest::{
    prepare_import, prepare_import_as, Database, Handled, HttpRequest, RestOptions,
};
use std::fmt::Write as _;

use fireemu_core_database::Limits;
use proptest::prelude::*;

const NOW: i64 = 1_792_464_733_000;

fn put(db: &mut Database, namespace: &str, body: &str) {
    let request = HttpRequest {
        method: "PUT".to_owned(),
        target: format!("/.json?ns={namespace}"),
        headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
        body: body.as_bytes().to_vec(),
    };
    match db.handle(&request, NOW) {
        Handled::Response { response, .. } => assert_eq!(response.status, 200, "seed {body}"),
        Handled::Stream { .. } => panic!("stream"),
    }
}

/// Imports `text` both ways into databases seeded alike; returns both outcomes and exports.
#[allow(clippy::type_complexity)]
fn both(
    seed: Option<&str>,
    namespace: &str,
    text: &str,
) -> (
    (Result<(), String>, Vec<(String, String)>),
    (Result<(), String>, Vec<(String, String)>),
) {
    let mut direct = Database::new(RestOptions::default(), 1);
    let mut prepared = Database::new(RestOptions::default(), 1);
    if let Some(seed) = seed {
        put(&mut direct, "seeded", seed);
        put(&mut prepared, "seeded", seed);
    }
    let a = direct.import_text(namespace, text, NOW);
    let b = prepare_import(namespace, text.to_owned(), &Limits::default())
        .and_then(|import| prepared.install_import(import, NOW));
    ((a, direct.export_texts()), (b, prepared.export_texts()))
}

#[test]
fn a_prepared_import_writes_what_the_import_request_writes() {
    for (seed, namespace, text) in [
        (
            None,
            "a-default-rtdb",
            r#"{"a":{".priority":3.0,"b":1},"s":"x"}"#,
        ),
        (None, "leaf", r#"{".value":5,".priority":1}"#),
        (None, "empty", "null"),
        (None, "arr", r#"[1,null,{"x":[true]}]"#),
        (None, "Upper", r#"{"k":"v"}"#),
        // A write of what is stored keeps the stored form (1.0 over 1 leaves 1).
        (Some("1"), "seeded", "1.0"),
        (Some(r#"{"a":1}"#), "seeded", r#"{"a":1.0}"#),
        (Some(r#"{"a":1}"#), "seeded", r#"{"b":2}"#),
        (Some(r#"{"a":1}"#), "seeded", "null"),
    ] {
        let (direct, prepared) = both(seed, namespace, text);
        assert_eq!(prepared, direct, "{text}");
        assert!(direct.0.is_ok(), "{text}: {:?}", direct.0);
    }
}

#[test]
fn a_prepared_import_refuses_what_the_import_request_refuses() {
    for (namespace, text) in [
        ("p3", "{bad"),
        ("p3", ""),
        ("bad.ns", "1"),
        ("p", r#"{"a.b":1}"#),
        ("p", r#"{"a":{"":1}}"#),
        ("p", r#"{".priority":1}"#),
        ("p", r#"{".value":1,"x":2}"#),
        ("p", r#"{"a":{".priority":true,"b":1}}"#),
        ("p", r#"{"a":{".sv":"nope"}}"#),
        ("p", r#"{"a":{".sv":{"increment":"x"}}}"#),
    ] {
        let (direct, prepared) = both(None, namespace, text);
        assert!(direct.0.is_err(), "{text}");
        assert_eq!(prepared, direct, "{text}");
    }
}

#[test]
fn server_values_in_a_prepared_import_resolve_when_it_is_installed() {
    let import = prepare_import(
        "p",
        r#"{"t":{".sv":"timestamp"},"n":{".sv":{"increment":2}}}"#.to_owned(),
        &Limits::default(),
    )
    .unwrap();
    let mut db = Database::new(RestOptions::default(), 1);
    put(&mut db, "p", r#"{"n":5}"#);
    db.install_import(import, NOW + 7).unwrap();
    assert_eq!(
        db.export_texts(),
        vec![("p".to_owned(), format!(r#"{{"n":7,"t":{}}}"#, NOW + 7))]
    );
}

#[test]
fn listeners_hear_a_prepared_import_as_they_hear_the_import_request() {
    for (seed, text) in [
        ("1", r#"{"a":{"b":2}}"#),
        (r#"{"a":{"b":2}}"#, r#"{"a":{"b":2.0}}"#),
        (r#"{"a":1}"#, "null"),
    ] {
        let mut pushed = Vec::new();
        for prepared in [false, true] {
            let mut db = Database::new(RestOptions::default(), 1);
            put(&mut db, "p", seed);
            let Ok(Opened::Session(mut session, _)) =
                db.open_realtime("/.ws?v=5&ns=p", Some("127.0.0.1:9000"), NOW)
            else {
                panic!("no session");
            };
            for path in ["/", "/a"] {
                let frame =
                    format!(r#"{{"t":"d","d":{{"r":1,"a":"q","b":{{"p":"{path}","h":""}}}}}}"#);
                session.receive(&mut db, &frame, NOW);
            }
            db.drain_pushes();
            if prepared {
                let import = prepare_import("p", text.to_owned(), &Limits::default()).unwrap();
                db.install_import(import, NOW).unwrap();
            } else {
                db.import_text("p", text, NOW).unwrap();
            }
            pushed.push(db.drain_pushes());
        }
        assert_eq!(pushed[1], pushed[0], "{seed} then {text}");
        assert!(
            !pushed[0].is_empty() || seed == r#"{"a":{"b":2}}"#,
            "{text}"
        );
    }
}

#[test]
fn a_prepared_import_names_its_namespace_as_the_server_keeps_it() {
    let import = prepare_import("Demo-App", "1".to_owned(), &Limits::default()).unwrap();
    assert_eq!(import.namespace(), "demo-app");
    let deferred = prepare_import(
        "Demo-App",
        r#"{".sv":"timestamp"}"#.to_owned(),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(deferred.namespace(), "demo-app");
}

#[test]
fn a_file_with_server_values_is_checked_against_the_given_limits() {
    let limits = Limits {
        max_depth: 2,
        ..Limits::default()
    };
    let deep = r#"{"a":{"b":{"c":{".sv":"timestamp"}}}}"#;
    assert!(prepare_import("p", deep.to_owned(), &Limits::default()).is_ok());
    assert!(prepare_import("p", deep.to_owned(), &limits).is_err());
    let shallow = prepare_import("p", r#"{"a":{".sv":"timestamp"}}"#.to_owned(), &limits).unwrap();
    let deeper = prepare_import(
        "p",
        r#"{"a":{"b":{".sv":"timestamp"}},"c":"payload-text"}"#.to_owned(),
        &limits,
    )
    .unwrap();
    // Until it is installed it holds the pre-parsed body, whose size reflects the parsed structure.
    assert!(
        shallow.retained_bytes() >= 25,
        "{}",
        shallow.retained_bytes()
    );
    assert!(
        deeper.retained_bytes() > shallow.retained_bytes(),
        "deeper={} shallow={}",
        deeper.retained_bytes(),
        shallow.retained_bytes()
    );
}

#[test]
fn a_file_beyond_the_given_limits_is_refused_when_it_is_prepared() {
    let limits = Limits {
        max_depth: 2,
        max_path_bytes: 8,
        max_string_bytes: 4,
    };
    for text in [
        r#"{"a":{"b":1}}"#,
        r#"{"a":{"b":{"c":1}}}"#,
        r#"{"a":{"b":{"c":null}}}"#,
        r#"{"abcdefgh":1}"#,
        r#"{"abcdefghi":1}"#,
        r#"{"abcd":{"efgh":1}}"#,
        r#"{"a":"abcd"}"#,
        r#"{"a":"abcde"}"#,
        "[[[1]]]",
    ] {
        let options = RestOptions {
            limits,
            ..RestOptions::default()
        };
        let direct = Database::new(options, 1).import_text("p", text, NOW);
        let prepared = prepare_import("p", text.to_owned(), &limits).map(|_| ());
        assert_eq!(prepared, direct, "{text}");
    }
}

#[test]
fn an_import_checked_against_other_limits_is_not_installed() {
    let limits = Limits {
        max_depth: 3,
        ..Limits::default()
    };
    let import = prepare_import("p", r#"{"a":1}"#.to_owned(), &limits).unwrap();
    let mut db = Database::new(RestOptions::default(), 1);
    assert!(db.install_import(import, NOW).is_err());
    assert_eq!(
        db.export_texts(),
        [] as [(std::string::String, std::string::String); 0]
    );
}

#[test]
fn a_prepared_import_holds_its_tree_in_a_bounded_size() {
    // Check the retained tree size estimate for 2,000 objects of five members each.
    let mut text = String::from("{\"users\":{");
    for i in 0..2_000 {
        if i > 0 {
            text.push(',');
        }
        write!(
            text,
            r#""u{i:07}":{{"name":"user {i}","age":{},"active":{},"score":{},"email":"u{i}@x.io"}}"#,
            i % 97,
            i % 3 == 0,
            f64::from(i) / 7.0
        )
        .unwrap();
    }
    text.push_str("}}");
    let import = prepare_import("p", text.clone(), &Limits::default()).unwrap();
    let held = import.retained_bytes();
    // The measured estimate/text ratio is 1057921 / 200137 = 5.285984100890889; ceil + 1 gives 7.
    assert!(held >= text.len() as u64, "{held}");
    assert!(
        held <= 7 * text.len() as u64,
        "{held} bytes held for {} bytes of text",
        text.len()
    );
}

#[test]
fn a_built_import_holds_neither_its_text_nor_a_parsed_copy() {
    let text = format!(r#"{{"k":"v","n":1}}{}"#, " ".repeat(100_000));
    let import = prepare_import("p", text, &Limits::default()).unwrap();
    let debug = format!("{import:?}");
    assert!(
        debug.len() < 2_000,
        "the built import retains its padded text"
    );
    assert!(
        !debug.contains("Object(") && !debug.contains("Object {"),
        "the built import retains parsed JSON (Json::Object: Object( or serde_json::Value::Object: Object {{)"
    );
    let mut db = Database::new(RestOptions::default(), 1);
    db.install_import(import, NOW).unwrap();
    assert_eq!(
        db.export_texts(),
        vec![("p".to_owned(), r#"{"k":"v","n":1}"#.to_owned())]
    );
}

fn key() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "a",
        "b",
        "0",
        "1",
        "10",
        "-1",
        "00",
        "",
        "a.b",
        "$x",
        "#",
        "[",
        ".priority",
        ".value",
        ".sv",
        "\u{1F600}",
    ])
    .prop_map(str::to_owned)
}

fn leaf() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("null".to_owned()),
        Just("true".to_owned()),
        Just("false".to_owned()),
        (-3i64..4).prop_map(|n| n.to_string()),
        (-3i64..4).prop_map(|n| format!("{n}.0")),
        Just("2.5".to_owned()),
        Just(r#""s""#.to_owned()),
        Just(r#""""#.to_owned()),
        Just(r#""timestamp""#.to_owned()),
        Just(r#"{"increment":1}"#.to_owned()),
        Just(r#"{".sv":"timestamp"}"#.to_owned()),
        Just(r#"{".sv":{"increment":2}}"#.to_owned()),
    ]
}

fn text() -> impl Strategy<Value = String> {
    let value = leaf().prop_recursive(4, 32, 4, |inner| {
        prop_oneof![
            prop::collection::vec((key(), inner.clone()), 0..4).prop_map(|members| {
                let members: Vec<String> = members
                    .into_iter()
                    .map(|(k, v)| format!("\"{k}\":{v}"))
                    .collect();
                format!("{{{}}}", members.join(","))
            }),
            prop::collection::vec(inner, 0..3).prop_map(|items| format!("[{}]", items.join(","))),
        ]
    });
    prop_oneof![
        8 => value,
        1 => Just("{bad".to_owned()),
        1 => Just(String::new()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn any_prepared_import_matches_the_import_request(
        seed in prop::option::of(text()),
        namespace in prop::sample::select(vec!["seeded", "other", "Mixed", "bad.ns"]),
        text in text(),
    ) {
        let seed = seed.filter(|seed| {
            let mut db = Database::new(RestOptions::default(), 1);
            db.import_text("seeded", seed, NOW).is_ok()
        });
        let (direct, prepared) = both(seed.as_deref(), namespace, &text);
        prop_assert_eq!(prepared, direct);
    }
}

#[test]
fn a_built_import_revokes_listeners_using_the_installed_data_and_time() {
    for rule in ["root.child('allowed').val() == true", "now < 1792464733001"] {
        let mut db = Database::new(RestOptions::default(), 1);
        put(&mut db, "p", r#"{"allowed":true,"data":1}"#);
        let request = HttpRequest {
            method: "PUT".to_owned(),
            target: "/.settings/rules.json?ns=p".to_owned(),
            headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
            body: format!(r#"{{"rules":{{"data":{{".read":"{rule}"}}}}}}"#).into_bytes(),
        };
        match db.handle(&request, NOW) {
            Handled::Response { response, .. } => assert_eq!(response.status, 200),
            Handled::Stream { .. } => panic!("rules stream"),
        }
        let Ok(Opened::Session(mut session, _)) =
            db.open_realtime("/.ws?v=5&ns=p", Some("127.0.0.1:9000"), NOW)
        else {
            panic!("no session")
        };
        session.receive(
            &mut db,
            r#"{"t":"d","d":{"r":1,"a":"q","b":{"p":"/data","h":""}}}"#,
            NOW,
        );
        db.drain_pushes();
        let import = prepare_import(
            "p",
            r#"{"allowed":false,"data":2}"#.to_owned(),
            &Limits::default(),
        )
        .unwrap();
        db.install_import(import, NOW + 7).unwrap();
        let pushes = db.drain_pushes();
        assert!(
            pushes.iter().any(|(_, text)| text.contains(r#""a":"c""#)),
            "{rule}: {pushes:?}"
        );
    }
}

/// A lone surrogate escape in a value of an import file is stored as `?` on the emulator profile, as the official
/// emulator stores it (`PUT /.json`, which is what `--import` sends it; jar-import.json). The strict profile refuses
/// the file while it is prepared, before anything is installed. A key that holds one is refused on both.
#[test]
fn an_import_with_a_lone_surrogate_in_a_value_is_stored_as_a_question_mark_on_the_emulator_profile_only(
) {
    let text = r#"{"t":{"a":"x\ud83d"},"u":"\ude00","v":"ok\ud83d\ude00"}"#;
    let direct = |strict: bool| {
        let mut db = Database::new(
            RestOptions {
                production_shapes: strict,
                ..RestOptions::default()
            },
            1,
        );
        let answer = db.import_text("p", text, NOW);
        (answer, db.export_texts())
    };
    let prepared = |lone: bool| {
        let mut db = Database::new(RestOptions::default(), 1);
        let answer = prepare_import_as("p", text.to_owned(), &Limits::default(), lone)
            .and_then(|import| db.install_import(import, NOW));
        (answer, db.export_texts())
    };
    let emulator = (
        Ok(()),
        vec![(
            "p".to_owned(),
            "{\"t\":{\"a\":\"x?\"},\"u\":\"?\",\"v\":\"ok\u{1F600}\"}".to_owned(),
        )],
    );
    assert_eq!(direct(false), emulator);
    assert_eq!(prepared(true), emulator);
    let parse = "Invalid data; couldn't parse JSON object, array, or value.";
    assert_eq!(direct(true), (Err(parse.to_owned()), Vec::new()));
    // Refused while preparing: nothing reaches the database.
    assert_eq!(
        prepare_import("p", text.to_owned(), &Limits::default()).err(),
        Some(parse.to_owned())
    );
    assert_eq!(prepared(false), (Err(parse.to_owned()), Vec::new()));
    // A key that holds one is refused before anything is installed on both.
    for lone in [false, true] {
        assert!(prepare_import_as(
            "p",
            r#"{"t":{"a\ud83d":1}}"#.to_owned(),
            &Limits::default(),
            lone
        )
        .is_err());
    }
}

/// The bodies of the member tables (`member-*.official-4.11.2.tsv`) and the member-order rows of
/// RTDB-PRIORITY-20261207-01: objects that repeat a key or mix `.value` / `.sv` with other
/// members.
fn member_bodies() -> Vec<String> {
    let member = |kind: char, index: usize| match kind {
        'N' => format!(r#""n{index}":null"#),
        'C' => format!(r#""c{index}":{}"#, index + 1),
        'V' => r#"".value":7"#.to_owned(),
        'S' => r#"".sv":"timestamp""#.to_owned(),
        'P' => r#"".priority":3"#.to_owned(),
        'E' => format!(r#""e{index}":{{}}"#),
        'W' => r#"".value":null"#.to_owned(),
        other => panic!("unknown member kind {other}"),
    };
    let first_column = |table: &'static str| {
        table
            .lines()
            .skip(1)
            .map(|line| line.split('\t').next().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let mut bodies: Vec<String> = first_column(include_str!("member-order.official-4.11.2.tsv"))
        .into_iter()
        .map(|members| {
            let members: Vec<String> = members
                .chars()
                .enumerate()
                .map(|(index, kind)| member(kind, index))
                .collect();
            format!("{{{}}}", members.join(","))
        })
        .collect();
    bodies.extend(
        first_column(include_str!("member-odd.official-4.11.2.tsv"))
            .into_iter()
            .filter(|body| !body.starts_with("len ")),
    );
    bodies.extend(first_column(include_str!("member-sv.official-4.11.2.tsv")));
    bodies.extend(
        [
            r#"{"a":1,"a":2}"#,
            r#"{"a":{"b":1},"a":{"c":2}}"#,
            r#"{"a":{".priority":1,"b":2},"a":0}"#,
            r#"{"x":null,".value":1}"#,
            r#"{".value":1,"x":null}"#,
            r#"{"x":1,".value":2}"#,
            r#"{".value":2,"x":1}"#,
            r#"{"x":1,".sv":"timestamp"}"#,
            r#"{".sv":"timestamp","x":1}"#,
            r#"{".sv":"bogus",".value":7}"#,
            r#"{"c":{".priority":null},"d":1}"#,
            r#"{"a":1,"a":null}"#,
            // A lone surrogate escape in an irregular file: `?` on the emulator profile,
            // refused by strict, as the request answers.
            r#"{"s":"x\ud83d","b":1,"b":2}"#,
            r#"{"s":"x\ud83d",".value":null}"#,
        ]
        .map(str::to_owned),
    );
    bodies
}

/// The data of namespace `t1` as `format=export` reads it.
fn exported(db: &mut Database) -> String {
    let request = HttpRequest {
        method: "GET".to_owned(),
        target: "/.json?ns=t1&format=export".to_owned(),
        headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
        body: Vec::new(),
    };
    match db.handle(&request, NOW) {
        Handled::Response { response, .. } => {
            assert_eq!(response.status, 200);
            String::from_utf8(response.body).unwrap()
        }
        Handled::Stream { .. } => panic!("stream"),
    }
}

/// A startup import of a body reads its members as a `PUT /.json` of the same body does, in
/// both profiles: the same refusal, or the same data installed.
#[test]
fn an_import_reads_members_as_the_rest_body_reader_does_in_both_profiles() {
    let mut checked = 0;
    for strict in [false, true] {
        let options = || RestOptions {
            production_shapes: strict,
            ..RestOptions::default()
        };
        for body in member_bodies() {
            let mut rest = Database::new(options(), 1);
            let request = HttpRequest {
                method: "PUT".to_owned(),
                target: "/.json?ns=t1".to_owned(),
                headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
                body: body.as_bytes().to_vec(),
            };
            let Handled::Response { response, .. } = rest.handle(&request, NOW) else {
                panic!("stream for {body}");
            };
            let mut imported = Database::new(options(), 1);
            let installed = prepare_import_as("t1", body.clone(), &Limits::default(), !strict)
                .and_then(|import| imported.install_import(import, NOW));
            let label = format!("strict={strict} {body}");
            assert_eq!(
                installed.is_ok(),
                response.status == 200,
                "{label}: import {installed:?}, PUT {} {}",
                response.status,
                String::from_utf8_lossy(&response.body)
            );
            if installed.is_ok() {
                assert_eq!(exported(&mut imported), exported(&mut rest), "{label}");
            }
            checked += 1;
        }
    }
    assert!(checked > 900, "{checked}");
}

/// A file that spreads an object over many repeats of one key, each adding a member that
/// begins with `.`, then replaces it with a scalar (the shape of the member-union issue). An
/// import reads it without building the member union (verified deterministically in `rest`'s
/// unit tests) and installs the same data in both profiles.
#[test]
fn an_import_of_a_wide_object_spread_over_a_repeated_key_takes_linear_time() {
    let repeats = 20_000;
    let mut text = String::from("{");
    for index in 0..repeats {
        write!(text, r#""a":{{".p{index}":1}},"#).unwrap();
    }
    text.push_str(r#""a":0}"#);
    for strict in [false, true] {
        let mut db = Database::new(
            RestOptions {
                production_shapes: strict,
                ..RestOptions::default()
            },
            1,
        );
        let installed = prepare_import_as("t1", text.clone(), &Limits::default(), !strict)
            .and_then(|import| db.install_import(import, NOW));
        assert!(installed.is_ok(), "strict={strict}: {installed:?}");
        assert_eq!(exported(&mut db), r#"{"a":0}"#, "strict={strict}");
    }
}

/// With raised write limits past the parser's nesting limit, a repeated key whose first
/// occurrence is `null` must still decline the streaming import and match `PUT /.json`.
#[test]
fn import_matches_rest_on_null_then_value_repeated_key_beyond_shipped_depth_limit() {
    let limits = Limits {
        max_depth: 513,
        max_path_bytes: 2048,
        ..Limits::default()
    };
    let mut text = String::from(r#"{"a":null,"a":1,"b":"#);
    for _ in 0..512 {
        text.push_str(r#"{"k":"#);
    }
    text.push('1');
    for _ in 0..512 {
        text.push('}');
    }
    text.push('}');

    for strict in [false, true] {
        let options = RestOptions {
            limits,
            production_shapes: strict,
            ..RestOptions::default()
        };
        let mut imported = Database::new(options.clone(), 1);
        let installed = prepare_import_as("t1", text.clone(), &limits, !strict)
            .and_then(|import| imported.install_import(import, NOW));
        let mut rest = Database::new(options, 1);
        let request = HttpRequest {
            method: "PUT".to_owned(),
            target: "/.json?ns=t1&disableTriggers=true&writeSizeLimit=unlimited".to_owned(),
            headers: vec![("Authorization".to_owned(), "Bearer owner".to_owned())],
            body: text.as_bytes().to_vec(),
        };
        let Handled::Response { response, .. } = rest.handle(&request, NOW) else {
            panic!("expected response");
        };
        assert_eq!(
            installed.is_ok(),
            response.status == 200,
            "strict={strict}: import={installed:?}, rest={}",
            response.status
        );
        assert!(
            installed.is_err() && response.status == 400,
            "strict={strict}: expected both import and REST to refuse depth 513"
        );
    }
}
