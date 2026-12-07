//! The path-length limit of a REST write at every request depth, measured against the official
//! emulator (firebase-database-emulator v4.11.2, loopback, 2026-12-07): for each method, request
//! path and body shape, the longest key it accepts and one byte more
//! (`tests/path-length.official-4.11.2.tsv`; the body column holds the key as `{key}`).
//!
//! The official emulator counts a `PATCH` entry's place without separators: the request path's
//! keys and the entry's keys summed, plus the keys the entry's value adds below it. It also
//! measures the value, separators counted, as if it were written at the request path. The
//! emulator profile answers as it does; the strict profile counts separators everywhere until
//! production has answered (the `strict` column pins its answers).

use fireemu_adapter_database::rest::{Database, Handled, HttpRequest, RestOptions};

const NOW: i64 = 1_700_000_000_000;

/// Rows where the emulator profile answers otherwise than the official emulator: (method, path,
/// shape, key bytes). Each is the official emulator's measure of a value written at the root,
/// which counts one byte more than below it; a `PUT` at the root differs the same way (issue
/// `rtdb-body-key-768-bytes`), and so does a `PATCH` entry whose value it measures at the root.
const KNOWN_DIFFERENCES: &[(&str, &str, &str, usize)] = &[
    ("PUT", "/", "flat", 768),
    ("PUT", "/", "nested", 766),
    ("PATCH", "/", "nested2", 766),
    ("PATCH", "/", "null-nested", 768),
    ("PATCH", "/", "array-nested", 766),
];

struct Row<'a> {
    method: &'a str,
    path: &'a str,
    shape: &'a str,
    key_bytes: usize,
    official: u16,
    strict: u16,
    body: String,
}

fn rows() -> Vec<Row<'static>> {
    include_str!("path-length.official-4.11.2.tsv")
        .lines()
        .skip(1)
        .map(|line| {
            let [method, path, shape, key_bytes, official, strict, body] =
                <[&str; 7]>::try_from(line.split('\t').collect::<Vec<_>>()).unwrap();
            let key_bytes: usize = key_bytes.parse().unwrap();
            Row {
                method,
                path,
                shape,
                key_bytes,
                official: official.parse().unwrap(),
                strict: strict.parse().unwrap(),
                body: body.replace("{key}", &"k".repeat(key_bytes)),
            }
        })
        .collect()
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

fn send(db: &mut Database, method: &str, target: String, owner: bool, body: &str) -> u16 {
    let request = HttpRequest {
        method: method.to_owned(),
        target,
        headers: if owner {
            vec![("Authorization".to_owned(), "Bearer owner".to_owned())]
        } else {
            Vec::new()
        },
        body: body.as_bytes().to_vec(),
    };
    match db.handle(&request, NOW) {
        Handled::Response { response, .. } => response.status,
        Handled::Stream { .. } => panic!("stream"),
    }
}

fn target(row: &Row<'_>) -> String {
    if row.path == "/" {
        "/.json?ns=t1".to_owned()
    } else {
        format!("{}.json?ns=t1", row.path)
    }
}

fn status(strict: bool, row: &Row<'_>) -> u16 {
    send(
        &mut database(strict),
        row.method,
        target(row),
        true,
        &row.body,
    )
}

/// A `PATCH` the emulator profile accepts past the separator count is still judged by the
/// rules: refused where they refuse every write, and refused by a `.validate` below `/u` (for
/// every row that writes a value there).
#[test]
fn the_rules_judge_every_patch_the_emulator_profile_accepts_past_the_separator_count() {
    for (rules, refused) in [
        (r#"{"rules":{".read":true,".write":false}}"#, 401),
        (
            r#"{"rules":{".read":true,".write":true,"u":{"$k":{".validate":false}}}}"#,
            401,
        ),
    ] {
        let mut checked = 0;
        for row in rows() {
            if row.method != "PATCH" || row.official != 200 || row.strict == 200 {
                continue;
            }
            let mut db = database(false);
            assert_eq!(
                send(
                    &mut db,
                    "PUT",
                    "/.settings/rules.json?ns=t1".to_owned(),
                    true,
                    rules
                ),
                200
            );
            let below_u = row.path.starts_with("/u");
            let got = send(&mut db, "PATCH", target(&row), false, &row.body);
            // `.validate` does not judge a delete.
            let deletes = matches!(row.shape, "null-leaf" | "null-nested" | "empty-obj");
            if rules.contains("validate") && (!below_u || deletes) {
                continue;
            }
            assert_eq!(
                got, refused,
                "{rules} {} {} {}",
                row.path, row.shape, row.key_bytes
            );
            checked += 1;
        }
        assert!(checked > 0);
    }
}

#[test]
fn the_table_holds_each_threshold_and_one_byte_past_it() {
    let rows = rows();
    assert_eq!(rows.len(), 152);
    for pair in rows.chunks(2) {
        let [at, past] = pair else { panic!("odd rows") };
        assert_eq!(
            (at.method, at.path, at.shape),
            (past.method, past.path, past.shape)
        );
        assert_eq!(past.key_bytes, at.key_bytes + 1);
        assert_eq!(
            (at.official, past.official),
            (200, 400),
            "{} {} {}",
            at.method,
            at.path,
            at.shape
        );
    }
}

#[test]
fn the_emulator_profile_answers_each_length_as_the_official_emulator_does() {
    let mut differences = Vec::new();
    for row in rows() {
        let got = status(false, &row);
        let key = (row.method, row.path, row.shape, row.key_bytes);
        if KNOWN_DIFFERENCES.contains(&key) {
            assert_ne!(
                got, row.official,
                "{key:?} is listed as a difference but answers alike"
            );
            // Only ever more permissive than the official emulator.
            assert_eq!((got, row.official), (200, 400), "{key:?}");
        } else if got != row.official {
            differences.push((key, got, row.official));
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}

#[test]
fn the_strict_profile_keeps_counting_separators() {
    let mut differences = Vec::new();
    for row in rows() {
        let got = status(true, &row);
        if got != row.strict {
            differences.push((
                row.method,
                row.path,
                row.shape,
                row.key_bytes,
                got,
                row.strict,
            ));
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}

/// The strict column differs from the official emulator only where separators are counted:
/// every `PATCH` row the official emulator accepts past the separator count, and the two root
/// `PUT` rows the emulator profile accepts too.
#[test]
fn the_strict_profile_refuses_more_only_by_counting_separators() {
    for row in rows() {
        if row.strict != row.official {
            let root_put = row.method == "PUT" && row.path == "/";
            assert!(
                (row.method == "PATCH" && (row.official, row.strict) == (200, 400))
                    || (root_put && (row.official, row.strict) == (400, 200)),
                "{} {} {} {}",
                row.method,
                row.path,
                row.shape,
                row.key_bytes
            );
        }
    }
}

mod property {
    use super::{database, send};
    use proptest::prelude::*;

    fn key(bytes: usize) -> String {
        "k".repeat(bytes)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// The emulator profile accepts every `PATCH` length the strict profile accepts: its
        /// two measures are each no longer than the strict profile's count with separators.
        #[test]
        fn the_emulator_profile_accepts_every_patch_length_strict_accepts(
            base in proptest::collection::vec(1usize..6, 0..4),
            entry in proptest::collection::vec(1usize..400, 1..3),
            below in proptest::collection::vec(1usize..400, 0..3),
            leaf in prop_oneof![Just("1"), Just("null"), Just("[1,2]"), Just("{\".sv\":\"timestamp\"}")],
        ) {
            let base_path: Vec<String> = base.iter().map(|&n| "b".repeat(n)).collect();
            let target = if base_path.is_empty() {
                "/.json?ns=t1".to_owned()
            } else {
                format!("/{}.json?ns=t1", base_path.join("/"))
            };
            let mut value = leaf.to_owned();
            for &n in below.iter().rev() {
                value = format!("{{\"{}\":{value}}}", key(n));
            }
            let entry_path: Vec<String> = entry.iter().map(|&n| key(n)).collect();
            let body = format!("{{\"{}\":{value}}}", entry_path.join("/"));
            let strict = send(&mut database(true), "PATCH", target.clone(), true, &body);
            let emulator = send(&mut database(false), "PATCH", target, true, &body);
            prop_assert!(strict != 200 || emulator == 200, "strict {strict} emulator {emulator}");
            prop_assert!(matches!(emulator, 200 | 400));
        }
    }
}
