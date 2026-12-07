//! Which document reads each service's rules may call.
//!
//! Measured on the official emulators (firebase-tools 15.28.2, 2026-12-06):
//! - Storage rules read Firestore only through `firestore.get()` / `firestore.exists()`. The bare
//!   `get()`, `exists()`, `getAfter()` and `existsAfter()` load, and fail the rule when they are
//!   evaluated: `exists(...) == false` denies and `exists(...) || true` allows.
//! - Firestore rules have no `firestore` namespace: `firestore.get()` / `firestore.exists()`
//!   load, and fail the rule with `Null value error.` when evaluated.
//!
//! The Rules reference agrees (Storage rules call Firestore through `firestore.`), and both
//! profiles follow these answers.
//!
//! Production recorded the Storage side on 2026-12-07 (run sr-5198539d, two recordings): the same
//! answers with and without a `rules_version` line, the bare calls fail the rule, and
//! `firestore.get()` of a missing document is `null` (`== null` allows, its negation denies).

use std::collections::BTreeMap;

use fireemu_core_rules::ast::LoneSurrogates;
use fireemu_core_rules::eval::{
    evaluate_request_with, Decision, DocumentAccess, Method, RequestContext, RulesService,
};
use fireemu_core_rules::parse::parse_ruleset;
use fireemu_core_rules::value::RulesValue;

struct Store(BTreeMap<String, RulesValue>);

impl DocumentAccess for Store {
    fn get(&self, segments: &[String]) -> Option<RulesValue> {
        self.0.get(&segments.join("/")).cloned()
    }

    /// After the write, `alice` is off and `bob` exists.
    fn get_after(&self, segments: &[String]) -> Option<Option<RulesValue>> {
        let flag = |on: bool| {
            RulesValue::Map(BTreeMap::from([(
                "data".to_owned(),
                RulesValue::Map(BTreeMap::from([("on".to_owned(), RulesValue::Bool(on))])),
            )]))
        };
        Some(match segments.join("/").as_str() {
            "databases/(default)/documents/admins/alice"
            | "databases/(default)/documents/admins/bob" => Some(flag(false)),
            _ => None,
        })
    }
}

fn store() -> Store {
    Store(BTreeMap::from([(
        "databases/(default)/documents/admins/alice".to_owned(),
        RulesValue::Map(BTreeMap::from([(
            "data".to_owned(),
            RulesValue::Map(BTreeMap::from([("on".to_owned(), RulesValue::Bool(true))])),
        )])),
    )]))
}

fn allowed(service: RulesService, condition: &str, mode: LoneSurrogates) -> bool {
    let (source, path) = match service {
        RulesService::Firestore => (
            format!("rules_version = '2';\nservice cloud.firestore {{ match /databases/{{d}}/documents {{ match /notes/{{id}} {{ allow get: if {condition}; }} }} }}"),
            "/databases/(default)/documents/notes/n1",
        ),
        RulesService::Storage => (
            format!("rules_version = '2';\nservice firebase.storage {{ match /b/{{bucket}}/o {{ match /{{p=**}} {{ allow read: if {condition}; }} }} }}"),
            "/b/demo/o/x.txt",
        ),
    };
    let ruleset = parse_ruleset(&source)
        .unwrap_or_else(|e| panic!("{condition}: {e:?}"))
        .with_lone_surrogates(mode);
    let request = RequestContext {
        service,
        method: Method::Get,
        path: path.to_owned(),
        auth: None,
        resource: None,
        request_resource: None,
        time_unix_nanos: 0,
        abstract_path: false,
        request_query: None,
    };
    matches!(
        evaluate_request_with(&ruleset, &request, Some(&store())).decision,
        Decision::Allow
    )
}

const PRESENT: &str = "/databases/(default)/documents/admins/alice";
const MISSING: &str = "/databases/(default)/documents/admins/bob";

/// service, condition, allowed (both profiles).
type Row = (RulesService, String, bool);

fn rows() -> Vec<Row> {
    use RulesService::{Firestore, Storage};
    let mut rows = Vec::new();
    for call in ["get", "exists", "getAfter", "existsAfter"] {
        for path in [PRESENT, MISSING] {
            // A bare document call is an error in Storage rules, whatever it would answer.
            rows.push((Storage, format!("{call}({path}) != null"), false));
            rows.push((Storage, format!("!({call}({path}) != null)"), false));
            rows.push((Storage, format!("{call}({path}) != null || true"), true));
            // Firestore rules keep them.
            rows.push((Firestore, format!("{call}({path}) != null || true"), true));
        }
    }
    rows.extend([
        (Firestore, format!("exists({PRESENT})"), true),
        (Firestore, format!("!exists({MISSING})"), true),
        (Firestore, format!("get({PRESENT}).data.on"), true),
        (
            Firestore,
            format!("getAfter({PRESENT}).data.on == false"),
            true,
        ),
        (Firestore, format!("existsAfter({MISSING})"), true),
        (Firestore, format!("!existsAfter({MISSING})"), false),
        // Storage rules read Firestore through the namespace.
        (Storage, format!("firestore.exists({PRESENT})"), true),
        (Storage, format!("!firestore.exists({MISSING})"), true),
        (Storage, format!("firestore.get({PRESENT}).data.on"), true),
        // A missing document is null there too; reading a member of it fails the rule.
        (Storage, format!("firestore.get({MISSING}) == null"), true),
        (
            Storage,
            format!("!(firestore.get({MISSING}) == null)"),
            false,
        ),
        (
            Storage,
            format!("firestore.get({MISSING}) == null || true"),
            true,
        ),
        (Storage, format!("firestore.get({MISSING}).data.on"), false),
        (
            Storage,
            format!("!(firestore.get({MISSING}).data.on)"),
            false,
        ),
        (
            Storage,
            format!("firestore.get({MISSING}).data.on || true"),
            true,
        ),
        // Firestore rules have no such namespace.
        (Firestore, format!("firestore.exists({PRESENT})"), false),
        (Firestore, format!("!firestore.exists({MISSING})"), false),
        (
            Firestore,
            format!("firestore.exists({MISSING}) == false"),
            false,
        ),
        (
            Firestore,
            format!("firestore.get({PRESENT}).data.on"),
            false,
        ),
        (
            Firestore,
            format!("firestore.get({MISSING}) == null"),
            false,
        ),
        (
            Firestore,
            format!("firestore.exists({PRESENT}) || true"),
            true,
        ),
        (
            Firestore,
            format!("firestore.get({MISSING}) == null || true"),
            true,
        ),
    ]);
    rows
}

#[test]
fn each_service_reads_documents_only_as_the_official_emulator_allows() {
    for (service, condition, expected) in rows() {
        for mode in [LoneSurrogates::Production, LoneSurrogates::Official] {
            assert_eq!(
                allowed(service, &condition, mode),
                expected,
                "{service:?} {mode:?} {condition}"
            );
        }
    }
}

/// A user function named like a document call is still the user's function.
#[test]
fn a_user_function_named_exists_is_called_in_storage_rules() {
    let source = "rules_version = '2';\nservice firebase.storage { function exists(p) { return true; } match /b/{bucket}/o { match /{p=**} { allow read: if exists(/databases/(default)/documents/x/y); } } }";
    let ruleset = parse_ruleset(source).unwrap();
    let request = RequestContext {
        service: RulesService::Storage,
        method: Method::Get,
        path: "/b/demo/o/x.txt".to_owned(),
        auth: None,
        resource: None,
        request_resource: None,
        time_unix_nanos: 0,
        abstract_path: false,
        request_query: None,
    };
    assert!(matches!(
        evaluate_request_with(&ruleset, &request, Some(&store())).decision,
        Decision::Allow
    ));
}
