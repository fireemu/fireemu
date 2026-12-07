//! The `timestamp` / `duration` / `latlng` / `math` / `hashing` namespaces, `map.diff()`,
//! `getAfter()` and the `firestore` namespace, and the set-valued proof values (`in`,
//! `!=`, `not-in` constraints).

use std::collections::BTreeMap;

use fireemu_core_rules::eval::{
    evaluate_request, evaluate_request_traced, evaluate_request_with, Decision, DenyReason,
    DocumentAccess, Method, RequestContext, RulesService,
};
use fireemu_core_rules::parse::parse_ruleset;
use fireemu_core_rules::value::{AuthContext, RulesValue};

const DOC: &str = "/databases/(default)/documents/notes/n1";
// 2026-08-30T01:02:03.5Z
const NOW_NANOS: i128 = 1_788_051_723_i128 * 1_000_000_000 + 500_000_000;

fn ctx(data: &[(&str, RulesValue)]) -> RequestContext {
    let mut resource = BTreeMap::new();
    resource.insert(
        "data".to_owned(),
        RulesValue::Map(
            data.iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
        ),
    );
    resource.insert("id".to_owned(), RulesValue::String("n1".into()));
    RequestContext {
        service: RulesService::Firestore,
        method: Method::Update,
        path: DOC.to_owned(),
        auth: None,
        resource: Some(RulesValue::Map(resource.clone())),
        request_resource: Some(RulesValue::Map(resource)),
        time_unix_nanos: NOW_NANOS,
        abstract_path: false,
        request_query: None,
    }
}

fn rules(cond: &str) -> String {
    format!(
        "rules_version = '2';\nservice cloud.firestore {{ match /databases/{{database}}/documents {{ match /notes/{{id}} {{ allow write: if {cond}; }} }} }}"
    )
}

fn decide(cond: &str, ctx: &RequestContext) -> Decision {
    evaluate_request(&parse_ruleset(&rules(cond)).unwrap(), ctx).decision
}

fn holds(cond: &str) -> bool {
    matches!(decide(cond, &ctx(&[])), Decision::Allow)
}

#[test]
fn timestamp_namespace_and_methods() {
    for cond in [
        "request.time.year() == 2026",
        "request.time.month() == 8",
        "request.time.day() == 30",
        "request.time.hours() == 1",
        "request.time.minutes() == 2",
        "request.time.seconds() == 1788051723",
        "request.time.nanos() == 500000000",
        "request.time.dayOfWeek() == 7",
        "request.time.dayOfYear() == 242",
        "request.time.toMillis() == 1788051723500",
        "request.time.date() == timestamp.date(2026, 8, 30)",
        "request.time.time() == duration.time(1, 2, 3, 500000000)",
        "timestamp.value(1788051723500) == request.time",
        "timestamp.date(1970, 1, 1).toMillis() == 0",
        "timestamp.date(2000, 2, 29).dayOfYear() == 60",
        "request.time - duration.value(1, 'd') < request.time",
        "request.time + duration.value(2, 'h') > request.time",
        "(request.time - timestamp.date(2026, 8, 30)) == duration.time(1, 2, 3, 500000000)",
        "request.time - timestamp.date(2026, 8, 29) > duration.value(1, 'd')",
        "duration.value(1, 'w') == duration.value(7, 'd')",
        "duration.value(90, 'm') == duration.value(1, 'h') + duration.value(30, 'm')",
        "duration.value(1500, 'ms').seconds() == 1",
        "duration.value(1500, 'ms').nanos() == 500000000",
        "duration.abs(duration.value(-3, 's')) == duration.value(3, 's')",
        "duration.value(-3, 's') < duration.value(0, 'ns')",
        "request.time is timestamp",
        "duration.value(1, 's') is duration",
        "!(duration.value(1, 's') is timestamp)",
    ] {
        assert!(holds(cond), "{cond}");
    }
    for cond in [
        "timestamp.date(2023, 2, 29) == request.time",
        "duration.value(1, 'fortnight') == duration.value(1, 'd')",
        "request.time.year() == 2025",
    ] {
        assert!(!holds(cond), "{cond}");
    }
}

#[test]
fn latlng_math_and_hashing_namespaces() {
    for cond in [
        "latlng.value(35.6812, 139.7671).latitude() == 35.6812",
        "latlng.value(35.6812, 139.7671).longitude() == 139.7671",
        // Tokyo Station to Shin-Osaka: about 400 km.
        "latlng.value(35.6812, 139.7671).distance(latlng.value(34.7334, 135.5002)) > 395000.0",
        "latlng.value(35.6812, 139.7671).distance(latlng.value(34.7334, 135.5002)) < 405000.0",
        "latlng.value(0, 0).distance(latlng.value(0, 0)) == 0.0",
        "latlng.value(1, 2) is latlng",
        "math.abs(-3) == 3",
        "math.abs(-2.5) == 2.5",
        "math.ceil(1.2) == 2.0",
        "math.floor(1.8) == 1.0",
        "math.round(2.5) == 3",
        "math.round(-1.5) == -1",
        "math.sqrt(16.0) == 4.0",
        "math.pow(2.0, 10.0) == 1024.0",
        "math.isNaN(0.0 / 0.0)",
        "!math.isNaN(1.0)",
        "hashing.md5('abc').toHexString() == '900150983CD24FB0D6963F7D28E17F72'",
        "hashing.sha256('abc').toHexString() == 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'",
        "hashing.crc32('123456789').toHexString() == '2639F4CB'",
        "hashing.crc32c('123456789').toHexString() == '839206E3'",
        "hashing.sha256('abc') == hashing.sha256('abc'.toUtf8())",
        "hashing.sha256('abc').size() == 32",
        "hashing.md5('foobar'.toUtf8()).toBase64() == 'OFj2IjCsPJFfMAxmQxLGPw=='",
        "'foobar'.toUtf8().toBase64() == 'Zm9vYmFy'",
        "'foobar'.toUtf8() is bytes",
    ] {
        assert!(holds(cond), "{cond}");
    }
    assert!(!holds("latlng.value(91, 0).latitude() == 91.0"));
    // `math.isInfinite` is not a function name the official Firestore runtime knows; the
    // differential matrix recorded it as an error, so fireemu refuses it too.
    assert!(!holds("math.isInfinite(1.0)"));
    // `distance()` answers metres.
    assert!(holds(
        "latlng.value(0.0, 0.0).distance(latlng.value(1.0, 0.0)) > 111000.0"
    ));
    assert!(holds(
        "latlng.value(0.0, 0.0).distance(latlng.value(1.0, 0.0)) < 112000.0"
    ));
    assert!(!holds("math.abs('x') == 1"));
}

#[test]
fn map_diff_reports_added_removed_changed_and_unchanged_keys() {
    let c = ctx(&[]);
    let mut before = BTreeMap::new();
    before.insert(
        "data".to_owned(),
        RulesValue::Map(BTreeMap::from([
            ("title".to_owned(), RulesValue::String("old".into())),
            ("owner".to_owned(), RulesValue::String("u1".into())),
            ("gone".to_owned(), RulesValue::Int(1)),
        ])),
    );
    let mut after = BTreeMap::new();
    after.insert(
        "data".to_owned(),
        RulesValue::Map(BTreeMap::from([
            ("title".to_owned(), RulesValue::String("new".into())),
            ("owner".to_owned(), RulesValue::String("u1".into())),
            ("added".to_owned(), RulesValue::Bool(true)),
        ])),
    );
    let c = RequestContext {
        resource: Some(RulesValue::Map(before)),
        request_resource: Some(RulesValue::Map(after)),
        ..c
    };
    let diff = "request.resource.data.diff(resource.data)";
    for cond in [
        format!("{diff}.addedKeys().hasOnly(['added'])"),
        format!("{diff}.removedKeys() == ['gone'].toSet()"),
        format!("{diff}.changedKeys().hasAll(['title']) && {diff}.changedKeys().size() == 1"),
        format!("{diff}.unchangedKeys() == ['owner'].toSet()"),
        // Every one of these key collections is a `set`, never a list.
        format!("!({diff}.removedKeys() == ['gone'])"),
        format!("{diff}.affectedKeys().hasOnly(['added', 'gone', 'title'])"),
        format!("!{diff}.affectedKeys().hasAny(['owner'])"),
        format!("'title' in {diff}.affectedKeys()"),
    ] {
        assert!(matches!(decide(&cond, &c), Decision::Allow), "{cond}");
    }
    assert!(!matches!(
        decide(&format!("{diff}.affectedKeys().hasOnly(['title'])"), &c),
        Decision::Allow
    ));
}

proptest::proptest! {
    #[test]
    fn ordered_map_diff_classes_match_independent_key_lookups(
        after in proptest::collection::btree_map(0u8..32, 0i64..8, 0..22),
        before in proptest::collection::btree_map(0u8..32, 0i64..8, 0..22),
    ) {
        let key = |key: &u8| format!("k{key}");
        let document = |fields: &BTreeMap<u8, i64>| {
            RulesValue::Map(BTreeMap::from([(
                "data".to_owned(),
                RulesValue::Map(fields.iter().map(|(k, n)| (key(k), RulesValue::Int(*n))).collect()),
            )]))
        };
        let c = RequestContext {
            resource: Some(document(&before)),
            request_resource: Some(document(&after)),
            ..ctx(&[])
        };
        let list = |keys: Vec<&u8>| {
            keys.into_iter().map(|k| format!("'{}'", key(k))).collect::<Vec<_>>().join(",")
        };
        let added = list(after.keys().filter(|k| !before.contains_key(k)).collect());
        let removed = list(before.keys().filter(|k| !after.contains_key(k)).collect());
        let changed = list(after.iter().filter(|(k, value)| {
            before.get(k).is_some_and(|old| old != *value)
        }).map(|(k, _)| k).collect());
        let unchanged = list(after.iter().filter(|(k, value)| {
            before.get(k).is_some_and(|old| old == *value)
        }).map(|(k, _)| k).collect());
        let diff = "request.resource.data.diff(resource.data)";
        for (method, expected) in [("added", added), ("removed", removed), ("changed", changed), ("unchanged", unchanged)] {
            let condition = format!("{diff}.{method}Keys() == [{expected}].toSet()");
            proptest::prop_assert_eq!(decide(&condition, &c), Decision::Allow, "{}", condition);
        }
    }
}

#[test]
fn list_keys_walk_only_reached_steps_and_keep_the_default_eager() {
    for expression in [
        "{'a': {'b': 2}}.get(['a', 'b'], 9) == 2",
        "{'a': {'b': 2}}.get(['a', 'missing', 7], 9) == 9",
        "{'a': 1}.get(['a', 'missing', 7], 9) == 9",
        "{'a': 1}.get([], 9) == {'a': 1}",
    ] {
        assert!(holds(expression), "{expression}");
    }
    for expression in [
        "{'a': {'b': 2}}.get(['a', 7], 9) == 9",
        "{'a': 1}.get(['a', 7], 9) == 9",
        "{'a': {'b': 2}}.get(['a', 'b'], resource.missing) == 2",
    ] {
        assert!(!holds(expression), "{expression}");
    }
}

#[test]
fn exists_reuses_each_document_state_without_spending_a_second_path_slot() {
    use std::cell::Cell;

    #[derive(Default)]
    struct CountingAccess {
        current: Cell<usize>,
        after: Cell<usize>,
        validated: Cell<usize>,
    }

    impl DocumentAccess for CountingAccess {
        fn get(&self, _: &[String]) -> Option<RulesValue> {
            self.current.set(self.current.get() + 1);
            Some(doc(&[("version", RulesValue::Int(42))]))
        }

        fn get_after(&self, _: &[String]) -> Option<Option<RulesValue>> {
            self.after.set(self.after.get() + 1);
            Some(None)
        }

        fn is_document_path(&self, _: &[String]) -> bool {
            self.validated.set(self.validated.get() + 1);
            true
        }
    }

    let conditions = (0..10)
        .map(|i| {
            let path = format!("/databases/$(database)/documents/cache/p{i}");
            format!(
                "exists({path}) && get({path}).data.version == 42 && !existsAfter({path}) && getAfter({path}) == null"
            )
        })
        .collect::<Vec<_>>()
        .join(" && ");
    let decide = |conditions: &str, access: &CountingAccess| {
        evaluate_request_with(
            &parse_ruleset(&rules(conditions)).unwrap(),
            &ctx(&[]),
            Some(access),
        )
        .decision
    };

    let access = CountingAccess::default();
    assert_eq!(decide(&conditions, &access), Decision::Allow);
    assert_eq!(
        (
            access.current.get(),
            access.after.get(),
            access.validated.get()
        ),
        (10, 10, 20)
    );

    let access = CountingAccess::default();
    let overflow = format!("{conditions} && exists(/databases/$(database)/documents/cache/extra)");
    assert_eq!(
        decide(&overflow, &access),
        Decision::Deny(DenyReason::BudgetExceeded {
            limit_id: "RULES-DOC-ACCESS-SINGLE",
            current: 11,
            maximum: 10,
        })
    );
    assert_eq!(
        (
            access.current.get(),
            access.after.get(),
            access.validated.get()
        ),
        (10, 10, 21)
    );
}

struct Access {
    before: BTreeMap<String, RulesValue>,
    after: Option<BTreeMap<String, RulesValue>>,
}

fn doc(fields: &[(&str, RulesValue)]) -> RulesValue {
    let mut m = BTreeMap::new();
    m.insert(
        "data".to_owned(),
        RulesValue::Map(
            fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
        ),
    );
    RulesValue::Map(m)
}

impl DocumentAccess for Access {
    fn get(&self, segments: &[String]) -> Option<RulesValue> {
        self.before.get(&segments.join("/")).cloned()
    }
    fn get_after(&self, segments: &[String]) -> Option<Option<RulesValue>> {
        self.after
            .as_ref()
            .map(|after| after.get(&segments.join("/")).cloned())
    }
}

/// Storage rules refuse `getAfter()`/`existsAfter()`, and `firestore.get()` of a missing
/// document is null there as in Firestore rules (production, 2026-12-07): `== null` allows and
/// reading a member of it fails the rule.
#[test]
fn storage_rules_refuse_after_reads_and_read_a_missing_document_as_null() {
    let access = Access {
        before: BTreeMap::from([(
            "databases/(default)/documents/c/present".to_owned(),
            doc(&[("n", RulesValue::Int(1))]),
        )]),
        after: None,
    };
    let decide = |cond: &str| {
        let source = format!(
            "rules_version = '2';\nservice firebase.storage {{\n  match /b/{{bucket}}/o {{\n    match /{{file=**}} {{ allow read: if {cond}; }}\n  }}\n}}"
        );
        let request = RequestContext {
            service: RulesService::Storage,
            method: Method::Get,
            path: "/b/demo/o/f".to_owned(),
            auth: None,
            resource: None,
            request_resource: None,
            time_unix_nanos: 0,
            abstract_path: false,
            request_query: None,
        };
        evaluate_request_with(&parse_ruleset(&source).unwrap(), &request, Some(&access)).decision
    };
    let present = "/databases/(default)/documents/c/present";
    let missing = "/databases/(default)/documents/c/missing";
    assert!(matches!(
        decide(&format!("firestore.get({present}).data.n == 1")),
        Decision::Allow
    ));
    for cond in [
        format!("getAfter({present}) != null"),
        format!("existsAfter({present})"),
        format!("firestore.get({missing}) != null"),
        format!("firestore.get({missing}).data.n == 1"),
        format!("firestore.get({missing}).data.n != 1"),
    ] {
        assert!(!matches!(decide(&cond), Decision::Allow), "{cond}");
    }
    assert!(matches!(
        decide(&format!("firestore.get({missing}) == null")),
        Decision::Allow
    ));
}

#[test]
fn get_after_reads_the_state_after_the_write_and_fails_closed_elsewhere() {
    let n1 = "databases/(default)/documents/notes/n1";
    let counter = "databases/(default)/documents/counters/c";
    let access = Access {
        before: BTreeMap::from([
            (n1.to_owned(), doc(&[("v", RulesValue::Int(1))])),
            (counter.to_owned(), doc(&[("n", RulesValue::Int(1))])),
        ]),
        after: Some(BTreeMap::from([
            (n1.to_owned(), doc(&[("v", RulesValue::Int(2))])),
            (counter.to_owned(), doc(&[("n", RulesValue::Int(2))])),
        ])),
    };
    let c = ctx(&[]);
    let eval = |cond: &str, access: &Access| {
        evaluate_request_with(&parse_ruleset(&rules(cond)).unwrap(), &c, Some(access)).decision
    };
    let counter_path = "/databases/$(database)/documents/counters/c";
    for cond in [
        format!("getAfter({counter_path}).data.n == get({counter_path}).data.n + 1"),
        format!("getAfter({counter_path}).data.n == 2 && get({counter_path}).data.n == 1"),
        format!("exists({counter_path}) && !exists(/databases/$(database)/documents/counters/x)"),
    ] {
        assert!(matches!(eval(&cond, &access), Decision::Allow), "{cond}");
    }
    // Firestore rules have no `firestore` namespace: the official emulator fails the call
    // (`Null value error.`, 2026-12-06), so only Storage rules read documents through it.
    for cond in [
        format!("firestore.get({counter_path}).data.n == 1"),
        format!("firestore.exists({counter_path})"),
    ] {
        assert!(!matches!(eval(&cond, &access), Decision::Allow), "{cond}");
    }
    // A missing document after the write.
    let deleted = Access {
        after: Some(BTreeMap::new()),
        ..Access {
            before: access.before.clone(),
            after: None,
        }
    };
    assert!(matches!(
        eval(&format!("!exists(/databases/$(database)/documents/nothing) && getAfter({counter_path}).data.n == 2"), &deleted),
        Decision::Deny(DenyReason::NoMatchingAllow)
    ));
    // In a read there is no write to apply: getAfter() and existsAfter() read the current
    // state, as production answers (FS-RULES, 2026-09-24).
    let read_only = Access {
        before: access.before.clone(),
        after: None,
    };
    for cond in [
        format!("getAfter({counter_path}).data.n == 1"),
        format!("existsAfter({counter_path})"),
        "!existsAfter(/databases/$(database)/documents/counters/x)".to_owned(),
    ] {
        assert!(matches!(eval(&cond, &read_only), Decision::Allow), "{cond}");
    }
    // Budget: get and getAfter of one path are one access (production allows ten distinct
    // documents read with both); an eleventh distinct document exceeds the budget.
    let mut terms: Vec<String> = (0..5)
        .map(|i| {
            format!(
                "get(/databases/$(database)/documents/d/{i}) != null && getAfter(/databases/$(database)/documents/d/{i}) != null"
            )
        })
        .collect();
    terms.push("!exists(/databases/$(database)/documents/d/extra)".to_owned());
    let many = terms.join(" && ");
    let docs: BTreeMap<String, RulesValue> = (0..5)
        .map(|i| {
            (
                format!("databases/(default)/documents/d/{i}"),
                doc(&[("x", RulesValue::Int(i))]),
            )
        })
        .collect();
    let full = Access {
        before: docs.clone(),
        after: Some(docs),
    };
    assert!(matches!(eval(&many, &full), Decision::Allow));
    let eleven = format!(
        "{many} && !exists(/databases/$(database)/documents/d/a) && !exists(/databases/$(database)/documents/d/b) && !exists(/databases/$(database)/documents/d/c) && !exists(/databases/$(database)/documents/d/e) && !exists(/databases/$(database)/documents/d/f)"
    );
    assert!(matches!(
        eval(&eleven, &full),
        Decision::Deny(DenyReason::BudgetExceeded {
            limit_id: "RULES-DOC-ACCESS-SINGLE",
            current: 11,
            maximum: 10
        })
    ));
}

#[test]
fn get_of_a_missing_document_is_null() {
    let access = Access {
        before: BTreeMap::new(),
        after: Some(BTreeMap::new()),
    };
    let c = ctx(&[]);
    let eval = |cond: &str| {
        evaluate_request_with(&parse_ruleset(&rules(cond)).unwrap(), &c, Some(&access)).decision
    };
    let missing = "/databases/$(database)/documents/nothing/here";
    for cond in [
        format!("get({missing}) == null"),
        format!("getAfter({missing}) == null"),
        format!("!exists({missing}) && !existsAfter({missing})"),
    ] {
        assert!(matches!(eval(&cond), Decision::Allow), "{cond}");
    }
    // Reading a member of it is still an error, which makes that allow false.
    assert!(matches!(
        eval(&format!("get({missing}).data.n == 1")),
        Decision::Deny(DenyReason::NoMatchingAllow)
    ));
}

#[test]
fn set_valued_fields_prove_equality_membership_and_types() {
    let one_of = |members: &[RulesValue]| ctx(&[("status", RulesValue::OneOf(members.to_vec()))]);
    let not_one_of =
        |members: &[RulesValue]| ctx(&[("status", RulesValue::NotOneOf(members.to_vec()))]);
    let s = |v: &str| RulesValue::String(v.into());
    let allow = |cond: &str, c: &RequestContext| matches!(decide(cond, c), Decision::Allow);
    // `status in ['a', 'b']`
    let c = one_of(&[s("a"), s("b")]);
    assert!(allow("resource.data.status in ['a', 'b', 'c']", &c));
    assert!(allow("resource.data.status != 'z'", &c));
    assert!(allow("resource.data.status is string", &c));
    assert!(allow("!(resource.data.status == 'z')", &c));
    assert!(!allow("resource.data.status == 'a'", &c)); // undetermined: a or b
    assert!(!allow("resource.data.status in ['a']", &c));
    assert!(allow("resource.data.status == 'a'", &one_of(&[s("a")])));
    assert!(!allow(
        "resource.data.status is string",
        &one_of(&[s("a"), RulesValue::Int(1)])
    ));
    assert!(allow(
        "resource.data.status < 10",
        &one_of(&[RulesValue::Int(1), RulesValue::Int(2)])
    ));
    assert!(!allow(
        "resource.data.status < 2",
        &one_of(&[RulesValue::Int(1), RulesValue::Int(2)])
    ));
    // `status != 'deleted'` / `status not-in ['deleted', 'hidden']`
    let c = not_one_of(&[s("deleted"), s("hidden")]);
    assert!(allow("resource.data.status != 'deleted'", &c));
    assert!(allow("!(resource.data.status == 'hidden')", &c));
    assert!(allow(
        "!(resource.data.status in ['deleted', 'hidden'])",
        &c
    ));
    assert!(!allow("resource.data.status != 'other'", &c));
    assert!(!allow("resource.data.status == 'public'", &c));
    assert!(!allow("resource.data.status is string", &c));
    assert!(!allow("resource.data.status in ['public', 'deleted']", &c));
}

#[test]
fn array_contains_any_proves_only_what_every_candidate_satisfies() {
    let s = |v: &str| RulesValue::String(v.into());
    let field =
        |members: &[RulesValue]| ctx(&[("tags", RulesValue::PartialListAny(members.to_vec()))]);
    let allow = |cond: &str, c: &RequestContext| matches!(decide(cond, c), Decision::Allow);
    // The array holds a or b (not necessarily both).
    let c = field(&[s("a"), s("b")]);
    assert!(allow("resource.data.tags.hasAny(['a', 'b'])", &c));
    assert!(allow("resource.data.tags.hasAny(['a', 'b', 'c'])", &c));
    assert!(allow("resource.data.tags is list", &c));
    assert!(
        !allow("resource.data.tags.hasAny(['a'])", &c),
        "may hold only b"
    );
    assert!(!allow("resource.data.tags.hasAll(['a', 'b'])", &c));
    assert!(!allow("'a' in resource.data.tags", &c));
    assert!(!allow("resource.data.tags.size() == 2", &c));
    // A single candidate is certain.
    let one = field(&[s("a")]);
    assert!(allow("'a' in resource.data.tags", &one));
    assert!(allow("resource.data.tags.hasAny(['a'])", &one));
}

#[test]
fn exists_after_reads_presence_in_the_state_after_the_write() {
    let kept = "databases/(default)/documents/pairs/kept";
    let removed = "databases/(default)/documents/pairs/removed";
    let added = "databases/(default)/documents/pairs/added";
    let access = Access {
        before: BTreeMap::from([
            (kept.to_owned(), doc(&[("v", RulesValue::Int(1))])),
            (removed.to_owned(), doc(&[("v", RulesValue::Int(1))])),
        ]),
        after: Some(BTreeMap::from([
            (kept.to_owned(), doc(&[("v", RulesValue::Int(1))])),
            (added.to_owned(), doc(&[("v", RulesValue::Int(1))])),
        ])),
    };
    let c = ctx(&[]);
    let eval = |cond: &str, access: &Access| {
        evaluate_request_with(&parse_ruleset(&rules(cond)).unwrap(), &c, Some(access)).decision
    };
    let p = |id: &str| format!("/databases/$(database)/documents/pairs/{id}");
    for cond in [
        format!("existsAfter({})", p("kept")),
        format!("existsAfter({}) && !exists({})", p("added"), p("added")),
        format!("!existsAfter({}) && exists({})", p("removed"), p("removed")),
        format!("!existsAfter({})", p("never")),
    ] {
        assert!(matches!(eval(&cond, &access), Decision::Allow), "{cond}");
    }
    // existsAfter and getAfter of one path are one post-state access: ten paths, both calls
    // on each, stay within the single-request budget of ten.
    let ten: BTreeMap<String, RulesValue> = (0..10)
        .map(|i| {
            (
                format!("databases/(default)/documents/pairs/m{i}"),
                doc(&[("v", RulesValue::Int(1))]),
            )
        })
        .collect();
    let full = Access {
        before: BTreeMap::new(),
        after: Some(ten),
    };
    let both: Vec<String> = (0..10)
        .map(|i| {
            format!(
                "existsAfter({0}) && getAfter({0}).data.v == 1",
                p(&format!("m{i}"))
            )
        })
        .collect();
    assert!(matches!(eval(&both.join(" && "), &full), Decision::Allow));
}

/// Allow statements are alternatives: one that holds allows the request whatever another one
/// raises (a document-access budget, an invalid regex), in either order, as production and the
/// official emulator answer (FS-RULES 2026-09-24).
#[test]
fn an_allow_that_holds_wins_over_errors_in_the_others() {
    let eleven = (0..11)
        .map(|i| format!("exists(/databases/$(database)/documents/m/{i})"))
        .collect::<Vec<_>>()
        .join(" || ");
    let access = Access {
        before: BTreeMap::new(),
        after: None,
    };
    let c = ctx(&[("p", RulesValue::String("(".into()))]);
    let decide_allows = |allows: &[&str]| {
        let statements = allows.iter().fold(String::new(), |mut out, condition| {
            out.push_str("allow write: if ");
            out.push_str(condition);
            out.push_str("; ");
            out
        });
        let source = format!(
            "rules_version = '2';\nservice cloud.firestore {{ match /databases/{{database}}/documents {{ match /notes/{{id}} {{ {statements}}} }} }}"
        );
        evaluate_request_with(&parse_ruleset(&source).unwrap(), &c, Some(&access)).decision
    };
    for allows in [
        ["true", eleven.as_str()],
        [eleven.as_str(), "true"],
        ["'a'.matches(resource.data.p)", "true"],
        ["true", "'a'.matches(resource.data.p)"],
    ] {
        assert!(
            matches!(decide_allows(&allows), Decision::Allow),
            "{allows:?}"
        );
    }
    // With no allow holding, the error still denies.
    assert!(matches!(
        decide_allows(&[eleven.as_str(), "false"]),
        Decision::Deny(_)
    ));
}

/// A pair of parentheses is one more expression evaluated: a balanced conjunction of 334
/// leaves (334 leaves, 333 operators, 332 parenthesised subtrees) fits the budget of 1,000,
/// one of 335 leaves does not (FS-RULES 2026-09-24 and the official emulator).
#[test]
fn parentheses_count_toward_the_expression_budget() {
    fn balanced(n: usize) -> String {
        if n == 1 {
            "true".to_owned()
        } else {
            format!("({} && {})", balanced(n / 2), balanced(n - n / 2))
        }
    }
    assert!(holds(&balanced(334)));
    assert!(matches!(
        decide(&balanced(335), &ctx(&[])),
        Decision::Deny(DenyReason::BudgetExceeded {
            limit_id: "RULES-EXPRESSIONS-PER-REQUEST",
            ..
        })
    ));
}

fn exact_budget_pad(cost: usize) -> String {
    match cost {
        0 => unreachable!("pad cost must be >= 1"),
        1 => "true".to_owned(),
        2 => "(true)".to_owned(),
        3 => "true && true".to_owned(),
        n => {
            // `(left && right)` costs 1 (parens) + 1 (`&&`) + cost(left) + cost(right).
            let rem = n - 2;
            let left = rem / 2;
            let right = rem - left;
            format!(
                "({} && {})",
                exact_budget_pad(left),
                exact_budget_pad(right)
            )
        }
    }
}

fn parens_member_chain(root: &str, mid: &str, leaf: &str, placement: &str) -> (String, usize) {
    match placement {
        "none" => (format!("{root}.{mid}.{leaf}"), 0),
        "root" => (format!("(({root})).{mid}.{leaf}"), 2),
        "middle" => (format!("({root}.{mid}).{leaf}"), 1),
        "outer" => (format!("(({root}.{mid}.{leaf}))"), 2),
        "all" => (format!("(((({root})).{mid}).{leaf})"), 4),
        other => panic!("unexpected placement: {other}"),
    }
}

#[test]
fn scalar_projection_parentheses_count_toward_budget_pict() {
    let mut context = ctx(&[
        ("flag", RulesValue::Bool(true)),
        ("meta", RulesValue::Map(BTreeMap::new())),
    ]);
    context.auth = Some(AuthContext {
        uid: "u1".to_owned(),
        token: BTreeMap::new(),
    });

    // Generated by PICT from docs.local/pict/mf1-rules-parens-budget.pict
    // with mandatory seeds docs.local/pict/mf1-rules-parens-budget.seed.tsv.
    let cases = [
        ("request", "none", "scalar", "well_below"),
        ("request", "root", "scalar", "exact_limit"),
        ("request", "root", "scalar", "over_by_one"),
        ("request", "middle", "scalar", "exact_limit"),
        ("request", "middle", "scalar", "over_by_one"),
        ("request", "outer", "scalar", "exact_limit"),
        ("request", "outer", "scalar", "over_by_one"),
        ("request", "all", "scalar", "exact_limit"),
        ("request", "all", "scalar", "over_by_one"),
        ("resource", "all", "scalar", "exact_limit"),
        ("resource", "all", "scalar", "over_by_one"),
        ("request", "all", "map", "exact_limit"),
        ("request", "all", "map", "over_by_one"),
        ("resource", "root", "map", "well_below"),
        ("request", "all", "scalar", "well_below"),
        ("resource", "none", "map", "exact_limit"),
        ("resource", "none", "map", "over_by_one"),
        ("resource", "middle", "map", "well_below"),
        ("resource", "outer", "map", "well_below"),
    ];

    for (root, placement, target_kind, budget_relation) in cases {
        let (mid, leaf) = match (root, target_kind) {
            ("request", "scalar") => ("auth", "uid"),
            ("request", "map") => ("auth", "token"),
            ("resource", "scalar") => ("data", "flag"),
            ("resource", "map") => ("data", "meta"),
            _ => unreachable!(),
        };
        let (chain, parens_cost) = parens_member_chain(root, mid, leaf, placement);
        // `pad && (null != chain)`:
        // pad (k) + `&&` (1) + outer parens (1) + `!=` (1) + `null` (1) + chain (3 + parens_cost).
        // Putting `chain` on the RHS ensures `over_by_one` hits the budget inside the chain itself.
        let fixed_cost = 7 + parens_cost;
        let pad_cost = match budget_relation {
            "well_below" => 1,
            "exact_limit" => 1_000 - fixed_cost,
            "over_by_one" => 1_001 - fixed_cost,
            other => panic!("unexpected budget_relation: {other}"),
        };
        let cond = format!("{} && (null != {chain})", exact_budget_pad(pad_cost));
        let report = evaluate_request(&parse_ruleset(&rules(&cond)).unwrap(), &context);
        match budget_relation {
            "well_below" | "exact_limit" => {
                assert!(
                    matches!(report.decision, Decision::Allow),
                    "expected Allow for ({root}, {placement}, {target_kind}, {budget_relation}), got {:?} (expressions={})",
                    report.decision,
                    report.expressions_evaluated
                );
                if target_kind == "scalar" {
                    assert!(
                        report.projected_member_reads >= 1,
                        "expected scalar projection path for ({root}, {placement}, {target_kind})"
                    );
                }
                if budget_relation == "exact_limit" {
                    assert_eq!(
                        report.expressions_evaluated, 1_000,
                        "expected exact 1,000 expressions for ({root}, {placement}, {target_kind})"
                    );
                }
            }
            "over_by_one" => {
                assert!(
                    matches!(
                        report.decision,
                        Decision::Deny(DenyReason::BudgetExceeded {
                            limit_id: "RULES-EXPRESSIONS-PER-REQUEST",
                            current: 1_001,
                            maximum: 1_000,
                        })
                    ),
                    "expected BudgetExceeded for ({root}, {placement}, {target_kind}, {budget_relation}), got {:?} (expressions={})",
                    report.decision,
                    report.expressions_evaluated
                );
                assert_eq!(
                    report.projected_member_reads, 0,
                    "budget-exceeded chain must fall back to ordinary evaluator for ({root}, {placement}, {target_kind})"
                );
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn scalar_and_map_member_chains_charge_identical_parens_budget() {
    let mut context = ctx(&[]);
    context.auth = Some(AuthContext {
        uid: "u1".to_owned(),
        token: BTreeMap::new(),
    });

    let (scalar, _) = evaluate_request_traced(
        &parse_ruleset(&rules("null != ((((request)).auth).uid)")).unwrap(),
        &context,
        None,
    );
    let (map, _) = evaluate_request_traced(
        &parse_ruleset(&rules("null != ((((request)).auth).token)")).unwrap(),
        &context,
        None,
    );
    assert!(matches!(scalar.decision, Decision::Allow));
    assert!(matches!(map.decision, Decision::Allow));
    assert!(scalar.projected_member_reads >= 1);
    assert_eq!(map.projected_member_reads, 0);
    assert_eq!(scalar.expressions_evaluated, map.expressions_evaluated);

    // When the chain exceeds the expression budget mid-evaluation, scalar fallback must match
    // the ordinary map path in decision, expression count, and coverage outcomes.
    let pad = exact_budget_pad(1_001 - (7 + 4));
    let (scalar_over, scalar_cov) = evaluate_request_traced(
        &parse_ruleset(&rules(&format!(
            "{pad} && (null != ((((request)).auth).uid))"
        )))
        .unwrap(),
        &context,
        None,
    );
    let (map_over, map_cov) = evaluate_request_traced(
        &parse_ruleset(&rules(&format!(
            "{pad} && (null != ((((request)).auth).token))"
        )))
        .unwrap(),
        &context,
        None,
    );
    assert_eq!(scalar_over.decision, map_over.decision);
    assert_eq!(
        scalar_over.expressions_evaluated,
        map_over.expressions_evaluated
    );
    assert_eq!(scalar_over.projected_member_reads, 0);
    assert_eq!(scalar_cov.entries().len(), map_cov.entries().len());
    for (s, m) in scalar_cov.entries().iter().zip(map_cov.entries().iter()) {
        assert_eq!(s.values, m.values);
    }
}
