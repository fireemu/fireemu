//! `string.split(re)` splits around matches of a regular expression, as `matches()` and
//! `replace()` read their pattern.
//!
//! The rows were measured on the official emulator (firebase-tools 15.28.2, Firestore emulator
//! 1.22.0, 2026-12-06): each condition guarded `allow get` and a missing document answered 404
//! when allowed and 403 when denied. The semantics are RE2J's `Pattern.split` with no limit:
//! trailing empty strings are dropped, an all-empty result is `[""]`, and after an empty match
//! the search moves on by one UTF-16 unit. Production splits by regular expression too (the
//! Rules reference names the argument `re`, and the FS-RULES-SHAPES recording files `split()`
//! under the `regex` program), and the FS-RULES-SPLIT recording (2026-12-07) answered as the
//! official emulator on every row, a split that cuts a surrogate pair included. Both profiles
//! follow the official emulator; the strict profile holds a half cut out of a pair as it holds
//! one cut out by an index.

use std::collections::BTreeMap;

use fireemu_core_rules::ast::LoneSurrogates;
use fireemu_core_rules::eval::{
    evaluate_request, Decision, DenyReason, Method, RequestContext, RulesService,
};
use fireemu_core_rules::parse::parse_ruleset;
use fireemu_core_rules::value::{AuthContext, RulesValue};
use proptest::prelude::*;

const STRICT: LoneSurrogates = LoneSurrogates::Production;
const EMULATOR: LoneSurrogates = LoneSurrogates::Official;

fn request(value: Option<&str>) -> RequestContext {
    RequestContext {
        service: RulesService::Firestore,
        method: Method::Get,
        path: "/databases/(default)/documents/notes/n1".to_owned(),
        auth: Some(AuthContext {
            uid: "alice".to_owned(),
            token: BTreeMap::new(),
        }),
        resource: value.map(|value| {
            RulesValue::Map(BTreeMap::from([(
                "data".to_owned(),
                RulesValue::Map(BTreeMap::from([(
                    "value".to_owned(),
                    RulesValue::String(value.to_owned()),
                )])),
            )]))
        }),
        request_resource: None,
        time_unix_nanos: 1_788_004_860_i128 * 1_000_000_000,
        abstract_path: false,
        request_query: None,
    }
}

fn source(allows: &[String]) -> String {
    let allows: String = allows
        .iter()
        .map(|condition| ["allow get: if ", condition, "; "].concat())
        .collect();
    format!(
        "rules_version = '2';\nservice cloud.firestore {{ match /databases/{{d}}/documents {{ match /notes/{{id}} {{ {allows}}} }} }}"
    )
}

fn decision(condition: &str, mode: LoneSurrogates, value: Option<&str>) -> Decision {
    let ruleset = parse_ruleset(&source(&[condition.to_owned()]))
        .unwrap_or_else(|e| panic!("{condition}: {e:?}"))
        .with_lone_surrogates(mode);
    evaluate_request(&ruleset, &request(value)).decision
}

fn allowed(condition: &str, mode: LoneSurrogates) -> bool {
    matches!(decision(condition, mode, None), Decision::Allow)
}

/// id, condition, strict allowed, emulator allowed (the official emulator's answer).
type Row = (&'static str, &'static str, bool, bool);

const MEASURED: &[Row] = &[
    ("ctl-true", r#""a,b".split(",").size() == 2"#, true, true),
    ("ctl-false", r#""a,b".split(",").size() == 3"#, false, false),
    (
        "cls-4",
        r#""a,b,c,d".split("[,;]").size() == 4"#,
        true,
        true,
    ),
    (
        "cls-1",
        r#""a,b,c,d".split("[,;]").size() == 1"#,
        false,
        false,
    ),
    (
        "cls-mixed",
        r#""a,b;c".split("[,;]") == ["a","b","c"]"#,
        true,
        true,
    ),
    (
        "ws",
        r#""john  smith".split("\\s+") == ["john","smith"]"#,
        true,
        true,
    ),
    (
        "ws-1",
        r#""john  smith".split("\\s+").size() == 1"#,
        false,
        false,
    ),
    ("dot-0", r#""a.b".split(".").size() == 0"#, false, false),
    ("dot-1", r#""a.b".split(".").size() == 1"#, true, true),
    ("dot-3", r#""a.b".split(".").size() == 3"#, false, false),
    ("dot-emptystr", r#""a.b".split(".") == [""]"#, true, true),
    ("dot-empty", r#""a.b".split(".") == []"#, false, false),
    ("dot-lit", r#""a.b".split("\\.") == ["a","b"]"#, true, true),
    (
        "trail",
        r#""a,b,".split(",") == ["a","b",""]"#,
        false,
        false,
    ),
    (
        "trail-drop",
        r#""a,b,".split(",") == ["a","b"]"#,
        true,
        true,
    ),
    ("trail2", r#""a,,".split(",") == ["a"]"#, true, true),
    ("lead", r#"",a".split(",") == ["","a"]"#, true, true),
    ("mid", r#""a,,b".split(",") == ["a","","b"]"#, true, true),
    ("all-1", r#"",,,".split(",").size() == 1"#, true, true),
    ("all-emptystr", r#"",,,".split(",") == [""]"#, true, true),
    ("all-0", r#"",,,".split(",").size() == 0"#, false, false),
    ("all-4", r#"",,,".split(",").size() == 4"#, false, false),
    ("one-sep", r#"",".split(",") == [""]"#, true, true),
    ("empty-subj", r#""".split(",") == [""]"#, true, true),
    ("empty-subj-0", r#""".split(",").size() == 0"#, false, false),
    ("empty-both", r#""".split("") == [""]"#, true, true),
    (
        "empty-sep",
        r#""abc".split("") == ["","a","b","c"]"#,
        true,
        true,
    ),
    (
        "empty-sep-3",
        r#""abc".split("") == ["a","b","c"]"#,
        false,
        false,
    ),
    (
        "star",
        r#""abc".split("x*") == ["","a","b","c"]"#,
        true,
        true,
    ),
    (
        "star-comma",
        r#""a,b".split(",*") == ["","a","","b"]"#,
        true,
        true,
    ),
    ("aaa", r#""aaa".split("a*") == [""]"#, true, true),
    ("baaa", r#""baaa".split("a*") == ["","b"]"#, true, true),
    ("caret", r#""abc".split("^") == ["","abc"]"#, true, true),
    ("caret-not", r#""abc".split("^") == ["abc"]"#, false, false),
    ("caret-a", r#""a,b".split("^a") == ["",",b"]"#, true, true),
    ("dollar", r#""abc".split("$").size() == 1"#, true, true),
    ("alt", r#""abc".split("a|ab") == ["","bc"]"#, true, true),
    (
        "lazy",
        r#""abc".split("b??") == ["","a","b","c"]"#,
        true,
        true,
    ),
    ("group", r#""a1b".split("(1)") == ["a","b"]"#, true, true),
    (
        "groups",
        r#""a1b22c".split("(\\d)+") == ["a","b","c"]"#,
        true,
        true,
    ),
    ("pipe", r#""a|b".split("|").size() == 3"#, false, false),
    ("pipe-lit", r#""a|b".split("\\|") == ["a","b"]"#, true, true),
    (
        "case-fold",
        r#""aXbxc".split("(?i)x") == ["a","b","c"]"#,
        true,
        true,
    ),
    (
        "nul",
        r#""a\u0000b".split("\u0000") == ["a","b"]"#,
        true,
        true,
    ),
    ("fire", r#""a🔥b".split("🔥") == ["a","b"]"#, true, true),
    (
        "fire-class",
        r#""a🔥b".split("[🔥]") == ["a","b"]"#,
        true,
        true,
    ),
    ("fire-dot", r#""🔥".split(".") == [""]"#, true, true),
    ("fire-a-dot-b", r#""a🔥b".split("a.b") == [""]"#, true, true),
    ("uni-dot", r#""é🔥x".split(".").size() == 1"#, true, true),
    // After an empty match the official emulator moves on one UTF-16 unit and splits the pair,
    // as production does (FS-RULES-SPLIT, 2026-12-07, `sup-five`). Strict holds each half as a
    // fragment cut out of the pair, which equals the half an index cuts out and not an escape.
    ("uni-5", r#""é🔥x".split("").size() == 5"#, true, true),
    ("uni-4", r#""é🔥x".split("").size() == 4"#, false, false),
    ("uni-0", r#""é🔥x".split("")[0] == """#, true, true),
    ("uni-1", r#""é🔥x".split("")[1] == "é""#, true, true),
    ("uni-2", r#""é🔥x".split("")[2] == "🔥""#, false, false),
    (
        "uni-halves",
        r#""é🔥x".split("") == ["","é","\ud83d","\udd25","x"]"#,
        false,
        true,
    ),
    (
        "uni-or",
        r#""é🔥x".split("").size() == 5 || true"#,
        true,
        true,
    ),
    // The empty match before the pair cuts it, so a list holding it whole is false in both.
    (
        "fire-not-cut",
        r#""a🔥b".split(",*") == ["","a","🔥","b"]"#,
        false,
        false,
    ),
    // A dynamic pattern that does not compile fails the rule when it is evaluated.
    (
        "bad-dynamic",
        r#""abc".split(["("][0]).size() == 1"#,
        false,
        false,
    ),
    // RE2's zero-width escapes and `(?m)` (a word character is ASCII).
    (
        "word-boundary",
        r#""a b".split("\\b") == ["","a"," ","b"]"#,
        true,
        true,
    ),
    (
        "not-word-boundary",
        r#""abc".split("\\B") == ["a","b","c"]"#,
        true,
        true,
    ),
    (
        "not-word-boundary-space",
        r#""a b".split("\\B") == ["a b"]"#,
        true,
        true,
    ),
    (
        "text-start",
        r#""ab".split("\\A") == ["","ab"]"#,
        true,
        true,
    ),
    ("text-end", r#""ab".split("\\z") == ["ab"]"#, true, true),
    ("word-ascii", r#""é".split("\\b") == ["é"]"#, true, true),
    (
        "word-fire",
        r#""🔥a".split("\\b") == ["🔥","a"]"#,
        true,
        true,
    ),
    (
        "multi-line-start",
        r#""a\nb".split("(?m)^") == ["","a\n","b"]"#,
        true,
        true,
    ),
    (
        "multi-line-end",
        r#""a\nb".split("(?m)$") == ["a","\nb"]"#,
        true,
        true,
    ),
    (
        "single-line-end",
        r#""a\nb".split("$") == ["a\nb"]"#,
        true,
        true,
    ),
    // In the middle of a pair the pattern sees the high half before it: `^` does not hold
    // there, and neither does a line start after the newline before the pair.
    (
        "mid-pair-start",
        r#""🔥a".split("^[^🔥]|") == ["","\ud83d","\udd25","a"]"#,
        false,
        true,
    ),
    (
        "mid-pair-line-start",
        r#""a\n🔥".split("(?m)^") == ["","a\n","🔥"]"#,
        true,
        true,
    ),
    (
        "mid-pair-not-word-boundary",
        r#""🔥".split("\\B") == ["","\ud83d","\udd25"]"#,
        false,
        true,
    ),
    (
        "dynamic",
        r#""a,b;c".split(["[,;]"][0]) == ["a","b","c"]"#,
        true,
        true,
    ),
    (
        "bad-dynamic-or",
        r#""abc".split(["("][0]).size() == 1 || true"#,
        true,
        true,
    ),
    (
        "non-string",
        r#"["abc"][0].split([1][0]) == ["abc"]"#,
        false,
        false,
    ),
];

#[test]
fn split_answers_as_the_official_emulator_measured() {
    for (id, condition, strict, emulator) in MEASURED {
        assert_eq!(
            allowed(condition, STRICT),
            *strict,
            "strict {id}: {condition}"
        );
        assert_eq!(
            allowed(condition, EMULATOR),
            *emulator,
            "emulator {id}: {condition}"
        );
    }
}

/// The rows of the FS-RULES-SPLIT production recording (2026-12-07, two rounds that agree) where
/// an empty match falls just before a supplementary character. Production answered them as the
/// official emulator: the split moves on one UTF-16 unit, keeps the leading empty string and
/// has five parts; no evaluation error. Both profiles carry production's answers.
#[test]
fn an_empty_match_before_a_pair_answers_as_production_recorded_in_both_profiles() {
    // id, condition, production's answer (allowed)
    let recorded: [(&str, &str, bool); 8] = [
        ("sup-units", r#""é🔥x".split("").size() == 4"#, false),
        ("sup-chars", r#""é🔥x".split("").size() == 3"#, false),
        ("sup-five", r#""é🔥x".split("").size() == 5"#, true),
        ("sup-any", r#""é🔥x".split("").size() > 0"#, true),
        ("sup-star-units", r#""a🔥b".split(",*").size() == 4"#, false),
        ("sup-star-chars", r#""a🔥b".split(",*").size() == 3"#, false),
        ("sup-star-five", r#""a🔥b".split(",*").size() == 5"#, true),
        ("sup-star-any", r#""a🔥b".split(",*").size() > 0"#, true),
    ];
    for (id, condition, production) in recorded {
        assert_eq!(allowed(condition, STRICT), production, "strict {id}");
        assert_eq!(allowed(condition, EMULATOR), production, "emulator {id}");
    }
}

/// How each profile holds a half that a split cuts out of a pair. Production recorded only the
/// number of parts (above); the strict profile holds a half alone as it holds one an index cuts
/// out (a fragment, production `s[1] == "\ud83d"` false), and fails the rule where a part holds a
/// half among other text, as a range that cuts a pair does. The emulator profile keeps the lone
/// unit, as the official emulator does.
#[test]
fn a_half_cut_by_a_split_is_held_as_a_half_cut_by_an_index() {
    // id, condition, strict, emulator
    let rows: [(&str, &str, bool, bool); 6] = [
        (
            "as-index",
            r#""é🔥x".split("")[2] == "é🔥x"[1] && "é🔥x".split("")[3] == "é🔥x"[2]"#,
            true,
            true,
        ),
        (
            "not-the-other-half",
            r#""é🔥x".split("")[2] == "é🔥x"[2]"#,
            false,
            false,
        ),
        (
            "whole-parts-kept",
            r#""é🔥x".split("")[4] == "x""#,
            true,
            true,
        ),
        ("escape", r#""é🔥x".split("")[2] == "\ud83d""#, false, true),
        // `\B` holds before the pair, in its middle and between `a` and `b`, not before `a`:
        // the parts are "", the high half, the low half with `a`, and `b`.
        (
            "among-text",
            r#""🔥ab".split("\\B").size() == 4"#,
            false,
            true,
        ),
        (
            "among-text-or",
            r#""🔥ab".split("\\B").size() == 4 || true"#,
            true,
            true,
        ),
    ];
    for (id, condition, strict, emulator) in rows {
        assert_eq!(allowed(condition, STRICT), strict, "strict {id}");
        assert_eq!(allowed(condition, EMULATOR), emulator, "emulator {id}");
    }
}

/// A pairwise (PICT) table over profile, pattern (empty, `,*`, `\B`, a plain literal, a class),
/// subject (ASCII, a pair standing alone, a pair whose low half a `\B` split leaves among text, a
/// lone escape) and what the rule observes (a size, a whole part, a half, a list literal), seeded
/// with the recorded rows and the strict-only choices: id, profile, condition, allowed.
const SPLIT_PAIR_PICT: &[(&str, Profile, &str, bool)] = &[
    (
        "01",
        Profile::Strict,
        r#""é🔥x".split("").size() == 5"#,
        true,
    ),
    (
        "02",
        Profile::Strict,
        r#""é🔥x".split(",*").size() == 5"#,
        true,
    ),
    (
        "03",
        Profile::Emulator,
        r#""é🔥x".split("").size() == 5"#,
        true,
    ),
    (
        "04",
        Profile::Strict,
        r#""🔥ab".split("\\B").size() == 4"#,
        false,
    ),
    (
        "05",
        Profile::Strict,
        r#""é🔥x".split("")[2] == "é🔥x"[1]"#,
        true,
    ),
    (
        "06",
        Profile::Strict,
        r#""é🔥x".split("") == ["","é","\ud83d","\udd25","x"]"#,
        false,
    ),
    (
        "07",
        Profile::Emulator,
        r#""🔥ab".split(",*")[0] == """#,
        true,
    ),
    (
        "08",
        Profile::Emulator,
        r#""a\ud83db".split("[,;]")[0] == "a\ud83db""#,
        true,
    ),
    (
        "09",
        Profile::Strict,
        r#""é🔥x".split(",")[0] == "é🔥x""#,
        true,
    ),
    (
        "10",
        Profile::Strict,
        r#""a,b".split("[,;]") == ["a","b"]"#,
        true,
    ),
    (
        "11",
        Profile::Strict,
        r#""a\ud83db".split("")[0] == """#,
        false,
    ),
    (
        "12",
        Profile::Emulator,
        r#""🔥ab".split("[,;]") == ["🔥ab"]"#,
        true,
    ),
    (
        "13",
        Profile::Emulator,
        r#""é🔥x".split("[,;]")[0] == "é🔥x""#,
        true,
    ),
    // `\B` holds at the start, after `é` and in the middle of the pair: the low half and
    // `x` make the last part.
    (
        "14",
        Profile::Emulator,
        r#""é🔥x".split("\\B")[2] == "é🔥x"[1]"#,
        true,
    ),
    (
        "15",
        Profile::Strict,
        r#""🔥ab".split("")[1] == "🔥ab"[0]"#,
        true,
    ),
    (
        "16",
        Profile::Strict,
        r#""a\ud83db".split(",*") == ["","a","\ud83d","b"]"#,
        false,
    ),
    (
        "17",
        Profile::Emulator,
        r#""a,b".split("\\B") == ["a,b"]"#,
        true,
    ),
    (
        "18",
        Profile::Strict,
        r#""a\ud83db".split("\\B")[0] == "a\ud83db""#,
        false,
    ),
    (
        "19",
        Profile::Emulator,
        r#""a\ud83db".split(",").size() == 1"#,
        true,
    ),
    (
        "20",
        Profile::Strict,
        r#""a,b".split("").size() == 4"#,
        true,
    ),
    // An index cuts the half out of a whole part.
    (
        "21",
        Profile::Strict,
        r#""🔥ab".split(",")[0][0] == "🔥ab"[0]"#,
        true,
    ),
    (
        "22",
        Profile::Strict,
        r#""a\ud83db".split("[,;]").size() == 1"#,
        false,
    ),
    (
        "23",
        Profile::Strict,
        r#""a,b".split(",") == ["a","b"]"#,
        true,
    ),
    ("24", Profile::Strict, r#""a,b".split(",*")[0] == """#, true),
    (
        "25",
        Profile::Emulator,
        r#""a\ud83db".split(",*")[2] == "a\ud83db"[1]"#,
        true,
    ),
];

#[test]
fn pict_rows_of_a_split_that_may_cut_a_pair() {
    for &(id, profile, condition, expected) in SPLIT_PAIR_PICT {
        let mode = match profile {
            Profile::Emulator => EMULATOR,
            Profile::Strict => STRICT,
        };
        assert_eq!(
            allowed(condition, mode),
            expected,
            "{id} {profile:?}: {condition}"
        );
    }
}

proptest! {
    /// An empty pattern (or one that matches only empty here) matches before every UTF-16 unit,
    /// pairs included (RE2J moves the search one unit on), so both profiles answer a leading
    /// empty part and then one part per unit: a whole character, or a half that equals the
    /// same half taken by an index.
    #[test]
    fn both_profiles_count_the_parts_of_a_split_that_cuts_pairs(
        subject in proptest::collection::vec(
            prop_oneof![Just("a"), Just("é"), Just("🔥"), Just("😀"), Just("x")],
            0..6,
        ),
        pattern in prop_oneof![Just(""), Just(",*"), Just("y*")],
    ) {
        let subject: String = subject.concat();
        let units = subject.encode_utf16().count();
        let split = format!("{subject:?}.split({pattern:?})");
        let mut conditions = vec![
            (format!("{split}.size() == {}", units + 1), true),
            (format!("{split}.size() == {units}"), false),
            (format!("{split}[0] == \"\""), true),
        ];
        for unit in 0..units {
            conditions.push((format!("{split}[{}] == {subject:?}[{unit}]", unit + 1), true));
        }
        for (shown, mode) in [("strict", STRICT), ("emulator", EMULATOR)] {
            for (condition, expected) in &conditions {
                prop_assert_eq!(allowed(condition, mode), *expected, "{} {}", shown, condition);
            }
        }
    }
}

/// The search moves into a pair after an empty match before it, but cuts the pair only when the
/// pattern matches there: `^` does not, so the pair stays whole in both profiles (the guide's
/// example).
#[test]
fn a_pair_stays_whole_when_the_pattern_does_not_match_inside_it() {
    for mode in [STRICT, EMULATOR] {
        assert!(allowed(r#""🔥x".split("^") == ["", "🔥x"]"#, mode));
        assert!(allowed(r#""🔥x".split("^").size() == 2"#, mode));
    }
}

/// `"a🔥b".split(",*")`: the empty match before the pair moves the official search into the
/// middle of it, where `,*` matches empty again. The halves are separate strings there.
#[test]
fn an_empty_match_before_a_pair_cuts_it_in_both_profiles() {
    let condition = r#""a🔥b".split(",*") == ["","a","\ud83d","\udd25","b"]"#;
    assert!(allowed(condition, EMULATOR));
    assert!(!allowed(condition, STRICT));
    let halves = r#""a🔥b".split(",*")[2] == "a🔥b"[1] && "a🔥b".split(",*")[3] == "a🔥b"[2]"#;
    assert!(allowed(halves, EMULATOR));
    assert!(allowed(halves, STRICT));
    for mode in [STRICT, EMULATOR] {
        assert!(matches!(
            decision(r#""a🔥b".split(",*").size() == 5"#, mode, None),
            Decision::Allow
        ));
    }
    // A half the strict profile holds as a fragment has size one and takes no other operation.
    assert!(allowed(r#""a🔥b".split(",*")[2].size() == 1"#, STRICT));
    assert!(!allowed(r#""a🔥b".split(",*")[2] + "" != "x""#, STRICT));
    assert!(allowed(r#""a🔥b".split(",*")[2] + "" != "x""#, EMULATOR));
}

/// The official emulator compiles a literal pattern of `split()` with the ruleset, as it does
/// for `matches()`: `"abc".split("(")` fails the load with `Invalid regular expression
/// pattern. Pattern: (.` even behind `false &&`.
#[test]
fn a_literal_pattern_that_does_not_compile_fails_the_ruleset() {
    for condition in [
        r#""abc".split("(").size() == 1"#,
        r#"false && "abc".split("(").size() == 1"#,
    ] {
        let error = parse_ruleset(&source(&[condition.to_owned()])).expect_err(condition);
        assert!(
            error
                .message
                .contains("Invalid regular expression pattern. Pattern: (."),
            "{condition}: {error:?}"
        );
    }
    // A literal that compiles loads.
    assert!(parse_ruleset(&source(&[r#""abc".split("[(]").size() == 1"#.to_owned()])).is_ok());
}

/// `split()` charges the same per-request budget as `matches()`: an exhausting split no longer
/// ends the request, but the fifth in one request does.
#[test]
fn split_counts_toward_the_regex_exhaustion_cap() {
    let exhausting = "resource.data.value.split('(?:.*a){25}b').size() == 1".to_owned();
    let value = "a".repeat(10_000);
    let rules = |exhausting_allows: usize| {
        let mut allows = vec![exhausting.clone(); exhausting_allows];
        allows.push("true".to_owned());
        parse_ruleset(&source(&allows)).unwrap()
    };
    for count in [1, 4] {
        let report = evaluate_request(&rules(count), &request(Some(&value)));
        assert!(
            matches!(report.decision, Decision::Allow),
            "{count}: {report:?}"
        );
    }
    let report = evaluate_request(&rules(5), &request(Some(&value)));
    assert!(
        matches!(
            report.decision,
            Decision::Deny(DenyReason::BudgetExceeded {
                limit_id: "FIREEMU-REGEX-EXHAUSTIONS-PER-REQUEST",
                current: 5,
                maximum: 4,
            })
        ),
        "{report:?}"
    );
}

fn list_literal(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|item| format!("\"{item}\"")).collect();
    format!("[{}]", quoted.join(","))
}

/// RE2J's `split` with no limit: trailing empty strings dropped, and `[""]` for nothing left.
fn trimmed(mut parts: Vec<String>) -> Vec<String> {
    while parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    if parts.is_empty() {
        parts.push(String::new());
    }
    parts
}

const PATTERNS: &[&str] = &[
    ",", "[,;]", ",+", ",*", "a|ab", "b??", "", "x*", "^a", "b$", "(,)", ".", "a*", "[^,]",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// A separator with no metacharacter splits where the literal text occurs.
    #[test]
    fn a_plain_separator_splits_at_each_occurrence(
        subject in "[ab,]{0,12}",
        separator in "[ab,]{1,3}",
    ) {
        let expected = trimmed(subject.split(separator.as_str()).map(str::to_owned).collect());
        let condition = format!(
            "\"{subject}\".split(\"{separator}\") == {}",
            list_literal(&expected)
        );
        prop_assert!(allowed(&condition, STRICT), "{}", condition);
        prop_assert!(allowed(&condition, EMULATOR), "{}", condition);
    }

    /// Splitting finds the same matches as `replace()`: replacing each match with a marker and
    /// cutting at the markers gives the same parts.
    #[test]
    fn split_cuts_where_replace_rewrites(
        subject in "[ab,;]{0,10}",
        pattern in proptest::sample::select(PATTERNS),
    ) {
        let marked = replace_marked(&subject, pattern);
        let expected = trimmed(marked.split('#').map(str::to_owned).collect());
        let split = format!(
            "\"{subject}\".split(\"{pattern}\") == {}",
            list_literal(&expected)
        );
        let replace = format!("\"{subject}\".replace(\"{pattern}\", \"#\") == \"{marked}\"");
        prop_assert!(allowed(&replace, EMULATOR), "{}", replace);
        prop_assert!(allowed(&split, STRICT), "{}", split);
        prop_assert!(allowed(&split, EMULATOR), "{}", split);
    }
}

/// `replace(pattern, "#")` as the evaluator computes it, read back through rules one
/// character at a time (the subject holds no `#`, so each `#` marks one match).
fn replace_marked(subject: &str, pattern: &str) -> String {
    let mut known = String::new();
    let alphabet = ['a', 'b', ',', ';', '#'];
    let size_of = |rule: &str| allowed(rule, EMULATOR);
    let mut length = 0;
    while !size_of(&format!(
        "\"{subject}\".replace(\"{pattern}\", \"#\").size() == {length}"
    )) {
        length += 1;
        assert!(length <= 64, "{subject} {pattern}");
    }
    for index in 0..length {
        let found = alphabet
            .iter()
            .find(|c| {
                size_of(&format!(
                    "\"{subject}\".replace(\"{pattern}\", \"#\")[{index}] == \"{c}\""
                ))
            })
            .unwrap_or_else(|| panic!("{subject} {pattern} at {index}"));
        known.push(*found);
    }
    known
}

#[derive(Debug, Clone, Copy)]
enum Profile {
    Emulator,
    Strict,
}

#[derive(Debug, Clone, Copy)]
enum Expected {
    /// The rule loads and the split equals this list literal.
    List(&'static str),
    /// The rule loads and the split has this many parts (strict: a half cut out of a pair is a
    /// fragment, which no list literal writes).
    Parts(usize),
    /// The rule loads and the split fails it.
    EvalError,
    /// The ruleset does not load.
    LoadError,
}

/// A pairwise (PICT) table over profile, separator kind, subject kind and edge shape, seeded
/// with the required rows. Each list was checked with `==` on the official emulator
/// (2026-12-06). Strict fails the rule wherever a lone surrogate takes part, and holds a half
/// cut out of a pair as a fragment.
const PICT: &[(&str, Profile, &str, Expected)] = &[
    (
        "01-emulator-metachar_class-ascii-none",
        Profile::Emulator,
        r#""a,b;c".split("[,;]")"#,
        Expected::List(r#"["a","b","c"]"#),
    ),
    (
        "02-strict-metachar_class-ascii-none",
        Profile::Strict,
        r#""a,b;c".split("[,;]")"#,
        Expected::List(r#"["a","b","c"]"#),
    ),
    (
        "03-emulator-plain-ascii-trailing_empties",
        Profile::Emulator,
        r#""a,b;c,,".split(",")"#,
        Expected::List(r#"["a","b;c"]"#),
    ),
    (
        "04-strict-dot-ascii-all_empties",
        Profile::Strict,
        r#""qqq".split(".")"#,
        Expected::List(r#"[""]"#),
    ),
    (
        "05-emulator-empty_pattern-supplementary-leading_empty",
        Profile::Emulator,
        r#""a🔥,b;🔥".split("")"#,
        Expected::List(r#"["","a","\ud83d","\udd25",",","b",";","\ud83d","\udd25"]"#),
    ),
    (
        "06-strict-empty_pattern-supplementary-leading_empty",
        Profile::Strict,
        r#""a🔥,b;🔥".split("")"#,
        Expected::Parts(9),
    ),
    (
        "07-emulator-invalid_literal-ascii-none",
        Profile::Emulator,
        r#""a,b;c".split("(")"#,
        Expected::LoadError,
    ),
    (
        "08-strict-lone_surrogate-lone_surrogate-none",
        Profile::Strict,
        r#""a\ud83d,b\ud83d".split("\ud83d")"#,
        Expected::EvalError,
    ),
    (
        "09-emulator-lone_surrogate-lone_surrogate-none",
        Profile::Emulator,
        r#""a\ud83d,b\ud83d".split("\ud83d")"#,
        Expected::List(r#"["a",",b"]"#),
    ),
    (
        "10-emulator-invalid_dynamic-empty-none",
        Profile::Emulator,
        r#""".split(["("][0])"#,
        Expected::EvalError,
    ),
    (
        "11-emulator-star_zero_width-lone_surrogate-all_empties",
        Profile::Emulator,
        r#""xxx".split("x*")"#,
        Expected::List(r#"[""]"#),
    ),
    (
        "12-strict-star_zero_width-ascii-leading_empty",
        Profile::Strict,
        r#""xa,b;c".split("x*")"#,
        Expected::List(r#"["","","a",",","b",";","c"]"#),
    ),
    (
        "13-strict-lone_surrogate-supplementary-trailing_empties",
        Profile::Strict,
        r#""a🔥,b;🔥\ud83d\ud83d".split("\ud83d")"#,
        Expected::EvalError,
    ),
    (
        "14-strict-empty_pattern-empty-all_empties",
        Profile::Strict,
        r#""".split("")"#,
        Expected::List(r#"[""]"#),
    ),
    (
        "15-strict-invalid_literal-lone_surrogate-none",
        Profile::Strict,
        r#""a\ud83d,b\ud83d".split("(")"#,
        Expected::LoadError,
    ),
    (
        "16-emulator-dot-empty-none",
        Profile::Emulator,
        r#""".split(".")"#,
        Expected::List(r#"[""]"#),
    ),
    (
        "17-strict-plain-supplementary-all_empties",
        Profile::Strict,
        r#"",,,".split(",")"#,
        Expected::List(r#"[""]"#),
    ),
    (
        "18-strict-invalid_dynamic-ascii-none",
        Profile::Strict,
        r#""a,b;c".split(["("][0])"#,
        Expected::EvalError,
    ),
    (
        "19-strict-invalid_dynamic-lone_surrogate-none",
        Profile::Strict,
        r#""a\ud83d,b\ud83d".split(["("][0])"#,
        Expected::EvalError,
    ),
    (
        "20-strict-plain-empty-none",
        Profile::Strict,
        r#""".split(",")"#,
        Expected::List(r#"[""]"#),
    ),
    (
        "21-strict-plain-lone_surrogate-leading_empty",
        Profile::Strict,
        r#"",a\ud83d,b\ud83d".split(",")"#,
        Expected::EvalError,
    ),
    (
        "22-strict-empty_pattern-lone_surrogate-trailing_empties",
        Profile::Strict,
        r#""a\ud83d,b\ud83d".split("")"#,
        Expected::EvalError,
    ),
    (
        "23-strict-dot-lone_surrogate-trailing_empties",
        Profile::Strict,
        r#""a\ud83d,b\ud83dqq".split(".")"#,
        Expected::EvalError,
    ),
    (
        "24-emulator-invalid_literal-empty-none",
        Profile::Emulator,
        r#""".split("(")"#,
        Expected::LoadError,
    ),
    (
        "25-emulator-metachar_class-empty-all_empties",
        Profile::Emulator,
        r#"";;".split("[,;]")"#,
        Expected::List(r#"[""]"#),
    ),
    (
        "26-strict-metachar_class-supplementary-leading_empty",
        Profile::Strict,
        r#"";a🔥,b;🔥".split("[,;]")"#,
        Expected::List(r#"["","a🔥","b","🔥"]"#),
    ),
    (
        "27-emulator-invalid_literal-supplementary-none",
        Profile::Emulator,
        r#""a🔥,b;🔥".split("(")"#,
        Expected::LoadError,
    ),
    (
        "28-emulator-star_zero_width-empty-none",
        Profile::Emulator,
        r#""".split("x*")"#,
        Expected::List(r#"[""]"#),
    ),
    (
        "29-strict-lone_surrogate-empty-all_empties",
        Profile::Strict,
        r#""\ud83d\ud83d".split("\ud83d")"#,
        Expected::EvalError,
    ),
    (
        "30-emulator-lone_surrogate-ascii-leading_empty",
        Profile::Emulator,
        r#""\ud83da,b;c".split("\ud83d")"#,
        Expected::List(r#"["","a,b;c"]"#),
    ),
    (
        "31-strict-dot-supplementary-leading_empty",
        Profile::Strict,
        r#""qa🔥,b;🔥".split(".")"#,
        Expected::List(r#"[""]"#),
    ),
    (
        "32-strict-metachar_class-lone_surrogate-trailing_empties",
        Profile::Strict,
        r#""a\ud83d,b\ud83d;;".split("[,;]")"#,
        Expected::EvalError,
    ),
    (
        "33-emulator-star_zero_width-supplementary-trailing_empties",
        Profile::Emulator,
        r#""a🔥,b;🔥xx".split("x*")"#,
        Expected::List(r#"["","a","\ud83d","\udd25",",","b",";","\ud83d","\udd25"]"#),
    ),
    (
        "34-emulator-empty_pattern-ascii-none",
        Profile::Emulator,
        r#""a,b;c".split("")"#,
        Expected::List(r#"["","a",",","b",";","c"]"#),
    ),
    (
        "35-emulator-invalid_dynamic-supplementary-none",
        Profile::Emulator,
        r#""a🔥,b;🔥".split(["("][0])"#,
        Expected::EvalError,
    ),
];

#[test]
fn pict_rows_answer_as_the_official_emulator() {
    for (id, profile, split, expected) in PICT {
        let mode = match profile {
            Profile::Emulator => EMULATOR,
            Profile::Strict => STRICT,
        };
        match expected {
            Expected::List(list) => {
                assert!(allowed(&format!("{split} == {list}"), mode), "{id}");
                assert!(!allowed(&format!("{split} != {list}"), mode), "{id}");
            }
            Expected::Parts(parts) => {
                assert!(allowed(&format!("{split}.size() == {parts}"), mode), "{id}");
                assert!(
                    !allowed(&format!("{split}.size() != {parts}"), mode),
                    "{id}"
                );
            }
            Expected::EvalError => {
                assert!(!allowed(&format!("{split}.size() >= 0"), mode), "{id}");
                assert!(
                    allowed(&format!("{split}.size() >= 0 || true"), mode),
                    "{id}"
                );
            }
            Expected::LoadError => {
                assert!(
                    parse_ruleset(&source(&[format!("{split}.size() >= 0")])).is_err(),
                    "{id}"
                );
            }
        }
    }
}

/// `matches()` and `replace()` read the same zero-width escapes (official emulator,
/// 2026-12-06); `\b` in a class is not one and fails the load.
#[test]
fn zero_width_escapes_answer_as_the_official_emulator_measured() {
    for (condition, expected) in [
        (r#""ab cd".matches("\\bab\\b.*")"#, true),
        (r#""abc".matches("a\\bbc")"#, false),
        (r#""_a1".matches("\\b_a1\\b")"#, true),
        (r#""a\n".matches("a\\b\n")"#, true),
        (r#""ab\n".matches("ab\\z")"#, false),
        (r#""a\nb".matches("(?m)a$\nb")"#, true),
        (r#""a\nb".matches("a$\nb")"#, false),
        // `(?m:...)` holds within its group, `(?m)` to the end of its group.
        (r#""a\nb".matches("a$\n(?m:b)")"#, false),
        (r#""a\nb".matches("(?m)a$\n(?-m:b)")"#, true),
        (r#""a\nb".matches("(?m:a$)\nb")"#, true),
        (r#""a\nb".matches("(?:(?m)a$)\nb")"#, true),
        (r#""a\nb".matches("(?:(?m))a$\nb")"#, false),
        // A boundary that fails after the first branch sends the match to the second.
        (r#""ab".matches("(?:\\ba|ab)\\b")"#, true),
        (r##""a\nb".replace("(?m)^", "#") == "#a\n#b""##, true),
        (r##""a\nb".replace("^", "#") == "#a\nb""##, true),
        (r##""a\nb".replace("(?m)\\A", "#") == "#a\nb""##, true),
    ] {
        for mode in [STRICT, EMULATOR] {
            assert_eq!(allowed(condition, mode), expected, "{mode:?} {condition}");
        }
    }
    assert!(parse_ruleset(&source(&[r#""ab".matches("[\\b]")"#.to_owned()])).is_err());
    // Unclosed groups are malformed however deep they go: the load fails, as on the official
    // emulator, rather than waiting for fireemu's nesting bound at evaluation.
    // Beyond 128 groups the syntax is not judged and the load fails either way.
    let unclosed = |depth: usize| format!(r#""a".matches("{}") || true"#, "(".repeat(depth));
    let closed = format!(
        r#""a".matches("{}a{}") || true"#,
        "(".repeat(129),
        ")".repeat(129)
    );
    for condition in [
        r#""a".matches("(((((((((")"#,
        r#""a".split("(((((((((").size() > 0"#,
        r#""a".matches("(((((((((a)))))))))[")"#,
        r#""a".matches("(((((((((a))))))))))")"#,
        unclosed(128).as_str(),
        unclosed(129).as_str(),
        unclosed(2000).as_str(),
        closed.as_str(),
    ] {
        assert!(
            parse_ruleset(&source(&[condition.to_owned()])).is_err(),
            "{condition}"
        );
    }
    // A well-formed pattern beyond the nesting bound still loads and is refused only where it
    // is evaluated. `[A-[:digit:]` is a closed class: `[` is the upper end of the range `A-[`
    // and `:digit:` are literal members.
    let deep = format!("{}a{}", "(".repeat(128), ")".repeat(128));
    for pattern in ["(((((((((a)))))))))[A-[:digit:]", deep.as_str()] {
        let condition = format!(r#""aA".matches("{pattern}")"#);
        assert!(
            parse_ruleset(&source(&[format!("{condition} || true")])).is_ok(),
            "{pattern}"
        );
        for mode in [STRICT, EMULATOR] {
            assert!(!allowed(&condition, mode), "{mode:?} {pattern}");
        }
    }
}

/// RE2's `\\Q...\\E` quotes a literal (RE2 syntax; not yet measured on the official emulator):
/// the quoted text stands for itself up to `\\E` or the end of the pattern, a quantifier after
/// it binds to its last character, and the ruleset loads.
#[test]
fn quoted_literals_stand_for_themselves() {
    for (condition, expected) in [
        (r#""a.b".split("\\Q.\\E").size() == 2"#, true),
        (r#""axb".split("\\Q.\\E").size() == 1"#, true),
        (r#""a+b".matches("a\\Q+\\Eb")"#, true),
        (r#""aab".matches("a\\Q+\\Eb")"#, false),
        (r#""a.++b".matches("a\\Q.+\\E+b")"#, true),
        (r#""a.+.+b".matches("a\\Q.+\\E+b")"#, false),
        (r#""a(.".matches("a\\Q(.")"#, true),
        (r#""a\\E".matches("a\\Q\\\\E")"#, false),
        (r#""a\\".matches("a\\Q\\\\E")"#, true),
        (r#""a]".matches("a[\\Q]\\E]")"#, true),
        (r#""\\Qa".matches("\\\\Qa")"#, true),
        (r#""((((((((((".matches("\\Q((((((((((\\E")"#, true),
    ] {
        for mode in [STRICT, EMULATOR] {
            assert_eq!(allowed(condition, mode), expected, "{mode:?} {condition}");
        }
    }
}

/// A literal pattern with a lone surrogate unit is still compiled with the ruleset: a
/// malformed one fails the load instead of becoming a soft error that `|| true` absorbs, and a
/// well-formed one loads (`replace()` is compiled only where it is evaluated).
#[test]
fn ill_formed_literal_patterns_are_judged_at_load() {
    for condition in [
        r#""abc".matches("(\ud83d") || true"#,
        r#""abc".split("(\ud83d").size() == 1 || true"#,
    ] {
        assert!(
            parse_ruleset(&source(&[condition.to_owned()])).is_err(),
            "{condition}"
        );
    }
    for condition in [
        r#""abc".matches("a\ud83d") || true"#,
        r#""abc".split("\ud83d").size() == 1 || true"#,
        r#""abc".replace("(\ud83d", "x") == "abc" || true"#,
    ] {
        assert!(
            parse_ruleset(&source(&[condition.to_owned()])).is_ok(),
            "{condition}"
        );
    }
    // A lone unit as a class member is not modelled: the ruleset loads, and under the emulator
    // profile the request fails closed, which `|| true` does not absorb. (Under strict every
    // pattern that holds a lone unit is an ordinary error of the expression.)
    assert!(!allowed(r#""a".matches("[\ud83d]") || true"#, EMULATOR));
    assert!(allowed(r#""a".matches("[\ud83d]") || true"#, STRICT));
}

/// A flag scoped to a group decides a rule only inside the group: `a(?i:b)` does not separate
/// `ABx` (RE2 syntax; the review's case).
#[test]
fn scoped_flags_decide_a_rule() {
    for (condition, expected) in [
        (r#""ABx".split("a(?i:b)")[0] == "ABx""#, true),
        (r#""ABx".split("a(?i:b)")[0] == """#, false),
        (r#""aBx".split("a(?i:b)")[0] == """#, true),
        (r#""ABx".split("(?i)ab")[0] == """#, true),
        (r#""AB".matches("a(?i:b)")"#, false),
        (r#""aB".matches("a(?i:b)")"#, true),
        (r#""AbAb".replace("(?i:a)b", "-") == "--""#, true),
        (r#""ABAb".replace("(?i:a)b", "-") == "AB-""#, true),
    ] {
        for mode in [STRICT, EMULATOR] {
            assert_eq!(allowed(condition, mode), expected, "{mode:?} {condition}");
        }
    }
}

/// The step budget is shared by every start position of one `split()`: each start alone is
/// cheap, and together they exhaust it, where one full match does not.
#[test]
fn the_step_budget_accumulates_across_split_starts() {
    // One full match of `(?:.*a){25}b` over 1,500 letters stays below the 200,000-step budget,
    // while splitting repeated segments accumulates steps across matches and exhausts it.
    let single = "a".repeat(1_500);
    let repeated = format!("{single}b").repeat(8);
    let decide = |value: &str, condition: &str| {
        let ruleset = parse_ruleset(&source(&[condition.to_owned()])).unwrap();
        evaluate_request(&ruleset, &request(Some(value))).decision
    };
    assert!(matches!(
        decide(
            &single,
            "resource.data.value.matches('(?:.*a){25}b') == false"
        ),
        Decision::Allow
    ));
    assert!(matches!(
        decide(
            &repeated,
            "resource.data.value.split('(?:.*a){25}b').size() == 9"
        ),
        Decision::Deny(DenyReason::BudgetExceeded {
            limit_id: "FIREEMU-REGEX-STEPS-PER-MATCH",
            ..
        })
    ));
}
