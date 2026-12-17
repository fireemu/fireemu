//! RE2-style subset used by `string.matches()` / `string.replace()`.

// The lint mistakes this crate's `Regex::new` for the regex crate; invalid patterns are
// the point of some of these tests.
#![allow(clippy::invalid_regex)]

use fireemu_core_rules::regex::{Regex, RegexRuntimeError};

const LINEAR_CONTROL_FILTER: &str = r"^(?:[\t\n\r]|[^\p{Cc}])*$";

fn full(p: &str, s: &str) -> bool {
    Regex::new(p).unwrap().is_full_match(s).unwrap()
}

#[test]
fn character_class_alternative_repeats_do_not_spend_subject_length_as_match_depth() {
    let regex = Regex::new(LINEAR_CONTROL_FILTER).unwrap();
    for length in [0, 1, 6, 7, 32, 33, 3_000] {
        let subject = "a".repeat(length);
        assert_eq!(regex.is_full_match(&subject), Ok(true), "length={length}");
    }
    for allowed in ["\t", "\n", "\r", "a\tb\nc\r", "日本語\ntext"] {
        assert_eq!(regex.is_full_match(allowed), Ok(true), "{allowed:?}");
    }
    for forbidden in [
        '\0', '\u{0007}', '\u{000b}', '\u{000c}', '\u{007f}', '\u{0085}',
    ] {
        assert_eq!(
            regex.is_full_match(&format!("ok{forbidden}no")),
            Ok(false),
            "{forbidden:?}"
        );
    }
}

#[test]
fn linear_character_alternative_repeat_uses_constant_native_stack() {
    let result = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(|| {
            Regex::new(LINEAR_CONTROL_FILTER)
                .unwrap()
                .is_full_match(&"x".repeat(10_000))
        })
        .unwrap()
        .join()
        .expect("the matcher must not overflow the small stack");
    assert_eq!(result, Ok(true));
}

#[test]
fn multi_character_repeats_use_subject_independent_match_depth() {
    let result = std::thread::Builder::new()
        .name("regex-multi-character-repeat".to_owned())
        .stack_size(64 * 1024)
        .spawn(|| {
            let slash = Regex::new("^([a-z]+/)*[a-z]+$").unwrap();
            let captured_slash = Regex::new("^(([a-z]+/))*[a-z]+$").unwrap();
            let dot = Regex::new(r"^([a-z]+\.)+[a-z]+$").unwrap();
            let dash = Regex::new("^(?:[a-z]+-)*[a-z]+$").unwrap();
            for segments in [1, 4, 8, 200] {
                let slash_path = std::iter::repeat_n("abc", segments)
                    .collect::<Vec<_>>()
                    .join("/");
                assert_eq!(
                    slash.is_full_match(&slash_path),
                    Ok(true),
                    "slash segments={segments}"
                );
                assert_eq!(
                    captured_slash.is_full_match(&slash_path),
                    Ok(true),
                    "captured slash segments={segments}"
                );

                let dotted = std::iter::repeat_n("abc", segments + 1)
                    .collect::<Vec<_>>()
                    .join(".");
                assert_eq!(
                    dot.is_full_match(&dotted),
                    Ok(true),
                    "dot segments={segments}"
                );

                let dashed = std::iter::repeat_n("abc", segments + 1)
                    .collect::<Vec<_>>()
                    .join("-");
                assert_eq!(
                    dash.is_full_match(&dashed),
                    Ok(true),
                    "dash segments={segments}"
                );
            }

            let pathological = Regex::new("^(a+)+$")
                .unwrap()
                .is_full_match(&format!("{}b", "a".repeat(60)));
            assert!(
                matches!(
                    pathological,
                    Ok(false) | Err(RegexRuntimeError::StepBudgetExceeded { .. })
                ),
                "subject length must not consume matcher depth: {pathological:?}"
            );
        })
        .expect("spawn small matcher stack")
        .join();
    assert!(result.is_ok(), "small-stack matcher thread panicked");
}

#[test]
fn fixed_width_alternative_branch_probes_are_step_bounded() {
    let mut branches = (0..80)
        .map(|index| format!("[\\x{{{:x}}}]", 0x100 + index))
        .collect::<Vec<_>>();
    branches.push("[z]".to_owned());
    let regex = Regex::new(&format!("(?:{})*", branches.join("|"))).unwrap();
    assert!(matches!(
        regex.is_full_match(&"z".repeat(3_000)),
        Err(RegexRuntimeError::StepBudgetExceeded { current, maximum })
            if current > maximum
    ));
}

#[test]
fn fixed_width_alternative_diagnostics_charge_every_attempted_branch() {
    let regex = Regex::new("(?:a|b|c)*").unwrap();
    let first = regex.full_match_diagnostics("aaa");
    let last = regex.full_match_diagnostics("ccc");
    let forbidden = regex.full_match_diagnostics("aad");

    for diagnostics in [&first, &last, &forbidden] {
        assert_eq!(
            diagnostics.attempted_branch_probes,
            diagnostics.charged_branch_probes
        );
        assert!(diagnostics.charged_steps > 0);
    }
    assert_eq!(first.result, Ok(true));
    assert_eq!(last.result, Ok(true));
    assert_eq!(forbidden.result, Ok(false));
}

#[test]
fn fixed_width_alternatives_preserve_capture_and_fallback_semantics() {
    assert_eq!(
        Regex::new("((?:[a]|[b]))+")
            .unwrap()
            .replace_all("ab", "<$1>")
            .unwrap(),
        "<b>"
    );
    assert_eq!(
        Regex::new("([a])|([a])")
            .unwrap()
            .replace_all("a", "<$1:$2>")
            .unwrap(),
        "<a:>"
    );
    assert!(Regex::new("(?:[a]|[a-z])+")
        .unwrap()
        .is_full_match("az")
        .unwrap());
    assert!(Regex::new("(?:ab|c)+")
        .unwrap()
        .is_full_match("abc")
        .unwrap());
}

#[test]
fn matches_is_a_full_match_with_the_documented_syntax() {
    assert!(full("image/.*", "image/png"));
    assert!(!full("image/.*", "text/plain"));
    assert!(!full("image", "image/png"), "matches() anchors both ends");
    assert!(full("^image$", "image"));
    assert!(full("[a-z]+@[a-z]+\\.(com|jp)", "alice@example.jp"));
    assert!(!full("[a-z]+@[a-z]+\\.(com|jp)", "alice@example.org"));
    assert!(full("\\d{3}-\\d{4}", "123-4567"));
    assert!(!full("\\d{3}-\\d{4}", "12-4567"));
    assert!(full("[^/]+", "no-slash"));
    assert!(!full("[^/]+", "a/b"));
    assert!(full("a?b+c*", "bb"));
    assert!(full("(ab){2,3}", "ababab"));
    assert!(!full("(ab){2,3}", "abababab"));
    assert!(full("\\w+\\s\\w+", "hello world"));
    assert!(full("日本.*", "日本語のテキスト"));
    assert!(full("x*?", ""));
    assert!(full("(?:)*", ""));
    assert!(!full("a*?b", ""));
    assert!(full("(?:a|b)c", "bc"));
    assert!(!full("a.c", "a\nc"), ". does not match a newline");
    assert!(Regex::new("(unclosed").is_err());
    assert!(Regex::new("*bad").is_err());
    // The official runtime compiles these and answers `true`; a first differential run
    // recorded every one of them (`conformance/rules-matrix.json`, area `regex`).
    assert!(full("(?i)flags", "FLAGS"), "(?i) folds case");
    assert!(full("(?s)a.b", "a\nb"), "(?s) lets . cross a newline");
    assert!(full("[[:alpha:]][[:digit:]]", "a1"), "POSIX classes");
    assert!(full("\\p{L}+", "abc"), "Unicode classes");
    assert!(full("a\\x62c", "abc"), "hex escapes");
}

#[test]
fn replace_all_replaces_every_match_with_a_literal() {
    let re = Regex::new("[aeiou]").unwrap();
    assert_eq!(re.replace_all("banana", "_").unwrap(), "b_n_n_");
    let re = Regex::new("\\s+").unwrap();
    assert_eq!(re.replace_all("a  b\tc", "-").unwrap(), "a-b-c");
    let re = Regex::new("x").unwrap();
    assert_eq!(re.replace_all("none", "y").unwrap(), "none");
}

#[test]
fn pathological_patterns_report_step_budget_exhaustion_without_spending_subject_depth() {
    // Classic backtracking traps finish cleanly under the Pike VM.
    let re = Regex::new("(a+)+b").unwrap();
    assert!(!re.is_full_match(&"a".repeat(18)).unwrap());
    assert_eq!(
        re.replace_all(&"a".repeat(18), "replacement").unwrap(),
        "a".repeat(18)
    );
    // Patterns with many active NFA states still respect the VM step budget.
    let heavy = Regex::new("(?:.*a){25}b").unwrap();
    let input = "a".repeat(10_000);
    let error = heavy.is_full_match(&input).unwrap_err();
    let RegexRuntimeError::StepBudgetExceeded { current, maximum } = error else {
        panic!("unexpected runtime error: {error}");
    };
    assert!(current > maximum);
    assert_eq!(
        error.to_string(),
        format!("regular expression step budget exceeded: {current} > {maximum}")
    );
    assert!(matches!(
        heavy.replace_all(&input, "replacement"),
        Err(RegexRuntimeError::StepBudgetExceeded { current, maximum })
            if current > maximum
    ));
}

#[test]
fn quantifier_group_escape_and_class_syntax_boundaries() {
    for ok in [
        "a{0,1000}",
        "a{1000}",
        "a{2,}",
        "(?:ab)+",
        "\\.",
        "\\ ",
        "\\-",
        "[a-c]",
        "[\\d]",
        "[-a]",
        "[a-]",
        "[\\w-]",
        "[^a]",
        "[]a]",
        "a+?",
        "a*?",
        "a??",
    ] {
        assert!(Regex::new(ok).is_ok(), "{ok}");
    }
    for bad in [
        "a{2,1}",
        "a{1001}",
        "a{0,1001}",
        "a{2",
        "(?P<n>a)",
        "(?=a)",
        "(?!a)",
        "(?<=a)",
        "(?<!a)",
        "\\q",
        "[c-a]",
        "[a",
        "[\\b]",
        "(a",
    ] {
        assert!(Regex::new(bad).is_err(), "{bad}");
    }
    assert_ne!(Regex::new("(?=a)").unwrap_err().to_string(), "");
    // A backreference is RE2's other refusal, and the official compiler's too.
    assert!(Regex::new("(a)\\1").is_err());
}

#[test]
fn matching_boundaries_and_replace_all_edge_cases() {
    let re = |p: &str| Regex::new(p).unwrap();
    assert!(re("a{2,3}").is_full_match("aa").unwrap());
    assert!(re("a{2,3}").is_full_match("aaa").unwrap());
    assert!(!re("a{2,3}").is_full_match("a").unwrap());
    assert!(!re("a{2,3}").is_full_match("aaaa").unwrap());
    assert!(re("a{2,}").is_full_match(&"a".repeat(50)).unwrap());
    assert!(!re("a{3,}").is_full_match("aa").unwrap());
    assert!(
        !re(".").is_full_match("\n").unwrap(),
        "`.` never matches a newline"
    );
    assert!(re("[^a]").is_full_match("\n").unwrap());
    assert!(re("a|b|c").is_full_match("c").unwrap());
    assert!(re("^ab$").is_full_match("ab").unwrap());
    assert!(!re("$a").is_full_match("a").unwrap());
    assert!(
        re("[a-c]+").is_full_match("cab").unwrap() && !re("[a-c]+").is_full_match("cad").unwrap()
    );
    assert!(
        re("[\\d]+").is_full_match("123").unwrap() && !re("[\\d]+").is_full_match("12a").unwrap()
    );
    assert!(re("\\.").is_full_match(".").unwrap() && !re("\\.").is_full_match("a").unwrap());
    assert!(re("[^\\d]").is_full_match("x").unwrap() && !re("[^\\d]").is_full_match("5").unwrap());
    assert!(
        re("(ab)*").is_full_match("abab").unwrap() && !re("(ab)*").is_full_match("aba").unwrap()
    );
    // replace_all: an empty match inserts the replacement before every character and at
    // the end; non-empty matches consume their text. An empty match right after a
    // non-empty one is emitted (JavaScript semantics: "baab".replace(/a*/g, "-")).
    assert_eq!(re("x*").replace_all("ab", "-").unwrap(), "-a-b-");
    assert_eq!(re("a*").replace_all("baab", "-").unwrap(), "-b--b-");
    assert_eq!(re("ab").replace_all("abab", "X").unwrap(), "XX");
    assert_eq!(re("a").replace_all("aaa", "bb").unwrap(), "bbbbbb");
    assert_eq!(re("a+").replace_all("aaa", "b").unwrap(), "b");
    assert_eq!(re("b").replace_all("", "x").unwrap(), "");
    assert_eq!(re("^").replace_all("ab", "^").unwrap(), "^ab");
}

#[test]
fn replace_expands_the_capture_group_references_the_official_runtime_expands() {
    let re = |p: &str| Regex::new(p).unwrap();
    // Recorded against the official emulator: `'abc'.replace('(a)(b)', '$2$1') == 'bac'`
    // is true and the `\2\1` spelling is false.
    assert_eq!(re("(a)(b)").replace_all("abc", "$2$1").unwrap(), "bac");
    assert_eq!(
        re("(a)(b)").replace_all("abc", "\\2\\1").unwrap(),
        "\\2\\1c"
    );
    assert_eq!(re("a").replace_all("a", "$0$0").unwrap(), "aa");
    assert_eq!(re("(a)").replace_all("ab", "[$1]").unwrap(), "[a]b");
    assert_eq!(re("a").replace_all("a", "$$").unwrap(), "$");
    // A group that never participated expands to nothing, and a reference past the last
    // group is dropped rather than raising.
    assert_eq!(re("(a)|(b)").replace_all("a", "<$2>").unwrap(), "<>");
    assert_eq!(re("a").replace_all("a", "$7").unwrap(), "");
}

#[test]
fn replacement_group_reference_overflow_is_an_absent_group() {
    let regex = Regex::new("(a)").unwrap();
    assert_eq!(
        regex
            .replace_all("a", "before$999999999999999999999999999999after")
            .unwrap(),
        "beforeafter"
    );
    assert_eq!(
        regex
            .replace_all("a", "$$999999999999999999999999999999")
            .unwrap(),
        "$999999999999999999999999999999"
    );
    assert_eq!(regex.replace_all("a", "$x").unwrap(), "$x");
}

#[test]
fn deterministic_dot_alternatives_respect_newline_mode() {
    assert!(!Regex::new("(?:.|x)").unwrap().is_full_match("\n").unwrap());
    assert!(Regex::new("(?s)(?:.|x)")
        .unwrap()
        .is_full_match("\n")
        .unwrap());
    assert!(Regex::new("(?:.|x)").unwrap().is_full_match("q").unwrap());
}

#[test]
fn inline_flags_and_named_classes_behave_as_the_official_runtime_records_them() {
    let full = |p: &str, s: &str| Regex::new(p).unwrap().is_full_match(s).unwrap();
    assert!(full("(?i)abc", "ABC"));
    assert!(!full("abc", "ABC"));
    assert!(full("(?i)[a-z]+", "ABC"), "case folding reaches classes");
    assert!(full("(?s)a.b", "a\nb"));
    assert!(Regex::new("(?m)a").is_ok());
    assert!(Regex::new("(?U)a").is_ok());
    assert!(full("(?i:a)", "A"));
    assert!(!full("(?i-i:a)", "A"));
    assert!(!full("a.b", "a\nb"));
    assert!(full("[[:digit:]]+", "123"));
    assert!(!full("[[:digit:]]+", "abc"));
    assert!(full("[[:alpha:][:digit:]]+", "a1"));
    assert!(full("\\p{Lu}", "A"));
    assert!(!full("\\p{Lu}", "a"));
    assert!(full("\\x41", "A"));
    assert!(full("\\x{1F600}", "\u{1F600}"));
    assert!(full("a\\sb", "a b"));
    assert!(Regex::new("[[:bogus:]]").is_err());
    assert!(Regex::new("\\p{Bogus}").is_err());
}

#[test]
fn null_escape_matches_u0000_and_nothing_else() {
    let null = Regex::new("\\0").unwrap();
    assert!(null.is_full_match("\0").unwrap());
    assert!(!null.is_full_match("0").unwrap());
    assert!(!null.is_full_match("\\0").unwrap());
}

#[test]
fn null_escape_works_in_groups_quantifiers_and_character_classes() {
    assert!(full("(\\0)+", "\0\0"));
    assert!(full("[\\0]", "\0"));
    assert!(!full("[\\0]", "0"));
    assert!(full("[^\\0]", "0"));
    assert!(!full("[^\\0]", "\0"));
}

#[test]
fn zero_prefixed_octal_escapes_follow_official_regex_boundaries() {
    assert!(full("\\00", "\0"));
    assert!(full("\\000", "\0"));
    assert!(full("\\0000", concat!("\0", "0")));
    assert!(full("\\01", "\u{1}"));
    assert!(full("\\001", "\u{1}"));
    assert!(full("\\011", "\t"));
    assert!(full("\\08", concat!("\0", "8")));
    assert!(full("\\09", concat!("\0", "9")));
}

#[test]
fn backreferences_one_through_nine_remain_compile_errors() {
    for digit in '1'..='9' {
        let backreference = format!("\\{digit}");
        assert!(Regex::new(&backreference).is_err(), "{backreference}");
        let class_backreference = format!("[\\{digit}]");
        assert!(
            Regex::new(&class_backreference).is_err(),
            "{class_backreference}"
        );
    }
}

#[test]
fn replace_budget_is_shared_across_all_scan_positions() {
    let input = "a".repeat(210_000);
    let error = Regex::new("z")
        .unwrap()
        .replace_all(&input, "x")
        .unwrap_err();
    let RegexRuntimeError::StepBudgetExceeded { current, maximum } = error else {
        panic!("unexpected runtime error: {error}");
    };
    assert!(current > maximum);
    assert_eq!(
        error.to_string(),
        format!("regular expression step budget exceeded: {current} > {maximum}")
    );
}

#[test]
fn deep_linear_matches_fail_within_a_small_thread_stack() {
    const CHILD_ENV: &str = "FIREEMU_REGEX_SMALL_STACK_CHILD";
    if std::env::var_os(CHILD_ENV).is_some() {
        let result = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(|| {
                let at_limit = format!("{}a{}", "(".repeat(8), ")".repeat(8));
                assert!(Regex::new(&at_limit).unwrap().is_full_match("a").unwrap());
                let above_limit = format!("{}a{}", "(".repeat(9), ")".repeat(9));
                assert_eq!(
                    Regex::new(&above_limit).unwrap_err().to_string(),
                    "invalid regular expression: pattern nesting too deep"
                );
                let nested = format!("{}a{}", "(".repeat(1_000), ")".repeat(1_000));
                assert_eq!(
                    Regex::new(&nested).unwrap_err().to_string(),
                    "invalid regular expression: pattern nesting too deep"
                );

                let input = "a".repeat(10_000);
                assert!(Regex::new("a*").unwrap().is_full_match(&input).unwrap());
                let literal = "a".repeat(1_000);
                assert!(Regex::new(&literal)
                    .unwrap()
                    .is_full_match(&literal)
                    .unwrap());
                assert!(Regex::new("(ab)*")
                    .unwrap()
                    .is_full_match(&"ab".repeat(1_000))
                    .unwrap());
                assert!(Regex::new("(a|b)*").unwrap().is_full_match(&input).unwrap());

                let matcher = Regex::new("(a|aa)*b").unwrap();
                assert!(!matcher.is_full_match(&input).unwrap());
                assert_eq!(matcher.replace_all(&input, "x").unwrap(), input);

                let heavy = Regex::new("(?:.*a){25}b").unwrap();
                let long_input = "a".repeat(10_000);
                assert!(matches!(
                    heavy.is_full_match(&long_input),
                    Err(RegexRuntimeError::StepBudgetExceeded { current, maximum })
                        if current > maximum
                ));
                assert!(matches!(
                    heavy.replace_all(&long_input, "x"),
                    Err(RegexRuntimeError::StepBudgetExceeded { current, maximum })
                        if current > maximum
                ));
            })
            .unwrap()
            .join();
        assert!(result.is_ok(), "small-stack matcher thread panicked");
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "deep_linear_matches_fail_within_a_small_thread_stack",
        ])
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child status: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn capture_snapshot_work_is_bounded_before_candidates_accumulate() {
    let pattern = format!("{}a*", "()".repeat(1_000));
    let error = Regex::new(&pattern)
        .unwrap()
        .is_full_match(&"a".repeat(250))
        .unwrap_err();
    assert!(matches!(
        error,
        RegexRuntimeError::StepBudgetExceeded { current, maximum } if current > maximum
    ));
}

#[test]
fn matcher_uses_compile_time_structure_metadata_and_skips_group_free_capture_copies() {
    let diagnostics = Regex::new("^(?:a|b)+$")
        .unwrap()
        .full_match_diagnostics("abba");

    assert_eq!(diagnostics.result, Ok(true));
    assert_eq!(diagnostics.structure_nodes_visited, 0, "{diagnostics:?}");
    assert_eq!(diagnostics.capture_slots_copied, 0, "{diagnostics:?}");
    assert!(diagnostics.charged_steps > 0, "{diagnostics:?}");
}

#[test]
fn compile_nesting_preflight_ignores_escaped_and_class_parentheses() {
    assert!(Regex::new(&"\\(".repeat(20))
        .unwrap()
        .is_full_match(&"(".repeat(20))
        .unwrap());
    assert!(Regex::new("[[:alpha:](((((((((]").is_ok());
    assert!(Regex::new("[](((((((((]")
        .unwrap()
        .is_full_match("]")
        .unwrap());
    assert!(Regex::new("[^](((((((((]")
        .unwrap()
        .is_full_match("a")
        .unwrap());

    for class in [
        "[^]x]",
        r"[\]]",
        "[[:alpha:]]",
        "[abcdefghij[:alpha:]]",
        "[[:alpha]",
    ] {
        let above_limit = format!("{class}{}a{}", "(".repeat(9), ")".repeat(9));
        assert_eq!(
            Regex::new(&above_limit).unwrap_err().to_string(),
            "invalid regular expression: pattern nesting too deep"
        );
    }

    let nested_non_capturing = format!("{}a{}", "(?:".repeat(8), ")".repeat(8));
    assert!(Regex::new(&nested_non_capturing)
        .unwrap()
        .is_full_match("a")
        .unwrap());

    let sequential = "(a)".repeat(9);
    assert!(Regex::new(&sequential)
        .unwrap()
        .is_full_match(&"a".repeat(9))
        .unwrap());
}

#[test]
fn deterministic_groups_and_lazy_repeats_avoid_recursive_or_eager_work() {
    let captures = Regex::new("(a)(b)(c)(d)(e)(f)(g)(h)").unwrap();
    assert_eq!(
        captures
            .replace_all("abcdefgh", "$8$7$6$5$4$3$2$1")
            .unwrap(),
        "hgfedcba"
    );
    assert_eq!(
        Regex::new("(a)(b|c)")
            .unwrap()
            .replace_all("ab", "$1$2")
            .unwrap(),
        "ab"
    );
    assert!(Regex::new("(a|b)*")
        .unwrap()
        .is_full_match(&"ab".repeat(500))
        .unwrap());
    assert_eq!(
        Regex::new("(?:(?:a)|b)*").unwrap().is_full_match("aaaaaaa"),
        Ok(true)
    );
    assert_eq!(Regex::new("a|").unwrap().is_full_match(""), Ok(true));
    assert_eq!(
        Regex::new("((a)|ab)c")
            .unwrap()
            .replace_all("abc", "<$1><$2>"),
        Ok("<ab><>".to_owned())
    );
    assert_eq!(
        Regex::new("(?:(a)(b|bb)d|abc)")
            .unwrap()
            .replace_all("abc", "<$1><$2>"),
        Ok("<><>".to_owned())
    );
    assert_eq!(
        Regex::new("(a|aa){1}").unwrap().replace_all("a", "X"),
        Ok("X".to_owned())
    );
    assert_eq!(
        Regex::new("(a|)*").unwrap().replace_all("", "X"),
        Ok("X".to_owned())
    );
    assert_eq!(Regex::new("(a+)+?").unwrap().is_full_match(""), Ok(false));
    assert_eq!(Regex::new("a{1}?").unwrap().is_full_match("a"), Ok(true));
    assert_eq!(Regex::new("a{2}?").unwrap().is_full_match("a"), Ok(false));
    assert_eq!(Regex::new("a{0}?").unwrap().is_full_match("a"), Ok(false));
    assert_eq!(Regex::new("(?:)*?a").unwrap().is_full_match("b"), Ok(false));
    assert_eq!(
        Regex::new("a{0,1}?b").unwrap().is_full_match("aab"),
        Ok(false)
    );
    assert!(!Regex::new("(a|aa){1,2}")
        .unwrap()
        .is_full_match("aaaaa")
        .unwrap());

    let input = "a".repeat(1_000);
    let expected = format!("{}x", "xa".repeat(1_000));
    assert_eq!(
        Regex::new("a*?").unwrap().replace_all(&input, "x").unwrap(),
        expected
    );
}

#[test]
fn a_repetition_below_its_minimum_may_take_an_empty_iteration() {
    // RE2, ECMAScript and the Realtime Database emulator's automaton agree: an iteration that
    // matches nothing still counts toward the minimum, so `(.*){2}` matches one character.
    assert!(full("^(.*){2}$", "y"));
    assert!(full("^(.*|-b*a){2}$", "y"));
    assert!(full("^(a*)+$", ""));
    assert!(full("^(a|)+$", ""));
    assert!(full("^(a*){3}b$", "ab"));
    assert!(full("^(a*){2,3}$", ""));
    assert!(!full("^(a*){2}$", "b"));
    // Fixed-width iterations that are empty count too.
    assert!(full("^(){2}$", ""));
    assert!(full("^a(){2}$", "a"));
    assert!(full("^($)+$", ""));
    assert!(full("^(^)+a$", "a"));
    // Lazy repetitions alike.
    assert!(full("^(){2}?$", ""));
    assert!(full("^(.*){2}?$", "y"));
    assert!(full("^(a*)+?$", ""));
    assert!(full("^($){2,}?$", ""));
    // An empty iteration can be needed where a non-empty one is also possible.
    assert!(full("^(a|){3}a$", "aa"));
    assert!(!full("^(a|){3}a$", "aaaaa"));
    // Above the minimum an empty iteration adds nothing and is not taken.
    assert!(full("^(a*)*$", ""));
    assert!(full("^(a*)*$", "aaa"));
    assert!(!full("^(a*)*$", "aab"));
}

/// Where an inline flag sits around two atoms `A` and `B` (a comma keeps them apart), and
/// which of them it covers (RE2: `(?f)` holds to the end of its group, `(?f:...)` within the
/// group).
const FLAG_FORMS: [(&str, &str, bool, bool); 7] = [
    ("bare_start", "(?f)A,B", true, true),
    ("bare_mid", "A,(?f)B", false, true),
    ("group_second", "A,(?f:B)", false, true),
    ("group_first", "(?f:A),B", true, false),
    ("bare_in_group", "(?:(?f)A),B", true, false),
    ("negated_bare", "(?f)A(?-f),B", true, false),
    ("negated_group", "(?f)A,(?-f:B)", true, false),
];

/// One atom of a scope row: its pattern text, a subject character it matches without the
/// flag, and one it matches only under the flag.
type ScopeAtom = (&'static str, char, char);

/// Every row of the scope model (flag x form x leaf x repeat, 42 rows): an atom is read under
/// the flag exactly when the form covers it, for every combination of plain and flag-only
/// subject characters.
#[test]
fn inline_flags_hold_within_their_scope() {
    let leaves: [(&str, &str, ScopeAtom, ScopeAtom); 3] = [
        ("i", "char", ("a", 'a', 'A'), ("b", 'b', 'B')),
        ("i", "class", ("[a-c]", 'a', 'A'), ("[x-z]", 'x', 'X')),
        ("s", "dot", (".", 'q', '\n'), (".", 'q', '\n')),
    ];
    let mut rows = 0;
    for (flag, leaf, first, second) in leaves {
        for (form, template, first_covered, second_covered) in FLAG_FORMS {
            for repeat in ["", "+"] {
                rows += 1;
                let pattern = template
                    .replace('f', flag)
                    .replace('A', &format!("{}{repeat}", first.0))
                    .replace('B', &format!("{}{repeat}", second.0));
                let copies = if repeat.is_empty() { 1 } else { 2 };
                for first_needs_flag in [false, true] {
                    for second_needs_flag in [false, true] {
                        let pick = |atom: ScopeAtom, needs_flag: bool| {
                            let character = if needs_flag { atom.2 } else { atom.1 };
                            // Under a repeat the plain character comes first, so the flag
                            // must still hold on a later round.
                            let mut text = String::new();
                            for copy in 0..copies {
                                text.push(if copy == 0 { atom.1 } else { character });
                            }
                            if copies == 1 {
                                text = character.to_string();
                            }
                            text
                        };
                        let subject = format!(
                            "{},{}",
                            pick(first, first_needs_flag),
                            pick(second, second_needs_flag)
                        );
                        let expected = (!first_needs_flag || first_covered)
                            && (!second_needs_flag || second_covered);
                        assert_eq!(
                            full(&pattern, &subject),
                            expected,
                            "{flag} {form} {leaf} repeat={repeat:?}: {pattern:?} on {subject:?}"
                        );
                    }
                }
            }
        }
    }
    assert_eq!(rows, 42);
}

/// A flag set in one alternative holds for the later alternatives of the same group (RE2: to
/// the end of the group), and a group restores the flags it found when it closes.
#[test]
fn inline_flags_do_not_leak_out_of_their_group() {
    for (pattern, subject, expected) in [
        ("(?:(?i)a|b)+", "Aab", true),
        ("(?:(?i)a|b)+", "AaB", true),
        ("(?:a|(?i)b)+", "aB", true),
        ("(?:a|(?i)b)+", "AB", false),
        ("(?:(?i)a|(?-i)b)c", "AC", false),
        ("(?:(?i)a|(?-i)b)c", "Ac", true),
        // Whole-pattern flags behave as before, through the single-character fast paths too.
        ("(?i)(?:a|b|c)*", "CCC", true),
        (r"(?i)[\x61-\x63]+", "ABC", true),
        (r"(?i:[\x61-\x63])+[a-c]", "ABC", false),
        ("((?i)a)b", "Ab", true),
        ("((?i)a)b", "AB", false),
        ("(?i:a(?-i:b)c)d", "AbCd", true),
        ("(?i:a(?-i:b)c)d", "ABCd", false),
        ("(?i:a(?-i:b)c)d", "AbCD", false),
        ("(?is:a.)b.", "A\nbq", true),
        ("(?is:a.)b.", "A\nb\n", false),
        ("(?i)(?s:.)a.", "\nAq", true),
        ("(?i)(?s:.)a.", "\nA\n", false),
        ("(?i)[^a]", "A", false),
        ("x(?i:[^a])", "xA", false),
        ("(?i:x)[^a]", "XA", true),
    ] {
        assert_eq!(
            full(pattern, subject),
            expected,
            "{pattern:?} on {subject:?}"
        );
    }
}

mod scoped_flag_properties {
    use super::full;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// `(?i:S)T` matches exactly the texts whose head is `S` up to ASCII case and whose
        /// tail is `T` itself.
        #[test]
        fn a_scoped_case_flag_folds_only_its_group(
            head in "[a-c]{1,4}",
            tail in "[a-cA-C]{1,4}",
            subject in "[a-cA-C]{2,8}",
            derive in any::<bool>(),
            mask in any::<u8>(),
        ) {
            // Half the cases derive the subject from the pattern so that matches are common.
            let subject = if derive {
                let folded: String = head
                    .chars()
                    .enumerate()
                    .map(|(index, c)| if mask >> (index % 8) & 1 == 1 { c.to_ascii_uppercase() } else { c })
                    .collect();
                format!("{folded}{tail}")
            } else {
                subject
            };
            let expected = subject.len() == head.len() + tail.len()
                && subject[..head.len()].eq_ignore_ascii_case(&head)
                && subject[head.len()..] == tail;
            prop_assert_eq!(full(&format!("(?i:{head}){tail}"), &subject), expected);
            // The mirrored scope: only the tail folds.
            let mirrored = subject.len() == head.len() + tail.len()
                && subject[..head.len()] == head
                && subject[head.len()..].eq_ignore_ascii_case(&tail);
            prop_assert_eq!(full(&format!("{head}(?i:{tail})"), &subject), mirrored);
        }
    }
}

/// Compiled patterns compare by what they match: the flags in force at a leaf are part of it,
/// and a leaf written without flags carries none.
#[test]
fn compiled_patterns_compare_their_flags_and_groups() {
    let compile = |pattern: &str| Regex::new(pattern).unwrap();
    assert_eq!(compile("a(?i:b)"), compile("a(?i:b)"));
    assert_ne!(compile("(?i)a"), compile("a"));
    assert_ne!(compile("(?i:a)"), compile("(?s:a)"));
    assert_ne!(compile("(?:a)"), compile("(?:b)"));
    assert_ne!(compile("(a)"), compile("(?:a)"));
    assert!(!format!("{:?}", compile("a.[b](?-i:c)")).contains("Flagged"));
    assert!(format!("{:?}", compile("(?i)a")).contains("Flagged"));
}

#[test]
fn case_insensitive_uses_unicode_simple_case_folding_orbits() {
    // Issue regression: S / s / long s (U+017F) equivalence class.
    assert!(full("(?i)s", "\u{017f}"));
    assert!(full("(?i)S", "\u{017f}"));
    assert!(full("(?i)\u{017f}", "s"));
    assert!(full("(?i)\u{017f}", "S"));
    assert!(!full("(?i)[^s]", "\u{017f}"));
    assert!(!full("(?i)[^S]", "\u{017f}"));
    assert!(!full("(?i)[^\u{017f}]", "s"));
    assert!(full("(?i)[a-z]", "\u{017f}"));
    assert!(!full("(?i)[^a-z]", "\u{017f}"));

    // K / k / Kelvin sign (U+212A) equivalence class.
    assert!(full("(?i)k", "\u{212a}"));
    assert!(full("(?i)\u{212a}", "k"));
    assert!(full("(?i)\u{212a}", "K"));
    assert!(!full("(?i)[^k]", "\u{212a}"));
    assert!(full("(?i)[a-z]", "\u{212a}"));
    assert!(!full("(?i)[^a-z]", "\u{212a}"));

    // Alternating pair run (Latin Extended-A: Ā U+0100 / ā U+0101, distinct from Ă U+0102).
    assert!(full("(?i)\u{0100}", "\u{0101}"));
    assert!(full("(?i)\u{0101}", "\u{0100}"));
    assert!(!full("(?i)\u{0100}", "\u{0102}"));
    assert!(!full("(?i)\u{0101}", "\u{0102}"));

    // Greek sigma 3-way orbit: Σ / σ / ς.
    assert!(full("(?i)\u{03c2}", "\u{03a3}"));
    assert!(full("(?i)\u{03c2}", "\u{03c3}"));
    assert!(full("(?i)[\u{03c2}]", "\u{03a3}"));
    assert!(!full("(?i)[^\u{03c2}]", "\u{03a3}"));

    // Full folding (status F: ß -> "SS") is NOT part of RE2 simple case folding.
    assert!(!full("(?i)[S]", "\u{00df}"));
    assert!(!full("(?i)[s]", "\u{00df}"));
    assert!(full("(?i)[^s]", "\u{00df}"));
    assert!(full("(?i)\u{00df}", "\u{1e9e}"));
    assert!(!full("(?i)[^\u{00df}]", "\u{1e9e}"));

    // Negated Unicode named classes fold the positive set before negating, matching RE2.
    assert!(full(r"(?i)\p{Lu}", "a"));
    assert!(!full(r"(?i)\P{Lu}", "a"));
    assert!(!full(r"(?i)\P{Lu}", "A"));
    assert!(full(r"(?i)\p{Lu}", "\u{017f}"));
    assert!(!full(r"(?i)\P{Lu}", "\u{017f}"));
    assert!(full(r"(?i)\p{Ll}", "A"));
    assert!(!full(r"(?i)\P{Ll}", "A"));
    assert!(!full(r"(?i)\P{Ll}", "a"));

    // General Category Lu/Ll excludes Other_Uppercase/Other_Lowercase (e.g. Roman numerals Ⅰ/ⅰ, category Nl).
    assert!(!full(r"(?i)\p{Lu}", "\u{2160}"));
    assert!(full(r"(?i)\P{Lu}", "\u{2160}"));
    assert!(!full(r"(?i)\p{Lu}", "\u{2170}"));
    assert!(full(r"(?i)\P{Lu}", "\u{2170}"));
    assert!(!full(r"(?i)\p{Ll}", "\u{2160}"));
    assert!(full(r"(?i)\P{Ll}", "\u{2160}"));
    assert!(!full(r"(?i)\p{Ll}", "\u{2170}"));
    assert!(full(r"(?i)\P{Ll}", "\u{2170}"));
}

#[test]
fn case_folding_pict_matrix_matches_re2() {
    // Derived from .coverage-ledger/fix+2026-12-17-issues/regex-case-folding.out.tsv (37 rows).
    let cases: &[(&str, &str, bool)] = &[
        // Required seeds + pairwise matrix rows:
        ("(?i)s", "\u{017f}", true), // Literal, CI, AsciiCrossing3, OtherInOrbit
        ("(?i)[^s]", "\u{017f}", false), // NegatedClass, CI, AsciiCrossing3, OtherInOrbit
        ("(?i)[r-t]", "\u{017f}", true), // Range, CI, AsciiCrossing3, OtherInOrbit
        ("(?i)[S-T]", "\u{00df}", false), // Range, CI, FullFoldTrap, OutsideOrbit
        ("(?i)\u{00df}", "\u{1e9e}", true), // Literal, CI, FullFoldTrap, OtherInOrbit
        (r"(?i)\p{Lu}", "\u{017f}", true), // NamedPos, CI, AsciiCrossing3, OtherInOrbit
        (r"(?i)\P{Lu}", "\u{017f}", false), // NamedNeg, CI, AsciiCrossing3, OtherInOrbit
        (r"(?i)\P{Lu}", "a", false), // NamedNeg, CI, AsciiPair, OtherInOrbit
        ("(?i)[\u{03c1}-\u{03c2}]", "\u{03a3}", true), // Range, CI, NonAscii3, OtherInOrbit
        ("s", "\u{017f}", false),    // Literal, CS, AsciiCrossing3, OtherInOrbit
        ("[[:digit:]]", "1", true),  // PosixPos, CS, Singleton, SameChar
        (r"\p{Ll}", "\u{00df}", true), // NamedPos, CS, FullFoldTrap, SameChar
        ("[[:upper:]]", "\u{00df}", false), // PosixPos, CS, FullFoldTrap, OutsideOrbit
        ("(?i)[[:alpha:]]", "\u{03c2}", false), // PosixPos, CI, NonAscii3, SameChar
        ("[[:^alpha:]]", "\u{03c2}", true), // PosixNeg, CS, NonAscii3, OutsideOrbit
        ("[0-2]", "9", false),       // Range, CS, Singleton, OutsideOrbit
        ("(?i)[[:^lower:]]", "\u{1e9e}", true), // PosixNeg, CI, FullFoldTrap, OtherInOrbit
        ("(?i)1", "2", false),       // Literal, CI, Singleton, OutsideOrbit
        (r"\P{Ll}", "\u{03c2}", false), // NamedNeg, CS, NonAscii3, SameChar
        ("a", "a", true),            // Literal, CS, AsciiPair, SameChar
        (r"\P{Nd}", "a", true),      // NamedNeg, CS, Singleton, OutsideOrbit
        ("(?i)[[:^lower:]]", "a", false), // PosixNeg, CI, AsciiPair, SameChar
        ("[[:^digit:]]", "1", false), // PosixNeg, CS, Singleton, SameChar
        (r"(?i)\p{Nd}", "a", false), // NamedPos, CI, Singleton, OutsideOrbit
        ("[^\u{03c2}]", "x", true),  // NegatedClass, CS, NonAscii3, OutsideOrbit
        ("[a-c]", "z", false),       // Range, CS, AsciiPair, OutsideOrbit
        ("(?i)[^\u{00df}]", "\u{00df}", false), // NegatedClass, CI, FullFoldTrap, SameChar
        ("(?i)[[:^lower:]]", "1", true), // PosixNeg, CI, AsciiCrossing3, OutsideOrbit
        ("\u{03c2}", "\u{03a3}", false), // Literal, CS, NonAscii3, OtherInOrbit
        ("(?i)[^1]", "2", true),     // NegatedClass, CI, Singleton, OutsideOrbit
        (r"\p{Lu}", "a", false),     // NamedPos, CS, AsciiPair, OtherInOrbit
        ("[[:upper:]]", "a", false), // PosixPos, CS, AsciiPair, OtherInOrbit
        ("(?i)[^a]", "a", false),    // NegatedClass, CI, AsciiPair, SameChar
        ("[[:lower:]]", "s", true),  // PosixPos, CS, AsciiCrossing3, SameChar
        (r"\p{Lu}", "\u{03c2}", false), // NamedPos, CS, NonAscii3, OtherInOrbit
        ("[0-2]", "1", true),        // Range, CS, Singleton, SameChar
        (r"(?i)\P{Lu}", "1", true),  // NamedNeg, CI, FullFoldTrap, OutsideOrbit
    ];
    for &(pattern, input, expected) in cases {
        assert_eq!(
            full(pattern, input),
            expected,
            "pattern={pattern:?} input={input:?}"
        );
    }
}
