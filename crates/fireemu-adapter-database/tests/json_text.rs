//! JSON text: parsing request bodies and rendering answers the way the official emulator
//! (firebase-database-emulator v4.11.2) renders them. Expected texts are its answers,
//! recorded in the lane's exploration logs.

use fireemu_adapter_database::json_text::{java_double, output_json, parse, render, Style};
use fireemu_core_database::{Format, Json, Limits, Number, Path, ServerValueContext, Tree};

const NOW: ServerValueContext = ServerValueContext { now_millis: 1 };

fn stored(text: &str) -> Tree {
    let mut tree = Tree::new(Limits::default());
    tree.set(&Path::root(), &parse(text).unwrap(), NOW).unwrap();
    tree
}

fn get(tree: &Tree, format: Format, style: Style) -> String {
    render(&output_json(tree.root(), format), style)
}

#[test]
fn parse_keeps_integers_and_doubles() {
    assert_eq!(
        parse("9007199254740993").unwrap(),
        Json::Number(Number::Int(9_007_199_254_740_993))
    );
    assert_eq!(parse("-0").unwrap(), Json::Number(Number::Int(0)));
    assert!(
        matches!(parse("1.5").unwrap(), Json::Number(Number::Double(d)) if (d - 1.5).abs() < f64::EPSILON)
    );
    assert!(matches!(
        parse("12345678901234567890").unwrap(),
        Json::Number(Number::Double(_))
    ));
    assert!(matches!(
        parse("1e300").unwrap(),
        Json::Number(Number::Double(_))
    ));
    assert!(parse("{bad json").is_err());
    assert!(parse("").is_err());
    assert!(parse("1 2").is_err());
}

#[test]
fn doubles_print_in_java_form() {
    let cases = [
        (1e300, "1.0E300"),
        (1.5, "1.5"),
        (-2.5, "-2.5"),
        (1e20, "1.0E20"),
        (1e-5, "1.0E-5"),
        (0.0001, "1.0E-4"),
        (0.001, "0.001"),
        (1e7, "1.0E7"),
        (12_345_678.9, "1.23456789E7"),
        (0.1, "0.1"),
        (1.234_567_890_123_456_7e19, "1.2345678901234567E19"),
        (9_999_999.5, "9999999.5"),
        (-1e-300, "-1.0E-300"),
        (0.0, "0.0"),
        (-0.0, "-0.0"),
        (123.456, "123.456"),
    ];
    for (value, text) in cases {
        assert_eq!(java_double(value), text, "{value:e}");
    }
}

#[test]
fn compact_output_orders_keys_like_the_server() {
    let tree = stored(r#"{"z":1,"-1":2,"01":3,"1":4,"a":5,".priority":"p"}"#);
    assert_eq!(
        get(&tree, Format::Export, Style::Compact),
        r#"{"-1":2,"1":4,"01":3,".priority":"p","a":5,"z":1}"#
    );
    assert_eq!(
        get(&tree, Format::Plain, Style::Compact),
        r#"{"-1":2,"1":4,"01":3,"a":5,"z":1}"#
    );
}

#[test]
fn numbers_and_strings_render_like_the_server() {
    let tree = stored(
        r#"{"b":1.5,"c":9007199254740993,"e":1e300,"f":12345678901234567890,"s":"\u0000x😀\"/"}"#,
    );
    assert_eq!(
        get(&tree, Format::Plain, Style::Compact),
        r#"{"b":1.5,"c":9007199254740993,"e":1.0E300,"f":1.2345678901234567E19,"s":"\u0000x😀\"/"}"#
    );
}

#[test]
fn usize_max_child_key_renders_as_an_object() {
    let text = format!(r#"{{"{}":"child"}}"#, usize::MAX);
    assert_eq!(get(&stored(&text), Format::Plain, Style::Compact), text);
}

#[test]
fn integer_keyed_children_render_as_arrays_when_dense_enough() {
    assert_eq!(
        get(
            &stored(r#"["a","b",null,"d"]"#),
            Format::Plain,
            Style::Compact
        ),
        r#"["a","b",null,"d"]"#
    );
    assert_eq!(
        get(
            &stored(r#"{"0":"a","3":"d"}"#),
            Format::Plain,
            Style::Compact
        ),
        r#"["a",null,null,"d"]"#
    );
    assert_eq!(
        get(
            &stored(r#"{"0":"a","4":"d"}"#),
            Format::Plain,
            Style::Compact
        ),
        r#"{"0":"a","4":"d"}"#
    );
    assert_eq!(
        get(
            &stored(r#"{"01":"a","1":"d"}"#),
            Format::Plain,
            Style::Compact
        ),
        r#"{"1":"d","01":"a"}"#
    );
    assert_eq!(
        get(
            &stored(r#"{"2":{"h":5},"10":{"h":5}}"#),
            Format::Plain,
            Style::Compact
        ),
        r#"{"2":{"h":5},"10":{"h":5}}"#
    );
    let prioritized = stored(r#"{"l":{"0":{".value":"a",".priority":1},"1":"b"}}"#);
    assert_eq!(
        get(&prioritized, Format::Export, Style::Compact),
        r#"{"l":[{".value":"a",".priority":1.0},"b"]}"#
    );
    assert_eq!(
        get(&prioritized, Format::Plain, Style::Compact),
        r#"{"l":["a","b"]}"#
    );
}

#[test]
fn an_array_with_its_own_priority_stays_an_object_in_the_export() {
    let tree = stored(r#"{"l":{"0":"a",".priority":2}}"#);
    assert_eq!(
        get(&tree, Format::Export, Style::Compact),
        r#"{"l":{"0":"a",".priority":2.0}}"#
    );
    assert_eq!(get(&tree, Format::Plain, Style::Compact), r#"{"l":["a"]}"#);
}

#[test]
fn pretty_output_follows_the_server_layout() {
    let tree = stored(r#"{"w":3,"x":1,"y":{"z":"t"}}"#);
    assert_eq!(
        get(&tree, Format::Plain, Style::Pretty),
        "{\n  \"w\" : 3,\n  \"x\" : 1,\n  \"y\" : {\n    \"z\" : \"t\"\n  }\n}"
    );
    let tree = stored(r#"{"l":["a",{"b":1}]}"#);
    assert_eq!(
        get(&tree, Format::Plain, Style::Pretty),
        "{\n  \"l\" : [ \"a\", {\n    \"b\" : 1\n  } ]\n}"
    );
    assert_eq!(
        get(&stored("[1,[2,3]]"), Format::Plain, Style::Pretty),
        "[ 1, [ 2, 3 ] ]"
    );
    assert_eq!(
        render(
            &Json::Object(std::collections::BTreeMap::default()),
            Style::Pretty
        ),
        "{ }"
    );
    assert_eq!(render(&Json::Array(vec![]), Style::Pretty), "[ ]");
    assert_eq!(render(&Json::Null, Style::Pretty), "null");
    assert_eq!(output_json(None, Format::Plain), Json::Null);
}

#[test]
fn the_parser_follows_the_json_grammar() {
    use fireemu_adapter_database::json_parse::parse_with_keys;
    for bad in [
        "01",
        "1.",
        ".5",
        "-",
        "1e",
        "+1",
        "[1,]",
        "{\"a\":1,}",
        "{a:1}",
        "'a'",
        "\"\\x\"",
        "\"a\nb\"",
        "nul",
        "tru",
        "[",
        "{",
        "\"\\ud83d\"",
        "\"\\ud83dx\"",
        "{\"a\" 1}",
        "[1 2]",
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert_eq!(parse(" \t\r\n[ ]\n").unwrap(), Json::Array(vec![]));
    assert_eq!(
        parse(r#""\"\\\/\b\f\n\r\t\u00e9\ud83d\ude00""#).unwrap(),
        Json::String("\"\\/\u{8}\u{c}\n\r\té\u{1F600}".to_owned())
    );
    assert_eq!(
        parse(r#"{"a":1,"a":2}"#).unwrap(),
        Json::object([("a", Json::int(2))])
    );
    assert_eq!(
        parse("-9223372036854775808").unwrap(),
        Json::Number(Number::Int(i64::MIN))
    );
    assert!(matches!(
        parse("9223372036854775808").unwrap(),
        Json::Number(Number::Double(_))
    ));
    assert!(
        matches!(parse("2.5E-3").unwrap(), Json::Number(Number::Double(d)) if (d - 0.0025).abs() < 1e-18)
    );
    let deep = format!("{}{}", "[".repeat(600), "]".repeat(600));
    assert!(parse(&deep).is_err());
    let fine = format!("{}{}", "[".repeat(100), "]".repeat(100));
    assert!(parse(&fine).is_ok());

    let (_, keys) = parse_with_keys("{\"a\":{\n  \"bé\" : [ {\"c\":1} ] }}").unwrap();
    let found: Vec<(String, usize, usize, usize)> = keys
        .into_iter()
        .map(|k| (k.key, k.line, k.column, k.depth))
        .collect();
    // The depth counts the objects and arrays around the key's object.
    assert_eq!(
        found,
        vec![
            ("a".to_owned(), 1, 2, 0),
            ("bé".to_owned(), 2, 3, 1),
            ("c".to_owned(), 2, 13, 3)
        ]
    );
}

#[test]
fn nesting_is_limited_for_arrays_and_objects_alike() {
    let arrays = |k: usize| format!("{}{}", "[".repeat(k), "]".repeat(k));
    let objects = |k: usize| format!("{}1{}", "{\"a\":".repeat(k), "}".repeat(k));
    // The outermost value is level 0; 512 levels below it are read.
    assert!(parse(&arrays(513)).is_ok());
    assert!(parse(&arrays(514)).is_err());
    assert!(parse(&objects(512)).is_ok());
    assert!(parse(&objects(513)).is_err());
    assert!(parse(&objects(600)).is_err());
}

#[test]
fn integral_doubles_keep_their_point_zero() {
    assert_eq!(java_double(1234.0), "1234.0");
    assert_eq!(java_double(100.0), "100.0");
    assert_eq!(java_double(-5.0), "-5.0");
}

#[test]
fn a_sparse_index_key_stays_an_object() {
    assert_eq!(
        get(&stored(r#"{"2":"x"}"#), Format::Plain, Style::Compact),
        r#"{"2":"x"}"#
    );
    assert_eq!(
        get(&stored(r#"{"1":"x"}"#), Format::Plain, Style::Compact),
        r#"[null,"x"]"#
    );
    assert_eq!(
        get(&stored(r#"{"0":"x"}"#), Format::Plain, Style::Compact),
        r#"["x"]"#
    );
    assert_eq!(
        get(
            &stored(r#"{"0":"x","2":"y"}"#),
            Format::Plain,
            Style::Compact
        ),
        r#"["x",null,"y"]"#
    );
}

#[test]
fn java_double_is_total() {
    assert_eq!(java_double(f64::INFINITY), "Infinity");
    assert_eq!(java_double(f64::NEG_INFINITY), "-Infinity");
    assert_eq!(java_double(f64::NAN), "NaN");
}

#[test]
fn out_of_range_numbers_parse_as_infinity_strings() {
    let huge = format!("1{}", "0".repeat(400));
    assert_eq!(parse(&huge).unwrap(), Json::string("Infinity"));
    assert_eq!(
        parse(&format!("-{huge}")).unwrap(),
        Json::string("-Infinity")
    );
    assert_eq!(parse("1e400").unwrap(), Json::string("Infinity"));
    assert_eq!(parse("-1e400").unwrap(), Json::string("-Infinity"));
    // An underflow is an ordinary zero.
    assert_eq!(parse("1e-400").unwrap(), Json::Number(Number::Int(0)));
}

#[test]
fn a_namespace_belongs_to_the_project_it_names() {
    use fireemu_adapter_database::namespace::project_of;
    assert_eq!(project_of("demo-default-rtdb"), "demo");
    assert_eq!(project_of("demo"), "demo");
    assert_eq!(project_of("demo-other"), "demo-other");
    assert_eq!(project_of("-default-rtdb"), "-default-rtdb");
}

/// Every row of `fixtures/java-double-official-emulator-4.11.2.tsv` (the official emulator on
/// loopback under JDK 21, 2026-12-11, written by `tools/rtdb-java-double/record.py`): the number
/// PUT as the body and the number GET answers, read and written through the same path as REST.
#[test]
fn doubles_read_back_as_the_official_emulator_writes_them() {
    let rows = include_str!("fixtures/java-double-official-emulator-4.11.2.tsv");
    let mut checked = 0;
    let mut wrong = Vec::new();
    for line in rows.lines().filter(|line| !line.starts_with('#')) {
        let (sent, want) = line.split_once('\t').expect("two columns");
        let got = get(&stored(sent), Format::Plain, Style::Compact);
        if got != want {
            wrong.push(format!("{sent}: want {want}, got {got}"));
        }
        checked += 1;
    }
    assert!(checked > 12000, "{checked} rows");
    assert!(
        wrong.is_empty(),
        "{} of {checked}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The two ways the shortest digits alone are not Java's: a double one digit would do is
/// written with the nearest two digits, and of two decimals as near the even one is taken.
#[test]
fn java_writes_two_digits_at_least_and_breaks_ties_to_even() {
    let cases = [
        (f64::from_bits(1), "4.9E-324"),
        (-f64::from_bits(1), "-4.9E-324"),
        (f64::from_bits(2), "9.9E-324"),
        (f64::from_bits(3), "1.5E-323"),
        (f64::from_bits(4), "2.0E-323"),
        (f64::from_bits(5), "2.5E-323"),
        (f64::from_bits(8), "4.0E-323"),
        (f64::from_bits(20), "9.9E-323"),
        (1e-323, "9.9E-324"),
        (1e23, "1.0E23"),
        // 1e15 + 0.25 lies halfway between ...0.2 and ...0.3; 1e15 + 0.75 between ...0.7 and ...0.8.
        (1e15 + 0.25, "1.0000000000000002E15"),
        (-(1e15 + 0.25), "-1.0000000000000002E15"),
        (1e15 + 0.75, "1.0000000000000008E15"),
        (2e-3, "0.002"),
        (5.0, "5.0"),
    ];
    for (value, text) in cases {
        assert_eq!(java_double(value), text, "{value:e}");
    }
}

/// Every row of the PICT table `fixtures/java-double.pict.tsv` (sign, layout, length of the
/// shortest digits, a tie between two decimals as near, subnormal or not) has at least one
/// recorded double of that kind in the official emulator's table, which the test above checks.
#[test]
fn the_recorded_doubles_cover_every_pict_row() {
    let digits_of = |text: &str| -> String {
        let mantissa = text
            .trim_start_matches('-')
            .split(['e', 'E'])
            .next()
            .unwrap_or("");
        let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
        digits
            .trim_start_matches('0')
            .trim_end_matches('0')
            .to_owned()
    };
    let mut kinds = std::collections::HashSet::new();
    let rows = include_str!("fixtures/java-double-official-emulator-4.11.2.tsv");
    for line in rows.lines().filter(|line| !line.starts_with('#')) {
        let (sent, _official) = line.split_once('\t').expect("two columns");
        let value: f64 = sent.parse().expect("a double");
        let magnitude = value.abs();
        let shortest = digits_of(&format!("{magnitude:e}"));
        let digits = match shortest.len() {
            1 => "one",
            17 => "seventeen",
            _ => "few",
        };
        let tie = if shortest_tie(magnitude) {
            "even_tie"
        } else {
            "none"
        };
        let layout = if magnitude < 1e-3 {
            "sci_small"
        } else if magnitude < 1e7 {
            "plain"
        } else {
            "sci_large"
        };
        let sign = if value < 0.0 { "neg" } else { "pos" };
        let range = if magnitude < f64::MIN_POSITIVE {
            "subnormal"
        } else {
            "normal"
        };
        kinds.insert([sign, layout, digits, tie, range].join("\t"));
    }
    let table = include_str!("fixtures/java-double.pict.tsv");
    let missing: Vec<&str> = table
        .lines()
        .skip(1)
        .map(str::trim_end)
        .filter(|row| !kinds.contains(*row))
        .collect();
    assert!(
        missing.is_empty(),
        "no recorded double for:\n{}",
        missing.join("\n")
    );
}

/// Every double one digit reads back to (the double nearest `d`e`n` for each digit and
/// exponent): Java writes the nearest two-digit decimal, which always reads back, and it is the
/// single digit and a zero but for eight subnormal doubles (Java's texts, JDK 21).
#[test]
fn one_digit_doubles_take_the_nearest_two_digits_java_takes() {
    let mut seen = std::collections::HashSet::new();
    let mut other_than_a_zero = Vec::new();
    for exponent in -325..=308 {
        for digit in 1..=9 {
            let value: f64 = format!("{digit}e{exponent}").parse().unwrap();
            // A digit and an exponent that read back to a double are one digit that does.
            if value == 0.0 || value.is_infinite() || !seen.insert(value.to_bits()) {
                continue;
            }
            let text = java_double(value);
            assert_eq!(text.parse::<f64>(), Ok(value), "{text} reads back");
            // The whole text: plain as Rust's `{:?}` writes the one digit, otherwise the nearest
            // two digits (`{:.1e}` rounds correctly).
            let want = if (1e-3..1e7).contains(&value) {
                format!("{value:?}")
            } else {
                format!("{value:.1e}").replace('e', "E")
            };
            assert_eq!(text, want, "{digit}e{exponent}");
            let mantissa = text.split('E').next().unwrap();
            if !mantissa.ends_with(".0") && !mantissa.starts_with("0.") {
                other_than_a_zero.push(text);
            }
        }
    }
    assert_eq!(seen.len(), 5681, "the doubles one digit reads back to");
    assert_eq!(
        other_than_a_zero,
        [
            "4.9E-324", "9.9E-324", "4.9E-323", "5.9E-323", "6.9E-323", "7.9E-323", "8.9E-323",
            "9.9E-323"
        ]
    );
}

/// Every line of a table `tools/rtdb-java-double/JavaDoubles.java` writes with a JDK (the bits
/// of a double and Java's `Double.toString` of it): 3.2 million doubles, too many to check in,
/// so the table is made when needed (after a `serde_json` update, say) and named by
/// `JAVA_DOUBLES`. All matched JDK 21 on 2026-12-11.
#[test]
#[ignore = "needs a table written by a JDK: see tools/rtdb-java-double/JavaDoubles.java"]
fn java_double_matches_the_jdk() {
    let path = std::env::var("JAVA_DOUBLES").expect("JAVA_DOUBLES names the table");
    let table = std::fs::read_to_string(path).expect("the table reads");
    let mut checked = 0;
    let mut wrong = Vec::new();
    for line in table.lines() {
        let (bits, want) = line.split_once('\t').expect("two columns");
        let value = f64::from_bits(u64::from_str_radix(bits, 16).expect("hex bits"));
        let got = java_double(value);
        if got != want {
            wrong.push(format!("{bits}: want {want}, got {got}"));
        }
        checked += 1;
    }
    assert!(checked > 0, "an empty table");
    assert!(
        wrong.is_empty(),
        "{} of {checked}:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(20)].join("\n")
    );
}

/// Whether two shortest decimals that read back to `magnitude` are as near it: its exact
/// expansion (`{:.800e}` prints all of it) has one significant digit more, a 5, and both the
/// lower and the upper neighbour read back. At a power of two the interval below is half as
/// wide, so the lower one may be the double below.
fn shortest_tie(magnitude: f64) -> bool {
    let shortest = format!("{magnitude:e}");
    let length = shortest
        .split('e')
        .next()
        .unwrap_or("")
        .chars()
        .filter(char::is_ascii_digit)
        .count();
    let exact = format!("{magnitude:.800e}");
    let (mantissa, exponent) = exact.split_once('e').expect("an exponent");
    let exponent: i32 = exponent.parse().expect("an exponent");
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let digits = digits.trim_end_matches('0');
    if digits.len() != length + 1 || !digits.ends_with('5') {
        return false;
    }
    let lower: u128 = digits[..length].parse().expect("digits");
    let scale = exponent - i32::try_from(length).expect("a length") + 1;
    let reads_back = |n: u128| format!("{n}e{scale}").parse::<f64>() == Ok(magnitude);
    reads_back(lower) && reads_back(lower + 1)
}

#[test]
fn a_tie_needs_both_neighbours_to_read_back() {
    // 2^-24 is exactly 5.9604644775390625e-8, but 5.960464477539062e-8 is the double below.
    assert!(!shortest_tie(2f64.powi(-24)));
    assert!(shortest_tie(1e15 + 0.25));
    assert!(shortest_tie(0.007_814_407_348_632_812));
    assert!(!shortest_tie(1e15 + 0.125));
}
