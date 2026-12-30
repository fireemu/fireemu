//! Grammar-based differential fuzzer comparing C Security Rules CEL evaluation (`native/cel/`)
//! against the Rust reference implementation (`fireemu_core_rules`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use fireemu_core_rules::ast::{Expr, ExprKind, Item, LoneSurrogates, PathSegment, Ruleset};
use fireemu_core_rules::coverage::ExprValue;
use fireemu_core_rules::eval::{
    evaluate_request_traced, Decision, DenyReason, Method as RulesMethod, RequestContext,
    RulesService,
};
use fireemu_core_rules::runtime::LoadedRules;
use fireemu_core_rules::value::{AuthContext, RulesValue};
use serde_json::Value as JsonVal;

const DEFAULT_COUNT: usize = 5000;
const DEFAULT_SEED: u64 = 1;
const DEFAULT_KNOWN_DIFFS: &str = "test/conformance/cel_known_differences.json";

const RULESET_PREFIX: &str = concat!(
    "rules_version = '2';\n",
    "service cloud.firestore {\n",
    "  match /databases/{db}/documents/items/{id} {\n",
    "    allow get: if ("
);
// DOC-C02/C04: use the legacy crate's floor division only after rounding a
// negative duration toward zero or reducing a timestamp to its UTC time of day.
// Both operations must precede the crate's narrowing of seconds to i64.
const TIME_HELPERS: &str = r#"
    function fuzzSeconds(x) {
      return x is timestamp ? x.time().seconds() % 60
        : x < duration.value(0, 's') ? (x + duration.value(999999999, 'ns')).seconds()
        : x.seconds();
    }
    function fuzzNanos(x) {
      return x is duration && x < duration.value(0, 's') ? -duration.abs(x).nanos() : x.nanos();
    }
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    CompileErr,
    Allow,
    Deny,
    SoftErr,
    HardErr,
    EvalErr,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Self::CompileErr => "COMPILE_ERR",
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
            Self::SoftErr => "SOFT_ERR",
            Self::HardErr => "HARD_ERR",
            Self::EvalErr => "EVAL_ERR",
        }
    }

    fn parse(s: &str) -> Self {
        match s.trim() {
            "COMPILE_ERR" => Self::CompileErr,
            "ALLOW" => Self::Allow,
            "DENY" => Self::Deny,
            "SOFT_ERR" => Self::SoftErr,
            "HARD_ERR" => Self::HardErr,
            _ => Self::EvalErr,
        }
    }
}

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // SplitMix64 seeding so seed=0 or small integers produce well-mixed initial state.
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        Self(if z == 0 { 0x5eed_cafe_1234_5678 } else { z })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }

    fn chance(&mut self, num: usize, den: usize) -> bool {
        self.range(den) < num
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.range(items.len())]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ty {
    Bool,
    Int,
    Float,
    String,
    Bytes,
    List,
    Set,
    Map,
    MapDiff,
    Timestamp,
    Duration,
    LatLng,
    Path,
    Null,
    Any,
}

fn build_request_context() -> RequestContext {
    let path = "/databases/(default)/documents/items/doc1".to_string();
    let segs: Vec<String> = vec![
        "databases".into(),
        "(default)".into(),
        "documents".into(),
        "items".into(),
        "doc1".into(),
    ];
    let data = RulesValue::Map(BTreeMap::from([
        (
            "arr".into(),
            RulesValue::List(vec![
                RulesValue::Int(1),
                RulesValue::Int(2),
                RulesValue::Int(3),
            ]),
        ),
        ("b".into(), RulesValue::Bool(true)),
        ("bs".into(), RulesValue::Bytes(b"abc".to_vec())),
        ("f".into(), RulesValue::Float(2.5)),
        ("i".into(), RulesValue::Int(7)),
        ("n".into(), RulesValue::Null),
        (
            "obj".into(),
            RulesValue::Map(BTreeMap::from([
                ("a".into(), RulesValue::Int(1)),
                ("b".into(), RulesValue::String("two".into())),
            ])),
        ),
        ("s".into(), RulesValue::String("Hello🔥World".into())),
    ]));
    let resource = RulesValue::Map(BTreeMap::from([
        ("__name__".into(), RulesValue::Path(segs)),
        ("data".into(), data),
        ("id".into(), RulesValue::String("doc1".into())),
    ]));
    RequestContext {
        service: RulesService::Firestore,
        method: RulesMethod::Get,
        path,
        auth: Some(AuthContext {
            uid: "alice".to_string(),
            token: BTreeMap::from([("sub".to_string(), RulesValue::String("alice".to_string()))]),
        }),
        resource: Some(resource),
        request_resource: None,
        time_unix_nanos: 1_788_004_860_000_000_000,
        abstract_path: false,
        request_query: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Profile {
    Emulator,
    Strict,
}

impl Profile {
    fn as_str(self) -> &'static str {
        match self {
            Self::Emulator => "emulator",
            Self::Strict => "strict",
        }
    }

    fn lone_surrogates(self) -> LoneSurrogates {
        match self {
            Self::Emulator => LoneSurrogates::Official,
            Self::Strict => LoneSurrogates::Production,
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "emulator" => Some(Self::Emulator),
            "strict" => Some(Self::Strict),
            _ => None,
        }
    }
}

// Rewrite only the fuzz condition, including nested accessors and companion
// probes. Keep the receiver as a single argument, even for deliberate type errors.
fn adapt_time_accessors(expr: &mut Expr) {
    use ExprKind::*;
    match expr.kind.as_mut() {
        Call { callee, args, .. } => {
            adapt_time_accessors(callee);
            args.iter_mut().for_each(adapt_time_accessors);
            if args.is_empty() {
                if let Member { object, name } = callee.kind() {
                    let helper = match name.as_str() {
                        "seconds" => "fuzzSeconds",
                        "nanos" => "fuzzNanos",
                        _ => return,
                    };
                    args.push(object.clone());
                    *callee.kind = Ident(helper.into());
                }
            }
        }
        Member { object, .. } | Unary { expr: object, .. } | Is { expr: object, .. } => {
            adapt_time_accessors(object);
        }
        Index {
            object: left,
            index: right,
        }
        | Binary { left, right, .. } => {
            adapt_time_accessors(left);
            adapt_time_accessors(right);
        }
        Slice { object, start, end }
        | Ternary {
            cond: object,
            then: start,
            otherwise: end,
        } => {
            adapt_time_accessors(object);
            adapt_time_accessors(start);
            adapt_time_accessors(end);
        }
        List(items) => items.iter_mut().for_each(adapt_time_accessors),
        Map(entries) => entries
            .iter_mut()
            .for_each(|(_, v)| adapt_time_accessors(v)),
        Path(segments) => {
            for segment in segments {
                if let PathSegment::Binding(e) = segment {
                    adapt_time_accessors(e);
                }
            }
        }
        Literal(_) | Ident(_) => {}
    }
}

fn eval_ref(
    expr: &str,
    ctx: &RequestContext,
    lone: LoneSurrogates,
) -> (Verdict, Option<ExprValue>) {
    let helpers = if expr.contains("seconds") || expr.contains("nanos") {
        TIME_HELPERS
    } else {
        ""
    };
    let src = format!("{RULESET_PREFIX}{expr});\n{helpers}  }}\n}}\n");
    let Ok(loaded) = LoadedRules::from_source(&src) else {
        return (Verdict::CompileErr, None);
    };
    let mut loaded = loaded.with_lone_surrogates(lone);
    let rs = std::sync::Arc::make_mut(loaded.ruleset.as_mut().expect("compiled ruleset"));
    if !helpers.is_empty() {
        let Item::Match(m) = &mut rs.services[0].items[0] else {
            unreachable!("fuzz ruleset must start with a match");
        };
        adapt_time_accessors(m.allows[0].condition.as_mut().expect("fuzz condition"));
    }
    let (v, value, _) = evaluate_loaded(rs, ctx);
    (v, value)
}

fn eval_program(src: &str, ctx: &RequestContext, lone: LoneSurrogates)
    -> Result<(Verdict, Option<ExprValue>, fireemu_core_rules::eval::EvaluationReport), fireemu_core_rules::parse::ParseError> {
    let loaded = LoadedRules::from_source(src)?.with_lone_surrogates(lone);
    Ok(evaluate_loaded(loaded.ruleset.as_ref().expect("compiled ruleset"), ctx))
}

fn evaluate_loaded(
    rs: &Ruleset,
    ctx: &RequestContext,
) -> (
    Verdict,
    Option<ExprValue>,
    fireemu_core_rules::eval::EvaluationReport,
) {
    let (report, coverage) = evaluate_request_traced(rs, ctx, None);

    // Find the top-level allow condition expression value in coverage.
    let cond_extent = rs
        .services
        .first()
        .and_then(|svc| svc.items.first())
        .and_then(|item| match item {
            Item::Match(m) => m.allows.first(),
            Item::Function(_) => None,
        })
        .and_then(|allow| allow.condition.as_ref())
        .map(|cond| (cond.span.offset, cond.end));

    let top_val = cond_extent.and_then(|(lo, hi)| {
        coverage
            .entries()
            .into_iter()
            .find(|e| e.span.offset == lo && e.end == hi)
            .and_then(|e| e.values.first())
            .map(|(v, _)| v.clone())
    });

    let verdict = match report.decision {
        Decision::Allow => Verdict::Allow,
        Decision::Deny(DenyReason::BudgetExceeded { .. }) => Verdict::HardErr,
        Decision::Deny(DenyReason::NoMatchingAllow | DenyReason::NoMatchingRule) => {
            match &top_val {
                Some(ExprValue::Bool(false)) => Verdict::Deny,
                _ => Verdict::SoftErr,
            }
        }
        Decision::Deny(DenyReason::Unsupported(_)) => Verdict::SoftErr,
    };

    (verdict, top_val, report)
}

fn format_cel_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let code = c as u32;
                if code <= 0xFFFF {
                    out.push_str(&format!("\\u{code:04x}"));
                } else {
                    out.push_str(&format!("\\U{code:08x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

fn format_cel_int_literal(i: i64) -> String {
    if i == i64::MIN {
        "(-9223372036854775807 - 1)".to_string()
    } else {
        i.to_string()
    }
}

fn eval_ref_str_expr(expr: &str, ctx: &RequestContext, lone: LoneSurrogates) -> Option<String> {
    let (_, val) = eval_ref(expr, ctx, lone);
    match val {
        Some(ExprValue::String(s)) => Some(s),
        _ => None,
    }
}

fn eval_ref_int_expr(expr: &str, ctx: &RequestContext, lone: LoneSurrogates) -> Option<i64> {
    let (_, val) = eval_ref(expr, ctx, lone);
    match val {
        Some(ExprValue::Int(i)) => Some(i),
        _ => None,
    }
}

/// Builds a boolean equality/stringification probe for a concrete non-bool expression so both C
/// and Rust must agree on the computed value and its stringification, not merely reject non-bool.
fn build_value_probe(
    expr: &str,
    top_val: &ExprValue,
    ctx: &RequestContext,
    lone: LoneSurrogates,
) -> Option<String> {
    let probe = match top_val {
        ExprValue::Bool(_) | ExprValue::Undefined(_) | ExprValue::TruncatedUndefined(_) => {
            return None;
        }
        ExprValue::Null => format!("(({expr}) == null) && (string({expr}) == 'null')"),
        ExprValue::Int(i) => {
            let ilit = format_cel_int_literal(*i);
            let slit = format_cel_string_literal(&i.to_string());
            format!("(({expr}) is int) && (({expr}) == {ilit}) && (string({expr}) == {slit})")
        }
        ExprValue::Float(f) => {
            let str_expr = format!("string({expr})");
            let ref_s = eval_ref_str_expr(&str_expr, ctx, lone)?;
            let slit = format_cel_string_literal(&ref_s);
            if f.is_nan() {
                format!("(({expr}) is float) && math.isNaN({expr}) && (string({expr}) == {slit})")
            } else {
                format!("(({expr}) is float) && (string({expr}) == {slit})")
            }
        }
        ExprValue::String(s) => {
            let slit = format_cel_string_literal(s);
            let u16_len = s.encode_utf16().count();
            format!("(({expr}) is string) && (({expr}) == {slit}) && (({expr}).size() == {u16_len})")
        }
        ExprValue::TruncatedString(_) | ExprValue::Composite("string") => {
            let size_expr = format!("({expr}).size()");
            let sz = eval_ref_int_expr(&size_expr, ctx, lone)?;
            format!("(({expr}) is string) && (({expr}).size() == {sz})")
        }
        ExprValue::Composite("bytes") => {
            let hex_expr = format!("({expr}).toHexString()");
            let ref_hex = eval_ref_str_expr(&hex_expr, ctx, lone)?;
            let sz_expr = format!("({expr}).size()");
            let sz = eval_ref_int_expr(&sz_expr, ctx, lone)?;
            format!(
                "(({expr}) is bytes) && (({expr}).size() == {sz}) && (({expr}).toHexString() == {})",
                format_cel_string_literal(&ref_hex)
            )
        }
        ExprValue::Composite("list") => {
            let sz_expr = format!("({expr}).size()");
            let sz = eval_ref_int_expr(&sz_expr, ctx, lone)?;
            let join_expr = format!("({expr}).join('|')");
            if let Some(joined) = eval_ref_str_expr(&join_expr, ctx, lone) {
                format!(
                    "(({expr}) is list) && (({expr}).size() == {sz}) && (({expr}).join('|') == {})",
                    format_cel_string_literal(&joined)
                )
            } else {
                format!("(({expr}) is list) && (({expr}).size() == {sz})")
            }
        }
        ExprValue::Composite("map") => {
            let sz_expr = format!("({expr}).size()");
            let sz = eval_ref_int_expr(&sz_expr, ctx, lone)?;
            let keys_expr = format!("({expr}).keys().join(',')");
            let keys = eval_ref_str_expr(&keys_expr, ctx, lone)?;
            format!(
                "(({expr}) is map) && (({expr}).size() == {sz}) && (({expr}).keys().join(',') == {})",
                format_cel_string_literal(&keys)
            )
        }
        ExprValue::Composite("set") => {
            let sz_expr = format!("({expr}).size()");
            let sz = eval_ref_int_expr(&sz_expr, ctx, lone)?;
            format!("(({expr}).size() == {sz})")
        }
        ExprValue::Composite("timestamp") => {
            let ms_expr = format!("({expr}).toMillis()");
            let s_expr = format!("({expr}).seconds()");
            let ns_expr = format!("({expr}).nanos()");
            let ms = eval_ref_int_expr(&ms_expr, ctx, lone)?;
            let secs = eval_ref_int_expr(&s_expr, ctx, lone)?;
            let ns = eval_ref_int_expr(&ns_expr, ctx, lone)?;
            format!(
                "(({expr}) is timestamp) && (({expr}).toMillis() == {}) && (({expr}).seconds() == {secs}) && (({expr}).nanos() == {ns})",
                format_cel_int_literal(ms)
            )
        }
        ExprValue::Composite("duration") => {
            let s_expr = format!("({expr}).seconds()");
            let ns_expr = format!("({expr}).nanos()");
            let secs = eval_ref_int_expr(&s_expr, ctx, lone)?;
            let ns = eval_ref_int_expr(&ns_expr, ctx, lone)?;
            format!(
                "(({expr}) is duration) && (({expr}).seconds() == {}) && (({expr}).nanos() == {ns})",
                format_cel_int_literal(secs)
            )
        }
        ExprValue::Composite("latlng") => {
            let lat_expr = format!("string(({expr}).latitude())");
            let lng_expr = format!("string(({expr}).longitude())");
            let lat = eval_ref_str_expr(&lat_expr, ctx, lone)?;
            let lng = eval_ref_str_expr(&lng_expr, ctx, lone)?;
            format!(
                "(({expr}) is latlng) && (string(({expr}).latitude()) == {}) && (string(({expr}).longitude()) == {})",
                format_cel_string_literal(&lat),
                format_cel_string_literal(&lng)
            )
        }
        ExprValue::Composite("path") => {
            let str_expr = format!("string({expr})");
            let ref_s = eval_ref_str_expr(&str_expr, ctx, lone)?;
            format!(
                "(({expr}) is path) && (string({expr}) == {})",
                format_cel_string_literal(&ref_s)
            )
        }
        ExprValue::Composite("map_diff") => {
            let aff = eval_ref_int_expr(&format!("({expr}).affectedKeys().size()"), ctx, lone)?;
            let add = eval_ref_int_expr(&format!("({expr}).addedKeys().size()"), ctx, lone)?;
            let rem = eval_ref_int_expr(&format!("({expr}).removedKeys().size()"), ctx, lone)?;
            let chg = eval_ref_int_expr(&format!("({expr}).changedKeys().size()"), ctx, lone)?;
            let unc = eval_ref_int_expr(&format!("({expr}).unchangedKeys().size()"), ctx, lone)?;
            format!(
                "(({expr}).affectedKeys().size() == {aff}) && (({expr}).addedKeys().size() == {add}) && (({expr}).removedKeys().size() == {rem}) && (({expr}).changedKeys().size() == {chg}) && (({expr}).unchangedKeys().size() == {unc})"
            )
        }
        _ => return None,
    };

    // Only keep probes that Rust itself accepts as ALLOW (guards against budget overflow on huge exprs).
    let (v, _) = eval_ref(&probe, ctx, lone);
    if v == Verdict::Allow {
        Some(probe)
    } else {
        None
    }
}

#[test]
fn production_time_accessors() {
    let ctx = build_request_context();
    for lone in [LoneSurrogates::Official, LoneSurrogates::Production] {
        for (expr, expected) in [
            ("duration.value(-1, 'ns').seconds()", 0),
            ("duration.value(-1, 'ns').nanos()", -1),
            ("duration.time(-1, 0, 0, -1).nanos()", -1),
            ("duration.value(-1500, 'ms').seconds()", -1),
            ("duration.value(-1500, 'ms').nanos()", -500_000_000),
            ("timestamp.value(61500).seconds()", 1),
            ("timestamp.value(-1).seconds()", 59),
            ("timestamp.value(-1).nanos()", 999_000_000),
            (
                "(timestamp.value(9223372036854775807) + duration.value(1, 'w')).seconds()",
                55,
            ),
        ] {
            assert_eq!(
                eval_ref_int_expr(expr, &ctx, lone),
                Some(expected),
                "{expr}"
            );
        }
        let nested = "((timestamp.value(-1)).seconds() + (duration.value(-1, 'ns')).nanos()) == 58";
        assert_eq!(eval_ref(nested, &ctx, lone).0, Verdict::Allow);
        let probe = build_value_probe(
            "duration.value(-1, 'ns')",
            &ExprValue::Composite("duration"),
            &ctx,
            lone,
        )
        .unwrap();
        assert!(probe.contains(".seconds() == 0") && probe.contains(".nanos() == -1"));
        let probe = build_value_probe(
            "timestamp.value(61500)",
            &ExprValue::Composite("timestamp"),
            &ctx,
            lone,
        )
        .unwrap();
        assert!(probe.contains(".seconds() == 1)") && probe.contains(".nanos() == 500000000"));
    }
}

fn targeted_edge_cases() -> Vec<String> {
    let raw: &[&str] = &[
        // A literal pattern holding a lone surrogate and a syntax error (`parse.rs:227-255`)
        r"'x'.matches('(\ud83d')",
        r"'x'.matches('\ud83d(')",
        r"'x'.matches('[\ud83d')",
        r"'x'.replace('(\ud83d', 'y') == 'x'",
        r"'x'.split('(\ud83d').size() == 1",
        // Literals: int, uint (syntax check), float (NaN, ±0, Inf, huge), string (UTF-16 surrogates), bytes, bool, null, list, map
        "0 == 0",
        "1 == 1.0",
        "-0.0 == 0.0",
        "-0.0 == 0",
        "string(-0.0)",
        "string(0.0)",
        "string(1.0)",
        "string(2.5)",
        "string(0.1)",
        "string(0.0 / 0.0)",
        "string(1.0 / 0.0)",
        "string(-1.0 / 0.0)",
        "string(float('1e308'))",
        "string(float('-1e308'))",
        "string(float('1e309'))",
        "string(float('-1e309'))",
        "string(float('1e-308'))",
        "string(float('5e-324'))",
        "string(float('1.7976931348623157e308'))",
        "string(float('2.2250738585072014e-308'))",
        "string(0.1 + 0.2)",
        "string(1.0 / 3.0)",
        "string(1.0 / 7.0)",
        "string(1.0 / 49.0)",
        "string(float('1e-5'))",
        "string(float('1e-7'))",
        "string(float('1e20'))",
        "string(float('1e21'))",
        "string(float('-0.0'))",
        "float('+inf')",
        "float('INF')",
        "float('Infinity')",
        "float('-Infinity')",
        "float('+NaN')",
        "float('-NaN')",
        "float('nan')",
        "float('.5')",
        "float('5.')",
        "float('1e+5')",
        "float('1e-5')",
        "float('1E5')",
        "float('1e')",
        "float('.')",
        "float('+')",
        "float('')",
        "float('NaN') == float('NaN')",
        "float('NaN') != float('NaN')",
        "float('NaN') < 0.0",
        "float('NaN') <= 0.0",
        "float('NaN') > 0.0",
        "float('NaN') >= 0.0",
        "math.isNaN(0.0 / 0.0)",
        "math.isNaN(float('NaN'))",
        "math.isNaN(1.0 / 0.0)",
        "math.isNaN(0)",
        "math.isInfinite(1.0 / 0.0)",
        // Uint and bytes literal syntax parity
        "0u == 0",
        "1u + 2u == 3u",
        "b'abc'.size() == 3",
        "1e10 == 10000000000.0",
        "9223372036854775808",
        "-9223372036854775808 == (-9223372036854775807 - 1)",
        "0.size()",
        // Int/Float precision and overflow
        "9223372036854775807 + 1",
        "-9223372036854775808 - 1",
        "-(-9223372036854775808)",
        "-9223372036854775808 / -1",
        "-9223372036854775808 % -1",
        "9223372036854775807 * 2",
        "1 / 0",
        "1 % 0",
        "1.0 / 0.0",
        "0.0 / 0.0",
        "1.0 % 0.0",
        "7 % -3",
        "-7 % 3",
        "-7 % -3",
        "-7 / 3",
        "9007199254740993 == 9007199254740992.0",
        "9007199254740993 > 9007199254740992.0",
        "9223372036854775807 < 9223372036854775808.0",
        "-9223372036854775808 == -9223372036854775808.0",
        "-9223372036854775807 > -9223372036854775808.0",
        // Kleene logic: short-circuit & error absorption
        "(1 / 0 == 0) || true",
        "true || (1 / 0 == 0)",
        "(1 / 0 == 0) || false",
        "false || (1 / 0 == 0)",
        "(1 / 0 == 0) && false",
        "false && (1 / 0 == 0)",
        "(1 / 0 == 0) && true",
        "true && (1 / 0 == 0)",
        "!(1 / 0 == 0)",
        "!(true)",
        "!(false)",
        "!1",
        "1 || true",
        "true || 1",
        "1 && false",
        "false && 1",
        // Ternary strictness
        "(1 / 0 == 0) ? true : true",
        "(1 / 0 == 0) ? false : false",
        "true ? true : (1 / 0 == 0)",
        "false ? (1 / 0 == 0) : true",
        "1 ? true : false",
        // UTF-16 strings & surrogates
        "'🔥'.size()",
        "'é🔥x'.size()",
        "'🔥a'[0:2]",
        "'🔥a'[2:3]",
        "'🔥a'[0]",
        "'🔥a'[1]",
        "'🔥a'[0:1]",
        "'🔥a'[1:2]",
        "'🔥a'[1:3]",
        "'🔥a'[0:1] == '\\ud83d'",
        "'🔥a'[1:2] == '\\udd25'",
        "'🔥a'[0] == '🔥a'[0:1]",
        "'🔥a'[0] == '🔥a'[1]",
        "'🔥a'[0] is string && '🔥a'[0].size() == 1",
        "'🔥a'[0] + 'a'",
        "'🔥a'[1:3] == '\\udd25a'",
        "'\\ud83d\\udd25' == '🔥'",
        "'\\ud83d' + '\\udd25' == '🔥'",
        "'\\ud83d'.size()",
        "'\\ude00'.size()",
        "'\\ud83d' == '\\ufffd'",
        "'\\ud83d'.matches('.*')",
        "'\\ud83d'.matches('.')",
        "'\\ud83d'.matches('\\ud83d')",
        "'\\ud83d'.replace('a', 'b')",
        "'\\ud83da'.replace('a', '\\udd25') == '🔥'",
        "'\\ud83d'.split(',')",
        "'é🔥x'.split('')[2] == '\\ud83d'",
        "'é🔥x'.split('')[2] == 'é🔥x'[1]",
        "'🔥b'.split('\\\\B')",
        "'🔥a'.split('^|a')",
        "{'\\ud83d': 1}.size() == 1",
        "'abc'[1:1]",
        "'abc'[0:0]",
        "'abc'[3:3]",
        "''[0:0]",
        "'abc'[-1]",
        "'abc'[3]",
        // List slicing & indexing
        "[1, 2, 3][0]",
        "[1, 2, 3][1:1]",
        "[1, 2, 3][0:0]",
        "[1, 2, 3][3:3]",
        "[][0:0]",
        "[1, 2, 3][-1]",
        "[1, 2, 3][0:4]",
        "[1] == [1.0]",
        "{'a': 1} == {'a': 1.0}",
        "1.0 in [1, 2]",
        "[1, 1.0].toSet().size()",
        // Conversions: string, int, float, bool
        "int(3.9)",
        "int(-3.9)",
        "int(9223372036854775808.0)",
        "int(-9223372036854775808.0)",
        "int(0.0 / 0.0)",
        "int('42')",
        "int('-9223372036854775808')",
        "int('+42')",
        "int(' 42')",
        "int('9223372036854775808')",
        "int(true)",
        "float('3.14')",
        "float('1e10')",
        "float('NaN')",
        "float('inf')",
        "float('-inf')",
        "float('infinity')",
        "float(' 1.0')",
        "float('0x10')",
        "float(true)",
        "bool('true')",
        "bool(true)",
        "bool(1)",
        "string(null)",
        "string(true)",
        "string(false)",
        "string(-9223372036854775808)",
        "string(path('/a//b/c/'))",
        "string([1, 2])",
        // String methods & Unicode whitespace / escapes
        "'  AbC ÄÖÜ \\t\\n '.trim()",
        "'\\u00a0abc\\u3000'.trim()",
        "'\\x0babc\\x0c'.trim()",
        "'\\x80\\xff'.size()",
        "'\\U0001F525' == '🔥'",
        "'AbC ÄÖÜ ß'.lower()",
        "'aBc äöü ß'.upper()",
        "'a,b,,c'.split(',')",
        "'abc'.split('')",
        "'é🔥x'.split('')",
        "'abc123def'.replace('[0-9]+', 'X')",
        "'ab12cd'.replace('([a-z]+)([0-9]+)', '$2-$1-$$')",
        "'abc'.matches('[a-z]+')",
        "'abc'.matches('[a-z]')",
        "'abc'.matches('[')",
        "'abc'.replace('[', 'x')",
        "'abc'.split('[')",
        // Path indexing & map duplicate keys & container equality with NaN / -0.0 / Set / LatLng
        "path('/a/b/c')[0]",
        "path('/a/b/c')[2]",
        "path('/a/b/c')[3]",
        "path('/a/b/c')[-1]",
        "{'a': 1, 'a': 2}['a']",
        "[0.0 / 0.0] == [0.0 / 0.0]",
        "{'a': 0.0 / 0.0} == {'a': 0.0 / 0.0}",
        "[1, 2].toSet() == [2, 1].toSet()",
        "[1].toSet() == [1.0].toSet()",
        "latlng.value(0.0, 0.0) == latlng.value(-0.0, 0.0)",
        "latlng.value(1.0, 2.0) == latlng.value(1.0, 2.0)",
        "{'a': 1}.diff({'a': 2}) == {'a': 1}.diff({'a': 3})",
        "'abc'.toUtf8() == 'abc'.toUtf8()",
        "'abc'.toUtf8() < 'abd'.toUtf8()",
        // Rounding / int-from-float / duration overflow edges
        "math.round(0.49999999999999994)",
        "math.round(-0.5)",
        "math.round(0.5)",
        "math.round(4503599627370495.5)",
        "duration.value(9223372036854775807, 'w')",
        "timestamp.value(-9223372036854775808)",
        "(timestamp.value(9223372036854775807) + duration.value(1, 'w')).toMillis()",
        "(timestamp.value(9223372036854775807) + duration.value(1, 'w')).seconds()",
        // Bytes & hashing
        "'abc'.toUtf8().toHexString()",
        "'abc'.toUtf8().toBase64()",
        "'🔥'.toUtf8().size()",
        "hashing.sha256('abc').toHexString()",
        "hashing.md5('abc').toHexString()",
        "hashing.crc32('abc').toHexString()",
        "hashing.crc32c('abc').toHexString()",
        "hashing.sha256('abc'.toUtf8()).toBase64()",
        // List / Set / Map / Diff
        "[1, 2, 3].join(',')",
        "[1, true, null, 'x'].join('-')",
        "[1, 2, 3].hasAll([1, 3])",
        "[1, 2, 3].hasAny([3, 4])",
        "[1, 2, 3].hasOnly([1, 2, 3, 4])",
        "[1, 2, 3].removeAll([2])",
        "[1, 2].concat([3, 4])",
        "[1, 2, 2].toSet().union([2, 3].toSet())",
        "[1, 2, 3].toSet().intersection([2, 3, 4].toSet())",
        "[1, 2, 3].toSet().difference([2].toSet())",
        "[1, 2].toSet() is set",
        "[1, 2].toSet() is list",
        "{'b': 2, 'a': 1}.keys()",
        "{'b': 2, 'a': 1}.values()",
        "{'a': {'b': 5}}.get(['a', 'b'], 0)",
        "{'a': {'b': 5}}.get(['a', 'c'], 9)",
        "{'a': 1}.get([], 9)",
        "{'a': 1, 'b': 2}.diff({'b': 3, 'c': 4}).affectedKeys()",
        "{'a': 1, 'b': 2}.diff({'b': 3, 'c': 4}).addedKeys()",
        "{'a': 1, 'b': 2}.diff({'b': 3, 'c': 4}).removedKeys()",
        "{'a': 1, 'b': 2}.diff({'b': 3, 'c': 4}).changedKeys()",
        "{'a': 1, 'b': 2}.diff({'b': 2, 'c': 4}).unchangedKeys()",
        // Math
        "math.abs(-7)",
        "math.abs(-9223372036854775808)",
        "math.abs(-0.0)",
        "math.ceil(1.2)",
        "math.ceil(-1.2)",
        "math.floor(1.8)",
        "math.floor(-1.8)",
        "math.round(1.5)",
        "math.round(-1.5)",
        "math.round(-2.5)",
        "math.round(2.5)",
        "math.round(0.0 / 0.0)",
        "math.round(1.0 / 0.0)",
        "math.round(9223372036854775808.0)",
        "math.round(-9223372036854775808.0)",
        "math.sqrt(9)",
        "math.sqrt(-1.0)",
        "math.pow(2, 10)",
        "math.pow(0.0, 0.0)",
        "math.pow(-1.0, 0.5)",
        // Duration & Timestamp
        "duration.value(2, 'h').seconds()",
        "duration.value(-1, 'ns').seconds()",
        "duration.value(-1, 'ns').nanos()",
        "duration.value(-1500, 'ms')",
        "duration.value(1, 'us')",
        "duration.time(1, 2, 3, 4).seconds()",
        "duration.time(-1, 0, 0, -1).nanos()",
        "duration.abs(duration.value(-5, 's')).seconds()",
        "timestamp.value(0).year()",
        "timestamp.value(-1).year()",
        "timestamp.value(-1).nanos()",
        "timestamp.value(-1).seconds()",
        "timestamp.value(61500).seconds()",
        "timestamp.date(2024, 2, 29).dayOfYear()",
        "timestamp.date(2023, 2, 29)",
        "timestamp.date(1970, 1, 1).dayOfWeek()",
        "timestamp.date(9999, 12, 31).year()",
        "timestamp.date(0, 1, 1)",
        "request.time.date().hours()",
        "request.time.time().seconds()",
        "(request.time + duration.value(1, 'd')) > request.time",
        "(request.time - timestamp.value(0)).seconds()",
        // LatLng & Path & Context
        "latlng.value(35.6762, 139.6503).distance(latlng.value(37.7749, -122.4194))",
        "latlng.value(91.0, 0.0)",
        "latlng.value(0.0, -181.0)",
        "latlng.value(0.0 / 0.0, 0.0)",
        "path('/a/{x}/b/{y}').bind({'x': 'foo', 'y': 42})",
        "path('/a/{x}/b').bind({'x': 'foo', 'unused': 'bar'})",
        "path('/a/{}/b').bind({})",
        "request.auth.uid == 'alice' && id == 'doc1' && db == '(default)'",
        "resource.data.s.size() == 12 && resource.data.arr[1] == 2 && resource.data.obj.a == 1",
        "resource.data.bs.toHexString() == '616263'",
        "resource.data.missing == 1",
        "debug(42) == 42",
    ];
    raw.iter().map(|s| (*s).to_string()).collect()
}

struct Generator {
    rng: Rng,
}

impl Generator {
    fn new(seed: u64) -> Self {
        Self { rng: Rng::new(seed) }
    }

    fn gen_top_expr(&mut self) -> String {
        let max_depth = 1 + self.rng.range(4); // 1..=4
        // Mix of boolean conditions (directly testing allow/deny/error) and value expressions
        // (testing non-bool rejection + companion value/stringification probes).
        let target_ty = match self.rng.range(20) {
            0..=9 => Ty::Bool,
            10..=11 => Ty::Int,
            12..=13 => Ty::Float,
            14..=15 => Ty::String,
            16 => Ty::Bytes,
            17 => Ty::List,
            18 => Ty::Map,
            _ => *self.rng.pick(&[
                Ty::Set,
                Ty::MapDiff,
                Ty::Timestamp,
                Ty::Duration,
                Ty::LatLng,
                Ty::Path,
                Ty::Null,
                Ty::Any,
            ]),
        };
        self.gen_expr(target_ty, max_depth)
    }

    fn gen_expr(&mut self, ty: Ty, depth: usize) -> String {
        // Inject occasional deliberate type mismatch or runtime error (~10%) to fuzz error paths.
        if self.rng.chance(1, 12) {
            let wrong = *self.rng.pick(&[
                Ty::Int,
                Ty::Float,
                Ty::String,
                Ty::Bool,
                Ty::Null,
                Ty::List,
                Ty::Map,
                Ty::Bytes,
                Ty::Duration,
                Ty::Timestamp,
            ]);
            if wrong != ty {
                return self.gen_leaf(wrong);
            }
        }
        if depth == 0 || self.rng.chance(1, 4) {
            return self.gen_leaf(ty);
        }
        let d = depth - 1;
        match ty {
            Ty::Bool => self.gen_bool(d),
            Ty::Int => self.gen_int(d),
            Ty::Float => self.gen_float(d),
            Ty::String => self.gen_string(d),
            Ty::Bytes => self.gen_bytes(d),
            Ty::List => self.gen_list(d),
            Ty::Set => self.gen_set(d),
            Ty::Map => self.gen_map(d),
            Ty::MapDiff => self.gen_map_diff(d),
            Ty::Timestamp => self.gen_timestamp(d),
            Ty::Duration => self.gen_duration(d),
            Ty::LatLng => self.gen_latlng(d),
            Ty::Path => self.gen_path(d),
            Ty::Null => "null".to_string(),
            Ty::Any => {
                let chosen = *self.rng.pick(&[
                    Ty::Bool,
                    Ty::Int,
                    Ty::Float,
                    Ty::String,
                    Ty::Bytes,
                    Ty::List,
                    Ty::Set,
                    Ty::Map,
                    Ty::Timestamp,
                    Ty::Duration,
                    Ty::LatLng,
                    Ty::Path,
                    Ty::Null,
                ]);
                self.gen_expr(chosen, d)
            }
        }
    }

    fn gen_leaf(&mut self, ty: Ty) -> String {
        match ty {
            Ty::Bool => (*self.rng.pick(&[
                "true",
                "false",
                "resource.data.b",
                "(1 / 0 == 0)",
            ]))
            .to_string(),
            Ty::Int => (*self.rng.pick(&[
                "0",
                "1",
                "-1",
                "2",
                "-2",
                "3",
                "7",
                "-7",
                "42",
                "100",
                "9007199254740992",
                "9007199254740993",
                "-9007199254740993",
                "9223372036854775807",
                "9223372036854775806",
                "-9223372036854775808",
                "-9223372036854775807",
                "9223372036854775808",
                "0u",
                "42u",
                "resource.data.i",
            ]))
            .to_string(),
            Ty::Float => (*self.rng.pick(&[
                "0.0",
                "-0.0",
                "1.0",
                "-1.0",
                "0.5",
                "-0.5",
                "1.5",
                "-1.5",
                "2.5",
                "-2.5",
                "0.1",
                "0.2",
                "3.141592653589793",
                "9007199254740992.0",
                "9223372036854775808.0",
                "-9223372036854775808.0",
                "(0.0 / 0.0)",
                "(1.0 / 0.0)",
                "(-1.0 / 0.0)",
                "float('1e308')",
                "float('-1e308')",
                "float('1e-308')",
                "float('5e-324')",
                "float('NaN')",
                "float('inf')",
                "float('-inf')",
                "resource.data.f",
            ]))
            .to_string(),
            Ty::String => (*self.rng.pick(&[
                "''",
                "'a'",
                "'b'",
                "'abc'",
                "'ABC'",
                "'  AbC \\t\\n '",
                "'0'",
                "'-0'",
                "'42'",
                "'-9223372036854775808'",
                "'9223372036854775808'",
                "'3.14'",
                "'NaN'",
                "'inf'",
                "'-inf'",
                "'true'",
                "'false'",
                "'a,b,c'",
                "'a.b.c'",
                "'🔥'",
                "'é🔥x'",
                "'🔥a'",
                "'a😀b🚀c'",
                "'\\ud83d\\ude00'",
                "'\\ud83d'",
                "'\\ude00'",
                "'a\\ud83db'",
                "'日本語'",
                "'ÄÖÜß'",
                "'a\\0b'",
                "resource.data.s",
                "id",
                "db",
                "request.auth.uid",
                "request.method",
            ]))
            .to_string(),
            Ty::Bytes => (*self.rng.pick(&[
                "''.toUtf8()",
                "'abc'.toUtf8()",
                "'🔥'.toUtf8()",
                "hashing.sha256('abc')",
                "hashing.md5('abc')",
                "hashing.crc32('abc')",
                "hashing.crc32c('abc')",
                "resource.data.bs",
                "b'abc'",
            ]))
            .to_string(),
            Ty::List => (*self.rng.pick(&[
                "[]",
                "[1, 2, 3]",
                "[1, 1.0, 'a']",
                "['a', 'b', 'c']",
                "[true, false, null]",
                "[0.0 / 0.0, 1]",
                "resource.data.arr",
            ]))
            .to_string(),
            Ty::Set => (*self.rng.pick(&[
                "[].toSet()",
                "[1, 2, 2, 3].toSet()",
                "['a', 'b'].toSet()",
                "[1, 1.0, 'a'].toSet()",
            ]))
            .to_string(),
            Ty::Map => (*self.rng.pick(&[
                "{}",
                "{'a': 1, 'b': 2}",
                "{'b': 2, 'a': 1}",
                "{'a': 1, 'c': 3}",
                "{'a': {'b': 5}, 'x': '🔥'}",
                "resource.data.obj",
                "resource.data",
            ]))
            .to_string(),
            Ty::MapDiff => (*self.rng.pick(&[
                "{'a': 1, 'b': 2}.diff({'b': 3, 'c': 4})",
                "{}.diff({})",
                "resource.data.obj.diff({'a': 1, 'c': 9})",
            ]))
            .to_string(),
            Ty::Timestamp => (*self.rng.pick(&[
                "request.time",
                "timestamp.value(0)",
                "timestamp.value(-1)",
                "timestamp.value(1700000000000)",
                "timestamp.date(2024, 2, 29)",
                "timestamp.date(1970, 1, 1)",
                "timestamp.date(1, 1, 1)",
                "timestamp.date(9999, 12, 31)",
            ]))
            .to_string(),
            Ty::Duration => (*self.rng.pick(&[
                "duration.value(0, 's')",
                "duration.value(2, 'h')",
                "duration.value(-1, 'ns')",
                "duration.value(-5, 's')",
                "duration.value(1, 'w')",
                "duration.time(1, 30, 0, 500)",
                "duration.time(-1, 0, 0, -1)",
            ]))
            .to_string(),
            Ty::LatLng => (*self.rng.pick(&[
                "latlng.value(0.0, 0.0)",
                "latlng.value(35.6762, 139.6503)",
                "latlng.value(-90.0, -180.0)",
                "latlng.value(90.0, 180.0)",
            ]))
            .to_string(),
            Ty::Path => (*self.rng.pick(&[
                "request.path",
                "path('/a/b/c')",
                "path('/a/{x}/c')",
                "/databases/(default)/documents/items/doc1",
            ]))
            .to_string(),
            Ty::Null => "null".to_string(),
            Ty::Any => {
                let t = *self.rng.pick(&[
                    Ty::Bool,
                    Ty::Int,
                    Ty::Float,
                    Ty::String,
                    Ty::Bytes,
                    Ty::List,
                    Ty::Map,
                    Ty::Null,
                ]);
                self.gen_leaf(t)
            }
        }
    }

    fn gen_bool(&mut self, d: usize) -> String {
        match self.rng.range(17) {
            0 => {
                // && with Kleene error/short-circuit coverage
                let l = self.gen_expr(Ty::Bool, d);
                let r = self.gen_expr(Ty::Bool, d);
                format!("({l} && {r})")
            }
            1 => {
                // || with Kleene error/short-circuit coverage
                let l = self.gen_expr(Ty::Bool, d);
                let r = self.gen_expr(Ty::Bool, d);
                format!("({l} || {r})")
            }
            2 => {
                let x = self.gen_expr(Ty::Bool, d);
                format!("!({x})")
            }
            3 => {
                // Ternary returning bool
                let c = self.gen_expr(Ty::Bool, d);
                let t = self.gen_expr(Ty::Bool, d);
                let e = self.gen_expr(Ty::Bool, d);
                format!("({c} ? {t} : {e})")
            }
            4 | 5 => {
                // Equality / inequality across same or mixed types
                let op = *self.rng.pick(&["==", "!="]);
                let pair = self.rng.range(9);
                let (lt, rt) = match pair {
                    0 => (Ty::Int, Ty::Int),
                    1 => (Ty::Int, Ty::Float),
                    2 => (Ty::Float, Ty::Float),
                    3 => (Ty::String, Ty::String),
                    4 => (Ty::Bool, Ty::Bool),
                    5 => (Ty::List, Ty::List),
                    6 => (Ty::Map, Ty::Map),
                    7 => (Ty::Timestamp, Ty::Timestamp),
                    _ => (Ty::Any, Ty::Any),
                };
                let l = self.gen_expr(lt, d);
                let r = self.gen_expr(rt, d);
                format!("({l} {op} {r})")
            }
            6 | 7 => {
                // Ordered comparisons
                let op = *self.rng.pick(&["<", "<=", ">", ">="]);
                let (lt, rt) = match self.rng.range(7) {
                    0 => (Ty::Int, Ty::Int),
                    1 => (Ty::Int, Ty::Float),
                    2 => (Ty::Float, Ty::Float),
                    3 => (Ty::String, Ty::String),
                    4 => (Ty::Timestamp, Ty::Timestamp),
                    5 => (Ty::Duration, Ty::Duration),
                    _ => (Ty::Bytes, Ty::Bytes),
                };
                let l = self.gen_expr(lt, d);
                let r = self.gen_expr(rt, d);
                format!("({l} {op} {r})")
            }
            8 => {
                // `in` operator
                match self.rng.range(3) {
                    0 => {
                        let elem = self.gen_expr(Ty::Any, d);
                        let list = self.gen_expr(Ty::List, d);
                        format!("({elem} in {list})")
                    }
                    1 => {
                        let elem = self.gen_expr(Ty::Any, d);
                        let set = self.gen_expr(Ty::Set, d);
                        format!("({elem} in {set})")
                    }
                    _ => {
                        let key = self.gen_expr(Ty::String, d);
                        let map = self.gen_expr(Ty::Map, d);
                        format!("({key} in {map})")
                    }
                }
            }
            9 => {
                // `is` type check
                let x = self.gen_expr(Ty::Any, d);
                let tn = *self.rng.pick(&[
                    "bool", "bytes", "duration", "float", "int", "latlng", "list", "map",
                    "number", "path", "set", "string", "timestamp",
                ]);
                format!("(({x}) is {tn})")
            }
            10 => {
                // string.matches(pattern)
                let s = self.gen_expr(Ty::String, d);
                let pat = self.gen_regex_pattern();
                format!("({s}).matches({pat})")
            }
            11 => {
                // list/set hasAll / hasAny / hasOnly
                let recv_ty = if self.rng.chance(1, 2) { Ty::List } else { Ty::Set };
                let arg_ty = if self.rng.chance(1, 2) { Ty::List } else { Ty::Set };
                let recv = self.gen_expr(recv_ty, d);
                let arg = self.gen_expr(arg_ty, d);
                let m = *self.rng.pick(&["hasAll", "hasAny", "hasOnly"]);
                format!("({recv}).{m}({arg})")
            }
            12 => {
                // math.isNaN / math.isInfinite
                let x = if self.rng.chance(2, 3) {
                    self.gen_expr(Ty::Float, d)
                } else {
                    self.gen_expr(Ty::Int, d)
                };
                if self.rng.chance(4, 5) {
                    format!("math.isNaN({x})")
                } else {
                    format!("math.isInfinite({x})")
                }
            }
            13 => {
                // bool(...) conversion attempt (expected runtime error in Rules)
                let x = self.gen_expr(Ty::Any, d);
                format!("bool({x})")
            }
            14 => {
                // Explicit Kleene absorption stress pattern
                let err_expr = *self.rng.pick(&[
                    "(1 / 0 == 0)",
                    "(resource.data.missing == 1)",
                    "('a' < 1)",
                    "([1][9] == 1)",
                    "(int('nope') == 0)",
                ]);
                let b = self.gen_expr(Ty::Bool, d);
                match self.rng.range(4) {
                    0 => format!("({err_expr} || {b})"),
                    1 => format!("({b} || {err_expr})"),
                    2 => format!("({err_expr} && {b})"),
                    _ => format!("({b} && {err_expr})"),
                }
            }
            15 => {
                // MapDiff key set checks
                let diff = self.gen_expr(Ty::MapDiff, d);
                let km = *self.rng.pick(&[
                    "affectedKeys",
                    "addedKeys",
                    "removedKeys",
                    "changedKeys",
                    "unchangedKeys",
                ]);
                let check = *self.rng.pick(&["hasAll", "hasAny", "hasOnly"]);
                let keys = *self.rng.pick(&["['a']", "['a', 'b']", "['b', 'c']", "[]"]);
                format!("({diff}).{km}().{check}({keys})")
            }
            _ => {
                // debug(bool)
                let b = self.gen_expr(Ty::Bool, d);
                format!("debug({b})")
            }
        }
    }

    fn gen_int(&mut self, d: usize) -> String {
        match self.rng.range(13) {
            0 | 1 => {
                let op = *self.rng.pick(&["+", "-", "*", "/", "%"]);
                let l = self.gen_expr(Ty::Int, d);
                let r = self.gen_expr(Ty::Int, d);
                format!("({l} {op} {r})")
            }
            2 => {
                let x = self.gen_expr(Ty::Int, d);
                format!("(-({x}))")
            }
            3 => {
                // .size() on string, bytes, list, set, map
                let rty = *self.rng.pick(&[Ty::String, Ty::Bytes, Ty::List, Ty::Set, Ty::Map]);
                let recv = self.gen_expr(rty, d);
                format!("({recv}).size()")
            }
            4 => {
                // int(...) conversion
                let aty = *self.rng.pick(&[Ty::Int, Ty::Float, Ty::String, Ty::Bool]);
                let x = self.gen_expr(aty, d);
                format!("int({x})")
            }
            5 => {
                // math.abs(int) or math.round(float/int)
                if self.rng.chance(1, 2) {
                    let x = self.gen_expr(Ty::Int, d);
                    format!("math.abs({x})")
                } else {
                    let x = self.gen_expr(Ty::Float, d);
                    format!("math.round({x})")
                }
            }
            6 => {
                // timestamp integer accessors
                let ts = self.gen_expr(Ty::Timestamp, d);
                let m = *self.rng.pick(&[
                    "toMillis",
                    "year",
                    "month",
                    "day",
                    "hours",
                    "minutes",
                    "seconds",
                    "nanos",
                    "dayOfWeek",
                    "dayOfYear",
                ]);
                format!("({ts}).{m}()")
            }
            7 => {
                // duration integer accessors
                let dur = self.gen_expr(Ty::Duration, d);
                let m = *self.rng.pick(&["seconds", "nanos"]);
                format!("({dur}).{m}()")
            }
            8 => {
                // Ternary returning int
                let c = self.gen_expr(Ty::Bool, d);
                let t = self.gen_expr(Ty::Int, d);
                let e = self.gen_expr(Ty::Int, d);
                format!("({c} ? {t} : {e})")
            }
            9 => {
                // List index
                let idx = *self.rng.pick(&["0", "1", "2", "-1", "5"]);
                let list = self.gen_expr(Ty::List, d);
                format!("({list})[{idx}]")
            }
            10 => {
                // Map member / index / get
                let m = self.gen_expr(Ty::Map, d);
                match self.rng.range(3) {
                    0 => format!("({m}).a"),
                    1 => format!("({m})['a']"),
                    _ => {
                        let def = self.gen_expr(Ty::Int, d);
                        format!("({m}).get('a', {def})")
                    }
                }
            }
            11 => {
                // Map nested get(['a', 'b'], def)
                let m = self.gen_expr(Ty::Map, d);
                let def = self.gen_expr(Ty::Int, d);
                let path = *self.rng.pick(&["['a', 'b']", "['a', 'missing']", "[]"]);
                format!("({m}).get({path}, {def})")
            }
            _ => self.gen_leaf(Ty::Int),
        }
    }

    fn gen_float(&mut self, d: usize) -> String {
        match self.rng.range(9) {
            0 | 1 => {
                let op = *self.rng.pick(&["+", "-", "*", "/", "%"]);
                let (lt, rt) = match self.rng.range(3) {
                    0 => (Ty::Float, Ty::Float),
                    1 => (Ty::Float, Ty::Int),
                    _ => (Ty::Int, Ty::Float),
                };
                let l = self.gen_expr(lt, d);
                let r = self.gen_expr(rt, d);
                format!("({l} {op} {r})")
            }
            2 => {
                let x = self.gen_expr(Ty::Float, d);
                format!("(-({x}))")
            }
            3 => {
                // float(...) conversion
                let aty = *self.rng.pick(&[Ty::Float, Ty::Int, Ty::String, Ty::Bool]);
                let x = self.gen_expr(aty, d);
                format!("float({x})")
            }
            4 | 5 => {
                // math.* returning float
                let x = if self.rng.chance(2, 3) {
                    self.gen_expr(Ty::Float, d)
                } else {
                    self.gen_expr(Ty::Int, d)
                };
                match self.rng.range(5) {
                    0 => format!("math.abs({x})"),
                    1 => format!("math.ceil({x})"),
                    2 => format!("math.floor({x})"),
                    3 => format!("math.sqrt({x})"),
                    _ => {
                        let y = *self.rng.pick(&["0.0", "0.5", "2.0", "-1.0", "3", "400.0"]);
                        format!("math.pow({x}, {y})")
                    }
                }
            }
            6 => {
                // latlng methods
                let ll = self.gen_expr(Ty::LatLng, d);
                match self.rng.range(3) {
                    0 => format!("({ll}).latitude()"),
                    1 => format!("({ll}).longitude()"),
                    _ => {
                        let ll2 = self.gen_expr(Ty::LatLng, d);
                        format!("({ll}).distance({ll2})")
                    }
                }
            }
            7 => {
                let c = self.gen_expr(Ty::Bool, d);
                let t = self.gen_expr(Ty::Float, d);
                let e = self.gen_expr(Ty::Float, d);
                format!("({c} ? {t} : {e})")
            }
            _ => self.gen_leaf(Ty::Float),
        }
    }

    fn gen_string(&mut self, d: usize) -> String {
        match self.rng.range(11) {
            0 => {
                let l = self.gen_expr(Ty::String, d);
                let r = self.gen_expr(Ty::String, d);
                format!("({l} + {r})")
            }
            1 => {
                let s = self.gen_expr(Ty::String, d);
                let m = *self.rng.pick(&["lower", "upper", "trim"]);
                format!("({s}).{m}()")
            }
            2 => {
                let s = self.gen_expr(Ty::String, d);
                let pat = self.gen_regex_pattern();
                let rep = *self.rng.pick(&["''", "'X'", "'$0'", "'\\1'", "'🔥'"]);
                format!("({s}).replace({pat}, {rep})")
            }
            3 => {
                // UTF-16 indexing and slicing
                let s = self.gen_expr(Ty::String, d);
                if self.rng.chance(1, 2) {
                    let idx = *self.rng.pick(&["0", "1", "2", "3", "-1", "10"]);
                    format!("({s})[{idx}]")
                } else {
                    let lo = *self.rng.pick(&["0", "1", "2", "-1"]);
                    let hi = *self.rng.pick(&["0", "1", "2", "3", "4", "10"]);
                    format!("({s})[{lo}:{hi}]")
                }
            }
            4 => {
                // string(...) conversion
                let aty = *self.rng.pick(&[
                    Ty::Int,
                    Ty::Float,
                    Ty::Bool,
                    Ty::Null,
                    Ty::String,
                    Ty::Path,
                    Ty::List,
                ]);
                let x = self.gen_expr(aty, d);
                format!("string({x})")
            }
            5 => {
                // bytes.toHexString / toBase64
                let b = self.gen_expr(Ty::Bytes, d);
                let m = *self.rng.pick(&["toHexString", "toBase64"]);
                format!("({b}).{m}()")
            }
            6 => {
                // list.join(sep)
                let list = self.gen_expr(Ty::List, d);
                let sep = *self.rng.pick(&["','", "'-'", "''", "'🔥'"]);
                format!("({list}).join({sep})")
            }
            7 => {
                let c = self.gen_expr(Ty::Bool, d);
                let t = self.gen_expr(Ty::String, d);
                let e = self.gen_expr(Ty::String, d);
                format!("({c} ? {t} : {e})")
            }
            8 => {
                // Dynamic replace pattern from expression
                let s = self.gen_expr(Ty::String, d);
                let pat = self.gen_expr(Ty::String, d);
                format!("({s}).replace({pat}, 'R')")
            }
            _ => self.gen_leaf(Ty::String),
        }
    }

    fn gen_bytes(&mut self, d: usize) -> String {
        match self.rng.range(4) {
            0 => {
                let s = self.gen_expr(Ty::String, d);
                format!("({s}).toUtf8()")
            }
            1 | 2 => {
                let f = *self.rng.pick(&["sha256", "md5", "crc32", "crc32c"]);
                let arg = if self.rng.chance(2, 3) {
                    self.gen_expr(Ty::String, d)
                } else {
                    self.gen_expr(Ty::Bytes, d)
                };
                format!("hashing.{f}({arg})")
            }
            _ => self.gen_leaf(Ty::Bytes),
        }
    }

    fn gen_list(&mut self, d: usize) -> String {
        match self.rng.range(8) {
            0 => {
                let n = self.rng.range(4);
                let mut elems = Vec::with_capacity(n);
                for _ in 0..n {
                    elems.push(self.gen_expr(Ty::Any, d));
                }
                format!("[{}]", elems.join(", "))
            }
            1 => {
                let l = self.gen_expr(Ty::List, d);
                let r = self.gen_expr(Ty::List, d);
                format!("({l} + {r})")
            }
            2 => {
                let l = self.gen_expr(Ty::List, d);
                let r = self.gen_expr(Ty::List, d);
                let m = *self.rng.pick(&["concat", "removeAll"]);
                format!("({l}).{m}({r})")
            }
            3 => {
                let l = self.gen_expr(Ty::List, d);
                let lo = *self.rng.pick(&["0", "1", "2", "-1"]);
                let hi = *self.rng.pick(&["0", "1", "2", "3", "5"]);
                format!("({l})[{lo}:{hi}]")
            }
            4 => {
                let s = self.gen_expr(Ty::String, d);
                let pat = self.gen_regex_pattern();
                format!("({s}).split({pat})")
            }
            5 => {
                let m = self.gen_expr(Ty::Map, d);
                let method = *self.rng.pick(&["keys", "values"]);
                format!("({m}).{method}()")
            }
            _ => self.gen_leaf(Ty::List),
        }
    }

    fn gen_set(&mut self, d: usize) -> String {
        match self.rng.range(5) {
            0 => {
                let l = self.gen_expr(Ty::List, d);
                format!("({l}).toSet()")
            }
            1 => {
                let a = self.gen_expr(Ty::Set, d);
                let b = self.gen_expr(Ty::Set, d);
                let m = *self.rng.pick(&["union", "intersection", "difference"]);
                format!("({a}).{m}({b})")
            }
            2 => {
                let diff = self.gen_expr(Ty::MapDiff, d);
                let m = *self.rng.pick(&[
                    "affectedKeys",
                    "addedKeys",
                    "removedKeys",
                    "changedKeys",
                    "unchangedKeys",
                ]);
                format!("({diff}).{m}()")
            }
            _ => self.gen_leaf(Ty::Set),
        }
    }

    fn gen_map(&mut self, d: usize) -> String {
        match self.rng.range(3) {
            0 => {
                let n = self.rng.range(4);
                let keys = ["'a'", "'b'", "'c'", "'d'", "'🔥'"];
                let mut pairs = Vec::with_capacity(n);
                let mut used = HashSet::new();
                for _ in 0..n {
                    let k = *self.rng.pick(&keys);
                    if used.insert(k) {
                        let v = self.gen_expr(Ty::Any, d);
                        pairs.push(format!("{k}: {v}"));
                    }
                }
                format!("{{{}}}", pairs.join(", "))
            }
            _ => self.gen_leaf(Ty::Map),
        }
    }

    fn gen_map_diff(&mut self, d: usize) -> String {
        let a = self.gen_expr(Ty::Map, d);
        let b = self.gen_expr(Ty::Map, d);
        format!("({a}).diff({b})")
    }

    fn gen_timestamp(&mut self, d: usize) -> String {
        match self.rng.range(6) {
            0 => {
                let ms = *self.rng.pick(&[
                    "0",
                    "-1",
                    "1000",
                    "1700000000123",
                    "253402300799999",
                    "-62135596800000",
                    "9223372036854775807",
                ]);
                format!("timestamp.value({ms})")
            }
            1 => {
                let y = *self.rng.pick(&["1", "1970", "2000", "2023", "2024", "9999", "0", "10000"]);
                let m = *self.rng.pick(&["1", "2", "12", "0", "13"]);
                let dy = *self.rng.pick(&["1", "28", "29", "30", "31", "32"]);
                format!("timestamp.date({y}, {m}, {dy})")
            }
            2 => {
                let ts = self.gen_expr(Ty::Timestamp, d);
                format!("({ts}).date()")
            }
            3 => {
                let ts = self.gen_expr(Ty::Timestamp, d);
                let dur = self.gen_expr(Ty::Duration, d);
                let op = *self.rng.pick(&["+", "-"]);
                format!("({ts} {op} {dur})")
            }
            4 => {
                let dur = self.gen_expr(Ty::Duration, d);
                let ts = self.gen_expr(Ty::Timestamp, d);
                format!("({dur} + {ts})")
            }
            _ => self.gen_leaf(Ty::Timestamp),
        }
    }

    fn gen_duration(&mut self, d: usize) -> String {
        match self.rng.range(6) {
            0 => {
                let n = *self.rng.pick(&["0", "1", "-1", "5", "-5", "1000", "9223372036854775807"]);
                let u = *self.rng.pick(&["'ns'", "'ms'", "'s'", "'m'", "'h'", "'d'", "'w'", "'us'"]);
                format!("duration.value({n}, {u})")
            }
            1 => {
                let h = *self.rng.pick(&["0", "1", "-1", "24"]);
                let m = *self.rng.pick(&["0", "30", "-1"]);
                let s = *self.rng.pick(&["0", "59", "-5"]);
                let ns = *self.rng.pick(&["0", "1", "-1", "999999999"]);
                format!("duration.time({h}, {m}, {s}, {ns})")
            }
            2 => {
                let dur = self.gen_expr(Ty::Duration, d);
                format!("duration.abs({dur})")
            }
            3 => {
                let a = self.gen_expr(Ty::Duration, d);
                let b = self.gen_expr(Ty::Duration, d);
                let op = *self.rng.pick(&["+", "-"]);
                format!("({a} {op} {b})")
            }
            4 => {
                let a = self.gen_expr(Ty::Timestamp, d);
                let b = self.gen_expr(Ty::Timestamp, d);
                format!("({a} - {b})")
            }
            _ => {
                let ts = self.gen_expr(Ty::Timestamp, d);
                format!("({ts}).time()")
            }
        }
    }

    fn gen_latlng(&mut self, _d: usize) -> String {
        let lat = *self.rng.pick(&["0.0", "-90.0", "90.0", "35.6762", "91.0", "(0.0 / 0.0)"]);
        let lng = *self.rng.pick(&["0.0", "-180.0", "180.0", "139.6503", "-181.0"]);
        format!("latlng.value({lat}, {lng})")
    }

    fn gen_path(&mut self, _d: usize) -> String {
        match self.rng.range(3) {
            0 => {
                let s = *self.rng.pick(&[
                    "'/a/b/c'",
                    "'a/b'",
                    "'/a//b/'",
                    "'/'",
                    "''",
                ]);
                format!("path({s})")
            }
            1 => {
                let p = *self.rng.pick(&[
                    "path('/a/{x}/c')",
                    "path('/a/{x}/{y}')",
                    "path('/a/{}/c')",
                ]);
                let m = *self.rng.pick(&[
                    "{'x': 'foo'}",
                    "{'x': 42}",
                    "{'x': 'foo', 'y': 1}",
                    "{'x': true}",
                    "{}",
                ]);
                format!("{p}.bind({m})")
            }
            _ => self.gen_leaf(Ty::Path),
        }
    }

    fn gen_regex_pattern(&mut self) -> String {
        (*self.rng.pick(&[
            "'.*'",
            "'^[a-z]+$'",
            "'[A-Za-z]+'",
            "'[0-9]+'",
            "','",
            "'\\\\.'",
            "''",
            "'(a|b)+'",
            "'🔥'",
            "'['",
        ]))
        .to_string()
    }
}

#[derive(Clone)]
struct PinnedDiff {
    profile: Option<Profile>,
    problem: String,
    why: String,
}

fn load_known_differences(
    path: &Path,
) -> (
    HashMap<String, String>,
    HashMap<(Profile, String), PinnedDiff>,
    Vec<(Option<Profile>, String)>,
) {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| {
        panic!("failed to read known differences file {}: {e}", path.display());
    });
    let doc: JsonVal = serde_json::from_str(&raw).unwrap_or_else(|e| {
        panic!("failed to parse JSON {}: {e}", path.display());
    });
    let mut why_map = HashMap::new();
    if let Some(obj) = doc.get("why").and_then(JsonVal::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                why_map.insert(k.clone(), s.to_string());
            }
        }
    }
    let mut pinned = HashMap::new();
    let mut pinned_exprs = Vec::new();
    if let Some(cases) = doc.get("cases").and_then(JsonVal::as_array) {
        for entry in cases {
            let expr = entry
                .get("expr")
                .and_then(JsonVal::as_str)
                .expect("known diff entry missing string `expr`")
                .to_string();
            let problem = entry
                .get("problem")
                .and_then(JsonVal::as_str)
                .expect("known diff entry missing string `problem`")
                .to_string();
            let why = entry
                .get("why")
                .and_then(JsonVal::as_str)
                .expect("known diff entry missing string `why`")
                .to_string();
            let profile = entry.get("profile").and_then(JsonVal::as_str).map(|s| {
                Profile::parse(s).unwrap_or_else(|| {
                    panic!("known diff entry has invalid profile {s:?} (expected emulator|strict)")
                })
            });
            let diff = PinnedDiff {
                profile,
                problem,
                why,
            };
            pinned_exprs.push((profile, expr.clone()));
            match profile {
                Some(p) => {
                    pinned.insert((p, expr), diff);
                }
                None => {
                    pinned.insert((Profile::Emulator, expr.clone()), diff.clone());
                    pinned.insert((Profile::Strict, expr), diff);
                }
            }
        }
    }
    (why_map, pinned, pinned_exprs)
}

fn run_single_profile(
    c_cli: &str,
    profile: Profile,
    count: usize,
    seed: u64,
    why_map: &HashMap<String, String>,
    pinned: &HashMap<(Profile, String), PinnedDiff>,
    pinned_exprs: &[(Option<Profile>, String)],
) -> usize {
    let started = Instant::now();
    let ctx = build_request_context();
    let lone = profile.lone_surrogates();

    // 1. Collect base expressions: targeted edge cases + pinned known-diff expressions + seeded random expressions.
    let mut base_exprs: Vec<String> = Vec::new();
    let mut dedup = HashSet::new();
    for e in targeted_edge_cases() {
        if dedup.insert(e.clone()) {
            base_exprs.push(e);
        }
    }
    for (p, e) in pinned_exprs {
        if p.is_none() || *p == Some(profile) {
            if dedup.insert(e.clone()) {
                base_exprs.push(e.clone());
            }
        }
    }
    let mut gen = Generator::new(seed);
    for _ in 0..count {
        let e = gen.gen_top_expr();
        if !e.contains('\n') && !e.contains('\r') && dedup.insert(e.clone()) {
            base_exprs.push(e);
        }
    }

    // 2. Evaluate every base expression in Rust, and attach value/stringification probes for concrete non-bool results.
    let mut all_exprs: Vec<String> = Vec::with_capacity(base_exprs.len() * 2);
    let mut ref_verdicts: Vec<Verdict> = Vec::with_capacity(base_exprs.len() * 2);
    let mut probe_count = 0usize;
    let mut verdict_hist: HashMap<&'static str, usize> = HashMap::new();

    for expr in &base_exprs {
        let (verdict, top_val) = eval_ref(expr, &ctx, lone);
        *verdict_hist.entry(verdict.as_str()).or_insert(0) += 1;
        all_exprs.push(expr.clone());
        ref_verdicts.push(verdict);

        if verdict != Verdict::CompileErr && verdict != Verdict::HardErr {
            if let Some(tv) = &top_val {
                if let Some(probe) = build_value_probe(expr, tv, &ctx, lone) {
                    if !probe.contains('\n') && !probe.contains('\r') && dedup.insert(probe.clone())
                    {
                        all_exprs.push(probe);
                        ref_verdicts.push(Verdict::Allow);
                        probe_count += 1;
                    }
                }
            }
        }
    }

    // 3. Stream all expressions (1 per line) to `femu_cli diff-cel-fuzz --profile <profile>` and read 1 verdict per line.
    let mut child = Command::new(c_cli)
        .args(["diff-cel-fuzz", "--profile", profile.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {c_cli} diff-cel-fuzz: {e}"));

    let mut child_stdin = child.stdin.take().expect("child stdin");
    let exprs_for_writer = all_exprs.clone();
    let writer = std::thread::spawn(move || {
        for expr in &exprs_for_writer {
            writeln!(child_stdin, "{expr}").expect("write expr to femu_cli");
        }
    });

    let out = child
        .wait_with_output()
        .expect("wait for femu_cli diff-cel-fuzz");
    writer.join().expect("writer thread");
    assert!(
        out.status.success(),
        "femu_cli diff-cel-fuzz --profile {} exited non-zero: {:?}\nstderr: {}",
        profile.as_str(),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    let c_lines: Vec<String> = BufReader::new(&out.stdout[..])
        .lines()
        .map(|l| l.expect("read stdout line"))
        .collect();
    assert_eq!(
        c_lines.len(),
        all_exprs.len(),
        "femu_cli diff-cel-fuzz --profile {} returned {} lines for {} expressions",
        profile.as_str(),
        c_lines.len(),
        all_exprs.len()
    );

    // 4. Compare every expression against the reference and reconcile with known differences.
    let mut seen_pinned: HashSet<String> = HashSet::new();
    let mut failures = 0usize;
    let mut reported = 0usize;
    const MAX_REPORT: usize = 50;

    for ((expr, &ref_v), c_line) in all_exprs.iter().zip(ref_verdicts.iter()).zip(c_lines.iter()) {
        let c_v = Verdict::parse(c_line);
        if c_v == ref_v {
            continue;
        }
        let problem = format!("C={}, ref={}", c_v.as_str(), ref_v.as_str());
        if let Some(pin) = pinned.get(&(profile, expr.clone())) {
            if pin.problem == problem {
                seen_pinned.insert(expr.clone());
                continue;
            }
        }
        failures += 1;
        if reported < MAX_REPORT {
            eprintln!(
                "FAIL cel-fuzz [{}]: {problem} | expr: {expr}",
                profile.as_str()
            );
            reported += 1;
        }
    }

    for ((p, expr), pin) in pinned {
        if *p != profile {
            continue;
        }
        let _ = pin.profile;
        if !seen_pinned.contains(expr) {
            failures += 1;
            eprintln!(
                "STALE pinned difference [{}]: expr={expr} (expected {})",
                profile.as_str(),
                pin.problem
            );
        }
        let reason_ok = why_map
            .get(&pin.why)
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !reason_ok {
            failures += 1;
            eprintln!(
                "FAIL pinned difference [{}] names unknown/empty reason {:?}: expr={expr}",
                profile.as_str(),
                pin.why
            );
        }
    }

    let elapsed = started.elapsed();
    println!(
        "[diff-oracle] cel-fuzz (profile={}, seed={seed}, requested={count}): {} unique base expressions + {} value/string probes = {} total evaluations (hist: ALLOW={}, DENY={}, SOFT_ERR={}, COMPILE_ERR={}, HARD_ERR={}); {} pinned differences, {} unpinned/stale failures in {:.2}s.",
        profile.as_str(),
        base_exprs.len(),
        probe_count,
        all_exprs.len(),
        verdict_hist.get("ALLOW").copied().unwrap_or(0),
        verdict_hist.get("DENY").copied().unwrap_or(0),
        verdict_hist.get("SOFT_ERR").copied().unwrap_or(0),
        verdict_hist.get("COMPILE_ERR").copied().unwrap_or(0),
        verdict_hist.get("HARD_ERR").copied().unwrap_or(0),
        seen_pinned.len(),
        failures,
        elapsed.as_secs_f64()
    );

    failures
}

pub fn run_diff_cel_fuzz(c_cli_arg: &str, extra_args: &[String]) {
    let mut c_cli = c_cli_arg.to_string();
    let mut flag_args: Vec<String> = Vec::new();
    if c_cli_arg.starts_with('-') {
        c_cli = "./build/femu_cli".to_string();
        flag_args.push(c_cli_arg.to_string());
    }
    flag_args.extend(extra_args.iter().cloned());

    let mut count = DEFAULT_COUNT;
    let mut seed = DEFAULT_SEED;
    let mut known_path = PathBuf::from(DEFAULT_KNOWN_DIFFS);
    let mut profile_opt: Option<Profile> = None;

    let mut idx = 0usize;
    while idx < flag_args.len() {
        match flag_args[idx].as_str() {
            "--count" => {
                idx += 1;
                count = flag_args
                    .get(idx)
                    .expect("--count requires a value")
                    .parse()
                    .expect("invalid --count");
            }
            "--seed" => {
                idx += 1;
                seed = flag_args
                    .get(idx)
                    .expect("--seed requires a value")
                    .parse()
                    .expect("invalid --seed");
            }
            "--profile" => {
                idx += 1;
                let raw = flag_args
                    .get(idx)
                    .expect("--profile requires a value (emulator|strict)");
                profile_opt = Some(Profile::parse(raw).unwrap_or_else(|| {
                    eprintln!("Unknown --profile value: {raw} (expected emulator|strict)");
                    std::process::exit(2);
                }));
            }
            "--known-differences" => {
                idx += 1;
                known_path = PathBuf::from(
                    flag_args
                        .get(idx)
                        .expect("--known-differences requires a path"),
                );
            }
            other => {
                eprintln!(
                    "Unknown flag for cel-fuzz: {other}\nUsage: femu-diff-oracle cel-fuzz [c_cli] [--profile emulator|strict] [--count N] [--seed S] [--known-differences PATH]"
                );
                std::process::exit(2);
            }
        }
        idx += 1;
    }

    let (why_map, pinned, pinned_exprs) = load_known_differences(&known_path);
    let profiles: &[Profile] = match profile_opt {
        Some(Profile::Emulator) => &[Profile::Emulator],
        Some(Profile::Strict) => &[Profile::Strict],
        None => &[Profile::Emulator, Profile::Strict],
    };

    let mut total_failures = 0usize;
    for &profile in profiles {
        total_failures +=
            run_single_profile(&c_cli, profile, count, seed, &why_map, &pinned, &pinned_exprs);
    }

    if total_failures > 0 {
        std::process::exit(1);
    }
}

/// Each JSON line carries a complete source file and a profile.
pub fn run_programs() {
    let mut ctx = build_request_context();
    ctx.resource = None;
    ctx.auth = None;
    ctx.time_unix_nanos = 0;
    for row in std::io::stdin().lock().lines() {
        let (source, strict): (String, bool) = serde_json::from_str(&row.unwrap()).unwrap();
        let lone = if strict { LoneSurrogates::Production } else { LoneSurrogates::Official };
        let result = match eval_program(&source, &ctx, lone) {
            Ok((v, _, r)) => serde_json::json!(["evaluation", v.as_str(), r.expressions_evaluated,
                r.max_call_depth, r.absent_resource_used]),
            Err(e) => {
                // Validation is private. Parse independently, then identify the two
                // call-graph diagnostics promoted from lint by LoadedRules.
                let stage = if fireemu_core_rules::parse::parse_ruleset(&source).is_err() {
                    "syntax"
                } else if e.message == "Recursive call is not allowed."
                    || e.message.starts_with("Maximum allowed call depth of ")
                    || e.message.starts_with("RULES-") {
                    "lint"
                } else {
                    "static"
                };
                serde_json::json!([stage, e.line, e.column, e.offset, e.message, e.to_string(),
                    format!("Error compiling rules:\nL{}:{} {}", e.line, e.column, e.message)])
            }
        };
        println!("{result}");
    }
}
