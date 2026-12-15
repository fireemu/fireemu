mod cel_fuzz;
mod google_json;
mod own_grammars;
mod json_esf;
mod order_fuzz;
mod query_fuzz;
use query_fuzz::remote_config_conditions;
mod proto_conformance;
mod proto_diag;
mod pubsub;
mod rtdb;
mod rtdb_rules;
mod rtdb_rules_cache;

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::hint::black_box;
use std::io::{BufRead, BufReader, Write};
use std::ops::Bound;
use std::process::{Command, Stdio};
use std::time::Instant;

use fireemu_core_auth::jwt::{base64url_decode, base64url_encode};
use fireemu_core_firestore::field_path::{FieldPath, FieldPathError};
use fireemu_core_firestore::path::DocumentPath;
use fireemu_core_firestore::query::{
    Direction, DistanceMeasure, FieldOp, FilterExpr, FindNearest, OrderClause, Query, QueryScope,
};
use fireemu_core_firestore::size::document_name_size;
use fireemu_core_firestore::store::{
    Aggregation, FieldTransform as FsFieldTransform, FirestoreState, TransformKind,
    Write as FsWrite, WriteOp,
};
use fireemu_core_firestore::value::{GeoPoint, Timestamp, Value};
use fireemu_core_rules::eval::{
    evaluate_request, Decision, Method as RulesMethod, RequestContext, RulesService,
    ABSTRACT_LIST_PREFIX, ABSTRACT_PREFIX, ABSTRACT_SEGMENT,
};
use fireemu_core_storage::name::{BucketName, ObjectName};
use fireemu_core_storage::store::{
    CustomMetadataPatch, MetadataPatch, NewMetadata, Precondition as StPrecondition,
    StorageError as StError, StorageState,
};
use fireemu_core_rules::regex::Regex as RulesRegex;
use fireemu_core_rules::runtime::LoadedRules;
use fireemu_core_rules::value::{AuthContext, RulesValue};
use fireemu_core_session::clock::VirtualClock;
use fireemu_core_session::host_guard::{admits as host_guard_admits_ref, HostPolicy, HttpVersion};
use fireemu_core_types::determinism::Clock;
use fireemu_core_types::hash::{base64_standard, crc32c, Sha256};
use fireemu_core_types::ids::{CollectionId, DatabaseId, DocumentId, ProjectId};
use fireemu_core_types::json::{parse as parse_json_ref, JsonValue};
use fireemu_core_types::time::{LogicalDuration, LogicalInstant};
use fireemu_proto_firestore::google::firestore::v1 as pb;
use fireemu_proto_firestore::google::r#type::LatLng;
use prost::Message;

const MAX_NESTING_DEPTH: u32 = 20;

fn is_dunder_reserved(s: &str) -> bool {
    s.len() >= 4 && s.starts_with("__") && s.ends_with("__")
}

fn validate_field_name_ref(s: &str, allow_dunder_name: bool) -> bool {
    if s.is_empty() || s.chars().any(char::is_control) || s.len() > 1500 {
        return false;
    }
    if is_dunder_reserved(s) {
        return allow_dunder_name && s == "__name__";
    }
    true
}

fn encode_pb_value(v: &Value) -> pb::Value {
    use pb::value::ValueType as V;
    let value_type = match v {
        Value::Null => V::NullValue(0),
        Value::Boolean(b) => V::BooleanValue(*b),
        Value::Integer(i) => V::IntegerValue(*i),
        Value::Double(d) => V::DoubleValue(*d),
        Value::Timestamp(t) => V::TimestampValue(prost_types::Timestamp {
            seconds: t.seconds(),
            nanos: t.nanos() as i32,
        }),
        Value::String(s) => V::StringValue(s.clone()),
        Value::Bytes(b) => V::BytesValue(b.clone()),
        Value::Reference(r) => V::ReferenceValue(r.clone()),
        Value::GeoPoint(g) => V::GeoPointValue(LatLng {
            latitude: g.latitude(),
            longitude: g.longitude(),
        }),
        Value::Array(items) => V::ArrayValue(pb::ArrayValue {
            values: items.iter().map(encode_pb_value).collect(),
        }),
        Value::Vector(dims) => {
            let mut fields = HashMap::new();
            fields.insert(
                "__type__".to_string(),
                pb::Value {
                    value_type: Some(V::StringValue("__vector__".to_string())),
                },
            );
            fields.insert(
                "value".to_string(),
                pb::Value {
                    value_type: Some(V::ArrayValue(pb::ArrayValue {
                        values: dims
                            .iter()
                            .map(|d| pb::Value {
                                value_type: Some(V::DoubleValue(*d)),
                            })
                            .collect(),
                    })),
                },
            );
            V::MapValue(pb::MapValue { fields })
        }
        Value::Map(entries) => {
            let mut fields = HashMap::new();
            for (k, val) in entries {
                fields.insert(k.clone(), encode_pb_value(val));
            }
            V::MapValue(pb::MapValue { fields })
        }
    };
    pb::Value {
        value_type: Some(value_type),
    }
}

fn decode_pb_value_ref(v: &pb::Value, depth: u32) -> Result<Value, &'static str> {
    use pb::value::ValueType as V;
    let Some(vt) = &v.value_type else {
        return Err("missing value_type");
    };
    match vt {
        V::NullValue(_) => Ok(Value::Null),
        V::BooleanValue(b) => Ok(Value::Boolean(*b)),
        V::IntegerValue(i) => Ok(Value::Integer(*i)),
        V::DoubleValue(d) => Ok(Value::Double(*d)),
        V::TimestampValue(t) => {
            let ns = u32::try_from(t.nanos).map_err(|_| "neg nanos")?;
            let ts = Timestamp::new(t.seconds, ns).map_err(|_| "ts range")?;
            Ok(Value::Timestamp(ts))
        }
        V::StringValue(s) => Ok(Value::String(s.clone())),
        V::BytesValue(b) => Ok(Value::Bytes(b.clone())),
        V::ReferenceValue(r) => Ok(Value::Reference(r.clone())),
        V::GeoPointValue(g) => {
            let gp = GeoPoint::new(g.latitude, g.longitude).map_err(|_| "geopoint")?;
            Ok(Value::GeoPoint(gp))
        }
        V::ArrayValue(a) => {
            if depth >= MAX_NESTING_DEPTH {
                return Err("depth");
            }
            let mut out = Vec::with_capacity(a.values.len());
            for item in &a.values {
                out.push(decode_pb_value_ref(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        V::MapValue(m) => {
            if m.fields.len() == 2 {
                if let (Some(t), Some(val)) = (m.fields.get("__type__"), m.fields.get("value")) {
                    if matches!(&t.value_type, Some(V::StringValue(s)) if s == "__vector__") {
                        if let Some(V::ArrayValue(arr)) = &val.value_type {
                            let mut dims = Vec::with_capacity(arr.values.len());
                            for elem in &arr.values {
                                match &elem.value_type {
                                    Some(V::DoubleValue(d)) => dims.push(*d),
                                    Some(V::IntegerValue(i)) => dims.push(*i as f64),
                                    _ => return Err("vector elem"),
                                }
                            }
                            return Ok(Value::Vector(dims));
                        }
                    }
                }
            }
            if depth >= MAX_NESTING_DEPTH {
                return Err("depth");
            }
            let mut sorted: Vec<(&String, &pb::Value)> = m.fields.iter().collect();
            sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            let mut map = BTreeMap::new();
            for (k, sub) in sorted {
                if k == "__name__" {
                    return Err("reserved __name__");
                }
                match FieldPath::from_segments([k.as_str()]) {
                    Ok(_)
                    | Err(
                        FieldPathError::EmptySegment { .. } | FieldPathError::SegmentTooLong { .. },
                    ) => {}
                    Err(_) => return Err("invalid field name"),
                }
                map.insert(k.clone(), decode_pb_value_ref(sub, depth + 1)?);
            }
            Ok(Value::Map(map))
        }
        _ => Err("unsupported"),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn build_value_corpus() -> Vec<Value> {
    let mut v = vec![
        Value::Null,
        Value::Boolean(false),
        Value::Boolean(true),
        Value::Double(f64::NAN),
        Value::Double(f64::from_bits(0x7ff8_0000_0000_0001)),
        Value::Double(f64::from_bits(0xfff8_dead_beef_0001)),
        Value::Double(f64::NEG_INFINITY),
        Value::Double(-1e300),
        Value::Double(-9_223_372_036_854_775_808.0 * 2.0),
        Value::Double(-9_223_372_036_854_775_808.0), // == i64::MIN
        Value::Integer(i64::MIN),
        Value::Integer(i64::MIN + 1),
        Value::Integer(i64::MIN + 1023),
        Value::Integer(i64::MIN + 1024),
        Value::Double(-9_223_372_036_854_774_784.0),
        Value::Double(-9_007_199_254_740_994.0),
        Value::Integer(-(1_i64 << 53) - 2),
        Value::Integer(-(1_i64 << 53) - 1),
        Value::Double(-9_007_199_254_740_992.0),
        Value::Integer(-(1_i64 << 53)),
        Value::Integer(-(1_i64 << 53) + 1),
        Value::Double(-1.5),
        Value::Integer(-1),
        Value::Double(-1.0),
        Value::Double(-0.5),
        Value::Double(-f64::MIN_POSITIVE),
        Value::Double(-f64::from_bits(1)), // negative subnormal
        Value::Double(-0.0),
        Value::Double(0.0),
        Value::Integer(0),
        Value::Double(f64::from_bits(1)), // positive subnormal
        Value::Double(f64::MIN_POSITIVE),
        Value::Double(0.5),
        Value::Integer(1),
        Value::Double(1.0),
        Value::Double(1.5),
        Value::Integer((1_i64 << 53) - 1),
        Value::Integer(1_i64 << 53),
        Value::Double(9_007_199_254_740_992.0),
        Value::Integer((1_i64 << 53) + 1),
        Value::Integer((1_i64 << 53) + 2),
        Value::Double(9_007_199_254_740_994.0),
        Value::Double(9_223_372_036_854_774_784.0),
        Value::Integer(i64::MAX - 1023),
        Value::Integer(i64::MAX - 1),
        Value::Integer(i64::MAX),
        Value::Double(9_223_372_036_854_775_808.0), // +2^63 > i64::MAX
        Value::Double(1e300),
        Value::Double(f64::INFINITY),
        Value::Timestamp(Timestamp::new(-62_135_596_800, 0).unwrap()),
        Value::Timestamp(Timestamp::new(-1, 999_999_999).unwrap()),
        Value::Timestamp(Timestamp::new(0, 0).unwrap()),
        Value::Timestamp(Timestamp::new(1_700_000_000, 123_456_789).unwrap()),
        Value::Timestamp(Timestamp::new(253_402_300_799, 999_999_999).unwrap()),
        Value::String(String::new()),
        Value::String("\0".to_string()),
        Value::String("\0\0".to_string()),
        Value::String("\0\x01".to_string()),
        Value::String("a".to_string()),
        Value::String("a\0".to_string()),
        Value::String("a\x01".to_string()),
        Value::String("\u{FF10}".to_string()),  // BMP EF BC 90
        Value::String("\u{10000}".to_string()), // Astral F0 90 80 80
        Value::String("0123456789abcdef\0tail_after_simd_block".to_string()),
        Value::Bytes(vec![]),
        Value::Bytes(vec![0x00]),
        Value::Bytes(vec![0x00, 0x00]),
        Value::Bytes(vec![0x00, 0x01]),
        Value::Bytes(vec![0x00, 0xff]),
        Value::Bytes(vec![1, 2, 3, 0, 255, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0]),
        Value::Reference(String::new()),
        Value::Reference("a".to_string()),
        Value::Reference("a/".to_string()),
        Value::Reference("a/b".to_string()),
        Value::Reference("a!".to_string()),
        Value::Reference("a\0".to_string()),
        Value::Reference("projects/p/databases/(default)/documents/users/u1".to_string()),
        Value::Reference("projects/p/databases/(default)/documents/users/u1/items/i1".to_string()),
        Value::Reference("projects/p/databases/(default)/documents/users!/u1".to_string()),
        Value::GeoPoint(GeoPoint::new(-90.0, -180.0).unwrap()),
        Value::GeoPoint(GeoPoint::new(-0.0, 0.0).unwrap()),
        Value::GeoPoint(GeoPoint::new(0.0, -0.0).unwrap()),
        Value::GeoPoint(GeoPoint::new(90.0, 180.0).unwrap()),
        Value::Array(vec![]),
        Value::Array(vec![Value::Null]),
        Value::Array(vec![Value::String(String::new())]),
        Value::Array(vec![Value::String("\0".to_string()), Value::Integer(1)]),
        Value::Array(vec![Value::String(String::new()), Value::Integer(2)]),
        Value::Array(vec![Value::Integer((1_i64 << 53) + 1)]),
        Value::Array(vec![Value::Double(9_007_199_254_740_992.0)]),
        Value::Vector(vec![]),
        Value::Vector(vec![9.0]),
        Value::Vector(vec![-0.0]),
        Value::Vector(vec![0.0]),
        Value::Vector(vec![0.0, 0.0]),
        Value::Vector(vec![1.0, -2.5, f64::INFINITY]),
        Value::Map(BTreeMap::new()),
        Value::Map(BTreeMap::from([(String::new(), Value::Null)])),
        Value::Map(BTreeMap::from([
            ("a".to_string(), Value::Integer(1)),
            ("b".to_string(), Value::Reference("a/b".to_string())),
        ])),
        Value::Map(BTreeMap::from([
            ("a".to_string(), Value::Double(1.0)),
            ("b".to_string(), Value::Reference("a!".to_string())),
        ])),
    ];

    // Add deterministic pseudo-random numbers and strings
    let mut rng = XorShift64(0x5eed_cafe_f00d_1234);
    for _ in 0..40 {
        let r = rng.next();
        v.push(Value::Integer(r as i64));
        let d = f64::from_bits(r);
        if !d.is_nan() {
            v.push(Value::Double(d));
        }
    }
    v
}

fn run_diff_order_and_wire(c_cli: &str) {
    let corpus = build_value_corpus();
    let mut encoded: Vec<Vec<u8>> = corpus
        .iter()
        .map(|val| encode_pb_value(val).encode_to_vec())
        .collect();
    let mut all_values = corpus;

    // Also append raw wire cases with repeated same-oneof submessages (Timestamp, Array, Map, reset,
    // repeated `MapEntry.value` merges for Timestamp/GeoPoint/Array/Vector, overwritten Pipeline oneof,
    // and unknown fields) and decode them through `prost` to verify identical Proto3 behavior!
    let extra_wires: Vec<Vec<u8>> = vec![
        vec![0x52, 0x02, 0x08, 0x0A, 0x52, 0x02, 0x10, 0x19], // merged Timestamp(10, 25)
        vec![0x52, 0x02, 0x08, 0x0A, 0x10, 0x63, 0x52, 0x02, 0x10, 0x19], // reset Timestamp(0, 25)
        vec![0x4A, 0x04, 0x0A, 0x02, 0x10, 0x01, 0x4A, 0x04, 0x0A, 0x02, 0x10, 0x02], // merged Array [1, 2]
        vec![
            0x32, 0x09, 0x0A, 0x07, 0x0A, 0x01, b'a', 0x12, 0x02, 0x10, 0x01,
            0x32, 0x09, 0x0A, 0x07, 0x0A, 0x01, b'b', 0x12, 0x02, 0x10, 0x02,
        ], // merged Map {"a": 1, "b": 2}
        vec![
            0x32, 0x11, 0x0A, 0x0F, 0x0A, 0x01, b't',
            0x12, 0x04, 0x52, 0x02, 0x08, 0x0A,
            0x12, 0x04, 0x52, 0x02, 0x10, 0x19,
        ], // single MapEntry with two `value` fields merging Timestamp(10, 25)
        vec![
            0x32, 0x16,
            0x0A, 0x09, 0x0A, 0x01, b't', 0x12, 0x04, 0x52, 0x02, 0x08, 0x0A,
            0x0A, 0x09, 0x0A, 0x01, b't', 0x12, 0x04, 0x52, 0x02, 0x10, 0x19,
        ], // two MapEntries with duplicate key "t" -> second replaces first => Timestamp(0, 25)
        vec![
            0x32, 0x35,
            0x0A, 0x19, 0x0A, 0x08, b'_', b'_', b't', b'y', b'p', b'e', b'_', b'_',
            0x12, 0x0D, 0x8A, 0x01, 0x0A, b'_', b'_', b'v', b'e', b'c', b't', b'o', b'r', b'_', b'_',
            0x0A, 0x18, 0x0A, 0x05, b'v', b'a', b'l', b'u', b'e',
            0x12, 0x06, 0x4A, 0x04, 0x0A, 0x02, 0x10, 0x07,
            0x12, 0x07, 0x4A, 0x05, 0x0A, 0x03, 0x10, 0x80, 0x01,
        ], // Vector sentinel whose "value" MapEntry merges two ArrayValue submessages => Vector([7.0, 128.0])
        vec![0x9A, 0x01, 0x01, b'x', 0x08, 0x01], // tag 19 overwritten by boolean_value(true)
        vec![0x08, 0x01, 0x98, 0x06, 0x2A],       // boolean_value(true) followed by unknown tag 99
        vec![
            0x32, 0x0D, 0x0A, 0x0B,
            0x0A, 0x01, 0x00,       // initial key = "\0" (control char)
            0x0A, 0x02, b'o', b'k', // overwritten inside SAME MapEntry by valid key "ok"
            0x12, 0x02, 0x08, 0x01, // value = true
        ],
        vec![
            0x32, 0x09, 0x0A, 0x07, 0x0A, 0x01, b'k', 0x12, 0x02, 0x10, 0x01,
        ], // standalone valid MapEntry {"k": 1} (paired with truncated-first-entry case below)
    ];
    for ew in extra_wires {
        let pb_val = pb::Value::decode(&ew[..]).expect("prost decode merged wire");
        let rust_val = decode_pb_value_ref(&pb_val, 0).expect("decode_pb_value_ref merged wire");
        encoded.push(ew);
        all_values.push(rust_val);
    }

    // Test ALL N x N pairs of corpus values!
    let n = all_values.len();
    let mut child = Command::new(c_cli)
        .arg("diff-pb-order")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-pb-order");

    let mut child_stdin = child.stdin.take().unwrap();
    let encoded_clone = encoded.clone();
    let writer = std::thread::spawn(move || {
        for i in 0..n {
            let ha = to_hex(&encoded_clone[i]);
            for j in 0..n {
                let hb = to_hex(&encoded_clone[j]);
                writeln!(child_stdin, "{ha}\t{hb}").unwrap();
            }
        }
    });

    let out = child.wait_with_output().expect("wait femu_cli");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-pb-order exited non-zero");

    let reader = BufReader::new(&out.stdout[..]);
    let mut lines = reader.lines();
    let mut checked_pairs = 0usize;

    for i in 0..n {
        for j in 0..n {
            let line = lines.next().expect("missing output line").unwrap();
            let parts: Vec<&str> = line.split('\t').collect();
            assert_eq!(
                parts[0], "OK",
                "unexpected decode error on pair ({i}, {j}): {line}"
            );
            let c_cmp: i32 = parts[1].parse().unwrap();
            let rust_cmp = match all_values[i].canonical_cmp(&all_values[j]) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            assert_eq!(
                c_cmp.signum(),
                rust_cmp,
                "ORDER MISMATCH at ({i}, {j}):\n  left  = {:?}\n  right = {:?}\n  C     = {c_cmp}\n  Rust  = {rust_cmp}",
                all_values[i],
                all_values[j]
            );
            checked_pairs += 1;
        }
    }
    println!(
        "[diff-oracle] Verified {checked_pairs} all-pairs Protobuf decode + Canonical Order Key comparisons (0 divergences)."
    );

    // Cross-check negative & edge wire inputs (overwritten invalid UTF-8, overwritten truncated
    // submessages, mismatched wire types, active Pipeline tags 19..22, and duplicate-entry errors)
    // directly against `prost` + `decode_pb_value_ref`!
    // Helper: wrap a wire `Value` in `levels` nested `ArrayValue`s or `MapValue`s, then overwrite
    // at top level with `boolean_value = true` (`0x08, 0x01`) to test wire-vs-domain depth caps!
    let wrap_overwritten_array = |levels: usize| -> Vec<u8> {
        let mut inner = vec![0x10u8, 0x01]; // IntegerValue(1)
        for _ in 0..levels {
            let elem = pb::ArrayValue { values: vec![] };
            let _ = elem;
            // ArrayValue { values: [inner] } => 0x0A <len(inner)> <inner>
            let mut arr_body = vec![0x0A];
            let mut l = inner.len();
            while l >= 0x80 {
                arr_body.push(((l & 0x7F) as u8) | 0x80);
                l >>= 7;
            }
            arr_body.push(l as u8);
            arr_body.extend_from_slice(&inner);
            // Value { array_value: arr_body } => 0x4A <len(arr_body)> <arr_body>
            let mut outer = vec![0x4A];
            let mut al = arr_body.len();
            while al >= 0x80 {
                outer.push(((al & 0x7F) as u8) | 0x80);
                al >>= 7;
            }
            outer.push(al as u8);
            outer.extend_from_slice(&arr_body);
            inner = outer;
        }
        inner.extend_from_slice(&[0x08, 0x01]); // overwritten by boolean_value = true
        inner
    };
    let wrap_overwritten_map = |levels: usize| -> Vec<u8> {
        let mut inner = vec![0x10u8, 0x01]; // IntegerValue(1)
        for _ in 0..levels {
            // MapEntry { key: "k", value: inner } => 0x0A 0x01 'k' 0x12 <len(inner)> <inner>
            let mut entry = vec![0x0A, 0x01, b'k', 0x12];
            let mut il = inner.len();
            while il >= 0x80 {
                entry.push(((il & 0x7F) as u8) | 0x80);
                il >>= 7;
            }
            entry.push(il as u8);
            entry.extend_from_slice(&inner);
            // MapValue { fields: [entry] } => 0x0A <len(entry)> <entry>
            let mut map_body = vec![0x0A];
            let mut el = entry.len();
            while el >= 0x80 {
                map_body.push(((el & 0x7F) as u8) | 0x80);
                el >>= 7;
            }
            map_body.push(el as u8);
            map_body.extend_from_slice(&entry);
            // Value { map_value: map_body } => 0x32 <len(map_body)> <map_body>
            let mut outer = vec![0x32];
            let mut ml = map_body.len();
            while ml >= 0x80 {
                outer.push(((ml & 0x7F) as u8) | 0x80);
                ml >>= 7;
            }
            outer.push(ml as u8);
            outer.extend_from_slice(&map_body);
            inner = outer;
        }
        inner.extend_from_slice(&[0x08, 0x01]); // overwritten by boolean_value = true
        inner
    };

    let dunder_1500 = format!("__{}__", "a".repeat(1496));
    let dunder_1501 = format!("__{}__", "a".repeat(1497));
    let ctrl_1501 = format!("{}\x00", "a".repeat(1500));

    let mut edge_wires: Vec<Vec<u8>> = vec![
        vec![],                                                 // empty -> missing value_type
        vec![0x8A, 0x01, 0x02, 0xC0, 0xAF, 0x10, 0x01],         // bad UTF-8 overwritten by int64
        vec![0x52, 0x01, 0x80, 0x08, 0x01],                     // truncated Timestamp overwritten by bool
        vec![0x4A, 0x02, 0x0A, 0x05, 0x08, 0x01],               // truncated Array overwritten by bool
        vec![0x0A, 0x01, b'x', 0x08, 0x01],                     // wrong wire type on tag 1 before valid bool
        vec![0x08, 0x01, 0x9A, 0x01, 0x01, b'x'],               // bool overwritten by Pipeline tag 19 -> unsupported
        vec![0xA2, 0x01, 0x04, 0x0A, 0x02, 0xC0, 0xAF, 0x08, 0x01], // Function(tag 20) with bad UTF-8 overwritten by bool
        vec![
            0x32, 0x12,
            0x0A, 0x07, 0x0A, 0x01, b'k', 0x12, 0x02, 0x10, 0x80, // truncated varint in overwritten MapEntry!
            0x0A, 0x07, 0x0A, 0x01, b'k', 0x12, 0x02, 0x10, 0x01, // valid second MapEntry {"k": 1}
        ],
        vec![0x32, 0x09, 0x0A, 0x07, 0x0A, 0x01, 0x00, 0x12, 0x02, 0x08, 0x01], // Map key U+0000 rejected
        vec![0x32, 0x09, 0x0A, 0x07, 0x0A, 0x01, 0x7F, 0x12, 0x02, 0x08, 0x01], // Map key U+007F (DEL) rejected
        vec![0x32, 0x0A, 0x0A, 0x08, 0x0A, 0x02, 0xC2, 0x85, 0x12, 0x02, 0x08, 0x01], // Map key U+0085 (C1) rejected
    ];
    edge_wires.push(encode_pb_value(&Value::Map(BTreeMap::from([(dunder_1500, Value::Null)]))).encode_to_vec()); // 1500B `__...__` -> rejected
    edge_wires.push(encode_pb_value(&Value::Map(BTreeMap::from([(dunder_1501, Value::Null)]))).encode_to_vec()); // 1501B `__...__` -> deferred/accepted!
    edge_wires.push(encode_pb_value(&Value::Map(BTreeMap::from([(ctrl_1501, Value::Null)]))).encode_to_vec());   // 1501B with NUL -> rejected
    edge_wires.push(wrap_overwritten_array(50)); // 50 * 2 = 100 wire depth -> accepted
    edge_wires.push(wrap_overwritten_array(51)); // 51 * 2 = 102 wire depth -> rejected
    edge_wires.push(wrap_overwritten_map(33));   // 33 * 3 = 99 wire depth  -> accepted
    edge_wires.push(wrap_overwritten_map(34));   // 34 * 3 = 102 wire depth -> rejected

    let mut child = Command::new(c_cli)
        .arg("diff-pb-order")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-pb-order (edge)");
    {
        let mut child_stdin = child.stdin.take().unwrap();
        for ew in &edge_wires {
            let h = to_hex(ew);
            writeln!(child_stdin, "{h}\t{h}").unwrap();
        }
    }
    let out = child.wait_with_output().expect("wait femu_cli (edge)");
    assert!(out.status.success());
    let edge_lines: Vec<String> = BufReader::new(&out.stdout[..])
        .lines()
        .map(|l| l.unwrap())
        .collect();
    assert_eq!(
        edge_lines.len(),
        edge_wires.len(),
        "femu_cli diff-pb-order (edge) returned {} lines for {} inputs",
        edge_lines.len(),
        edge_wires.len()
    );
    for (idx, (ew, line)) in edge_wires.iter().zip(edge_lines.iter()).enumerate() {
        let c_ok = line.starts_with("OK\t");
        let rust_ok = pb::Value::decode(&ew[..])
            .ok()
            .and_then(|pv| decode_pb_value_ref(&pv, 0).ok())
            .is_some();
        assert_eq!(
            c_ok, rust_ok,
            "EDGE WIRE MISMATCH at #{idx} ({ew:02x?}): C={line}, Rust ok={rust_ok}"
        );
    }
    println!(
        "[diff-oracle] Verified {} malformed/overwritten Proto3 wire rejection cases against prost (0 divergences).",
        edge_wires.len()
    );
}

fn run_diff_paths_and_utf8(c_cli: &str) {
    let mut samples: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b".".to_vec(),
        b"..".to_vec(),
        b"...".to_vec(),
        b"_".to_vec(),
        b"__".to_vec(),
        b"___".to_vec(),
        b"____".to_vec(),
        b"__name__".to_vec(),
        b"__type__".to_vec(),
        b"normal_id_123".to_vec(),
        b"has/slash".to_vec(),
        b"ctrl\x00nul".to_vec(),
        b"ctrl\x1funit".to_vec(),
        b"ctrl\x7fdel".to_vec(),
        "ctrl\u{0085}c1".as_bytes().to_vec(),
        "ctrl\u{009F}c1".as_bytes().to_vec(),
        "\u{00A0}nbsp_allowed".as_bytes().to_vec(),
        "\u{FF10}\u{1F600}mixed_utf16".as_bytes().to_vec(),
        vec![b'a'; 1500],
        vec![b'a'; 1501],
        vec![0xED, 0xA0, 0x80],       // surrogate U+D800
        vec![0xC0, 0xAF],             // overlong
        vec![0xF4, 0x90, 0x80, 0x80], // > U+10FFFF
        vec![0xF0, 0x9F, 0x98],       // truncated 4-byte
        b"projects/p1/databases/(default)/documents/users/u1".to_vec(),
        b"projects/documents/databases/documents/documents/users/u1/posts/p2".to_vec(),
        b"projects/-bad/databases/(default)/documents/users/u1".to_vec(),
        b"projects/p1/databases/bad-/documents/users/u1".to_vec(),
        b"projects/p1/databases/(default)/documents/users".to_vec(),
        b"projects/p1/databases/(default)/documents/users/.".to_vec(),
        b"projects/p1/databases/(default)/documents/users/__x__".to_vec(),
    ];

    // Depth 100 vs Depth 101 paths
    let rel100 = (0..100).map(|_| "c/d").collect::<Vec<_>>().join("/");
    let rel101 = (0..101).map(|_| "c/d").collect::<Vec<_>>().join("/");
    samples.push(format!("projects/p1/databases/(default)/documents/{rel100}").into_bytes());
    samples.push(format!("projects/p1/databases/(default)/documents/{rel101}").into_bytes());

    // Exact 6144 charged bytes vs 6145 charged bytes
    let seg1000 = "a".repeat(1000);
    let exact_rel = format!(
        "{seg1000}/{seg1000}/{seg1000}/{seg1000}/{seg1000}/{}",
        "b".repeat(6127 - 5005)
    );
    let over_rel = format!(
        "{seg1000}/{seg1000}/{seg1000}/{seg1000}/{seg1000}/{}",
        "b".repeat(6128 - 5005)
    );
    samples.push(format!("projects/p1/databases/(default)/documents/{exact_rel}").into_bytes());
    samples.push(format!("projects/p1/databases/(default)/documents/{over_rel}").into_bytes());

    // Add 500 pseudo-random byte slices to fuzz UTF-8 / ID / path boundaries
    let mut rng = XorShift64(0x9876_5432_10fe_dcba);
    for _ in 0..500 {
        let len = (rng.next() % 48) as usize;
        let mut b = Vec::with_capacity(len);
        for _ in 0..len {
            b.push((rng.next() & 0xff) as u8);
        }
        samples.push(b);
    }

    let mut child = Command::new(c_cli)
        .arg("diff-path")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-path");

    let mut child_stdin = child.stdin.take().unwrap();
    let samples_clone = samples.clone();
    let writer = std::thread::spawn(move || {
        for s in &samples_clone {
            writeln!(child_stdin, "{}", to_hex(s)).unwrap();
        }
    });

    let out = child.wait_with_output().expect("wait femu_cli diff-path");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-path failed");

    let path_lines: Vec<String> = BufReader::new(&out.stdout[..])
        .lines()
        .map(|l| l.unwrap())
        .collect();
    assert_eq!(
        path_lines.len(),
        samples.len(),
        "femu_cli diff-path returned {} lines for {} samples",
        path_lines.len(),
        samples.len()
    );
    for (idx, (sample, line)) in samples.iter().zip(path_lines.iter()).enumerate() {
        let cols: Vec<&str> = line.split('\t').collect();
        let c_utf8 = cols[0] == "1";
        let c_units: usize = cols[1].parse().unwrap();
        let c_id = cols[2] == "1";
        let c_sfn = cols[3] == "1";
        let c_qfn = cols[4] == "1";
        let c_doc = cols[5] == "1";
        let c_depth: usize = cols[6].parse().unwrap();
        let c_charged: usize = cols[7].parse().unwrap();

        match std::str::from_utf8(sample) {
            Err(_) => {
                assert!(!c_utf8, "UTF-8 false positive at sample #{idx}: {sample:?}");
                assert!(!c_id && !c_sfn && !c_qfn && !c_doc);
            }
            Ok(s) => {
                assert!(c_utf8, "UTF-8 false negative at sample #{idx}: {s:?}");
                assert_eq!(c_units, s.encode_utf16().count(), "UTF-16 unit mismatch at #{idx}");
                assert_eq!(c_id, DocumentId::try_new(s).is_ok(), "DocumentId mismatch on {s:?}");
                assert_eq!(
                    c_sfn,
                    validate_field_name_ref(s, false),
                    "Stored field name mismatch on {s:?}"
                );
                assert_eq!(
                    c_qfn,
                    validate_field_name_ref(s, true),
                    "Query field name mismatch on {s:?}"
                );
                match DocumentPath::from_resource_name(s) {
                    None => assert!(!c_doc, "DocumentPath false positive on {s:?}"),
                    Some(dp) => {
                        assert!(c_doc, "DocumentPath false negative on {s:?}");
                        assert_eq!(c_depth, dp.pairs().len(), "depth mismatch on {s:?}");
                        assert_eq!(
                            c_charged,
                            document_name_size(&dp).unwrap() as usize,
                            "document_name_size mismatch on {s:?}"
                        );
                    }
                }
            }
        }
    }

    println!(
        "[diff-oracle] Verified {} UTF-8, UTF-16 unit, DocumentId, FieldName, and DocumentPath cases (0 divergences).",
        samples.len()
    );
}

fn is_valid_snap_name_ref(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 64 || name == b"__fireemu_baseline__" {
        return false;
    }
    name.iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

fn run_diff_btree(c_cli: &str) {
    run_diff_btree_with(c_cli, 0x1357_9bdf_2468_ace0, 3000, BtreeKeys::Short);
}

/// Keys for the B-tree comparison. `Short` is the original alphabet. `Long` shares prefixes longer than a
/// node's key prefix and varies only near the end. `Binary` holds NUL, 0xFF and the empty key.
#[derive(Clone, Copy, Debug)]
enum BtreeKeys {
    Short,
    Long,
    Binary,
}

/// `btree-fuzz <femu_cli> [--seeds 1,2,3] [--steps N]`: the B-tree comparison over every key alphabet.
fn run_btree_fuzz(c_cli: &str, args: &[String]) {
    let mut seeds: Vec<u64> = vec![1, 2, 3, 4, 5];
    let mut steps = 20_000u64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seeds" => {
                seeds = args[i + 1].split(',').map(|s| s.parse().expect("seed")).collect();
                i += 2;
            }
            "--steps" => {
                steps = args[i + 1].parse().expect("steps");
                i += 2;
            }
            other => panic!("unknown btree-fuzz argument {other}"),
        }
    }
    for keys in [BtreeKeys::Short, BtreeKeys::Long, BtreeKeys::Binary] {
        for &seed in &seeds {
            print!("[diff-oracle] btree-fuzz {keys:?} seed {seed}: ");
            run_diff_btree_with(c_cli, 0x1357_9bdf_2468_ace0 ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), steps, keys);
        }
    }
}

fn run_diff_btree_with(c_cli: &str, seed: u64, steps: u64, keys: BtreeKeys) {
    let mut rng = XorShift64(seed);
    let mut cmds: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();

    let mut live: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut ver: u64 = 0;
    let mut base_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut base_ver: u64 = 0;
    let mut snaps: HashMap<Vec<u8>, (BTreeMap<Vec<u8>, Vec<u8>>, u64)> = HashMap::new();

    let snap_names: Vec<Vec<u8>> = vec![
        b"s1".to_vec(),
        b"s2".to_vec(),
        b"s3.alpha_01-ok".to_vec(),
        b"".to_vec(),
        b"__fireemu_baseline__".to_vec(),
        b"bad/slash".to_vec(),
    ];

    let make_key = |idx: u64| -> Vec<u8> {
        match keys {
            BtreeKeys::Short => {
                if idx % 5 == 0 {
                    format!("long_shared_prefix_0000_{:04}", idx % 320).into_bytes()
                } else {
                    format!("k{:03}", idx % 320).into_bytes()
                }
            }
            BtreeKeys::Long => {
                let mut k = vec![b'p'; 200 + (idx % 3) as usize * 700];
                k.extend_from_slice(format!("{:03}", (idx >> 8) % 400).as_bytes());
                if idx % 7 == 0 {
                    k.push(0x00);
                }
                k
            }
            BtreeKeys::Binary => {
                let n = (idx % 6) as usize;
                (0..n)
                    .map(|i| match (idx >> (8 + 3 * i)) % 4 {
                        0 => 0x00,
                        1 => 0xFF,
                        2 => 0x7F,
                        _ => 0x80,
                    })
                    .collect()
            }
        }
    };

    for step in 0..steps {
        let r = rng.next() % 100;
        if r < 40 {
            let k = make_key(rng.next());
            let v = format!("val_{}", rng.next() % 8).into_bytes();
            cmds.push(format!("PUT\t{}\t{}", to_hex(&k), to_hex(&v)));
            let chg = match live.get(&k) {
                Some(old) if old == &v => false,
                _ => {
                    live.insert(k, v);
                    ver += 1;
                    true
                }
            };
            expected.push(format!(
                "PUT\t0\t{}\t{}\t{}",
                if chg { 1 } else { 0 },
                live.len(),
                ver
            ));
        } else if r < 60 {
            let k = make_key(rng.next());
            cmds.push(format!("DEL\t{}", to_hex(&k)));
            let rem = live.remove(&k).is_some();
            if rem {
                ver += 1;
            }
            expected.push(format!(
                "DEL\t0\t{}\t{}\t{}",
                if rem { 1 } else { 0 },
                live.len(),
                ver
            ));
        } else if r < 72 {
            let k = make_key(rng.next());
            cmds.push(format!("GET\t{}", to_hex(&k)));
            match live.get(&k) {
                Some(v) => expected.push(format!("GET\t1\t{}", to_hex(v))),
                None => expected.push("GET\t0\t".to_string()),
            }
        } else if r < 80 {
            let nm = if step % 9 == 0 {
                format!("slot_{}", step % 20).into_bytes()
            } else {
                snap_names[(rng.next() as usize) % snap_names.len()].clone()
            };
            cmds.push(format!("SNAP\t{}", to_hex(&nm)));
            let ok = if !is_valid_snap_name_ref(&nm) {
                false
            } else if snaps.contains_key(&nm) || snaps.len() < 16 {
                snaps.insert(nm, (live.clone(), ver));
                true
            } else {
                false
            };
            expected.push(format!("SNAP\t{}", if ok { 1 } else { 0 }));
        } else if r < 85 {
            let nm = snap_names[(rng.next() as usize) % snap_names.len()].clone();
            cmds.push(format!("RESTORE\t{}", to_hex(&nm)));
            let ok = if is_valid_snap_name_ref(&nm) {
                if let Some((m, sv)) = snaps.get(&nm) {
                    live = m.clone();
                    ver = *sv;
                    true
                } else {
                    false
                }
            } else {
                false
            };
            expected.push(format!(
                "RESTORE\t{}\t{}\t{}",
                if ok { 1 } else { 0 },
                live.len(),
                ver
            ));
        } else if r < 88 {
            let nm = snap_names[(rng.next() as usize) % snap_names.len()].clone();
            cmds.push(format!("DELSNAP\t{}", to_hex(&nm)));
            let ok = is_valid_snap_name_ref(&nm) && snaps.remove(&nm).is_some();
            expected.push(format!("DELSNAP\t{}", if ok { 1 } else { 0 }));
        } else if r < 90 {
            cmds.push("REBASE".to_string());
            base_map = live.clone();
            base_ver = ver;
            expected.push("REBASE\t1".to_string());
        } else if r < 92 {
            cmds.push("RESET".to_string());
            live = base_map.clone();
            ver = base_ver;
            expected.push(format!("RESET\t1\t{}\t{}", live.len(), ver));
        } else {
            let sbk = (rng.next() % 3) as usize;
            let ebk = (rng.next() % 3) as usize;
            let sk = make_key(rng.next());
            let ek = make_key(rng.next());
            let desc = (rng.next() & 1) != 0;
            let off = (rng.next() % 4) as usize;
            let lim = (rng.next() % 8) as usize;

            cmds.push(format!(
                "SCAN\t{sbk}\t{}\t{ebk}\t{}\t{}\t{off}\t{lim}",
                to_hex(&sk),
                to_hex(&ek),
                if desc { 1 } else { 0 }
            ));

            let empty_inv = sbk != 0
                && ebk != 0
                && (sk > ek || (sk == ek && (sbk == 2 || ebk == 2)));
            let items: Vec<(&Vec<u8>, &Vec<u8>)> = if empty_inv {
                Vec::new()
            } else {
                let b_start = match sbk {
                    0 => Bound::Unbounded,
                    1 => Bound::Included(sk.clone()),
                    _ => Bound::Excluded(sk.clone()),
                };
                let b_end = match ebk {
                    0 => Bound::Unbounded,
                    1 => Bound::Included(ek.clone()),
                    _ => Bound::Excluded(ek.clone()),
                };
                let mut v: Vec<_> = live.range((b_start, b_end)).collect();
                if desc {
                    v.reverse();
                }
                let iter = v.into_iter().skip(off);
                if lim > 0 {
                    iter.take(lim).collect()
                } else {
                    iter.collect()
                }
            };
            let joined = items
                .iter()
                .map(|(k, v)| format!("{}={}", to_hex(k), to_hex(v)))
                .collect::<Vec<_>>()
                .join(",");
            expected.push(format!("SCAN\t{joined}\t{}", items.len()));
        }
    }

    let mut child = Command::new(c_cli)
        .arg("diff-btree")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-btree");
    let mut child_stdin = child.stdin.take().unwrap();
    let cmds_clone = cmds.clone();
    let writer = std::thread::spawn(move || {
        for c in &cmds_clone {
            writeln!(child_stdin, "{c}").unwrap();
        }
    });
    let out = child.wait_with_output().expect("wait femu_cli diff-btree");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-btree failed");

    let lines: Vec<String> = BufReader::new(&out.stdout[..])
        .lines()
        .map(|l| l.unwrap())
        .collect();
    assert_eq!(lines.len(), expected.len());
    for (idx, (got, exp)) in lines.iter().zip(expected.iter()).enumerate() {
        assert_eq!(
            got, exp,
            "BTREE MISMATCH at step #{idx} (`{}`):\n  C    = {got}\n  Rust = {exp}",
            cmds[idx]
        );
    }
    println!(
        "[diff-oracle] Verified {} stateful CoW B+Tree mutations, O(1) snapshots, and bidirectional range scans (0 divergences).",
        expected.len()
    );
}

fn summarize_rust_json(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "N".to_string(),
        JsonValue::Bool(b) => format!("B:{}", if *b { 1 } else { 0 }),
        JsonValue::Int(i) => format!("I:{i}"),
        JsonValue::Float(d) => {
            let norm = if *d == 0.0 { 0.0 } else { *d };
            format!("F:{:016x}", norm.to_bits())
        }
        JsonValue::String(s) => format!("S:{}", to_hex(s.as_bytes())),
        JsonValue::Array(items) => {
            let inner: Vec<String> = items.iter().map(summarize_rust_json).collect();
            format!("[{}]", inner.join(","))
        }
        JsonValue::Object(map) => {
            let inner: Vec<String> = map
                .iter()
                .map(|(k, val)| format!("{}:{}", to_hex(k.as_bytes()), summarize_rust_json(val)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
    }
}

/// `femu_json_format_f64` against `serde_json::to_string(&f64)` (serde_json 1.0.157, `zmij`), the
/// text the reference's REST adapter and services write for a JSON double: powers of two and
/// their neighbours (where the interval that reads back is lopsided), every decimal exponent's
/// edges (the plain / scientific switch at 1e-5 and 1e16), signed zeros, and random bit patterns.
fn run_diff_f64(c_cli: &str) {
    let mut samples: Vec<u64> = Vec::new();
    for bits in [0u64, 1u64 << 63, 1, (1u64 << 63) | 1, 0x7fef_ffff_ffff_ffff, 0x0010_0000_0000_0000] {
        samples.push(bits);
    }
    for e2 in -1074i32..1024 {
        let v = 2f64.powi(e2);
        let b = v.to_bits();
        for d in [-1i64, 0, 1] {
            let nb = (b as i64 + d) as u64 & 0x7fff_ffff_ffff_ffff;
            samples.push(nb);
            samples.push(nb | (1u64 << 63));
        }
    }
    for e10 in -324i32..=308 {
        for mant in ["1", "9", "1.5", "9.999999999999999", "1.0000000000000002"] {
            let Ok(v) = format!("{mant}e{e10}").parse::<f64>() else { continue };
            if !v.is_finite() {
                continue;
            }
            let b = v.to_bits();
            for d in [-1i64, 0, 1] {
                samples.push((b as i64 + d) as u64 & 0x7fff_ffff_ffff_ffff);
            }
        }
    }
    let mut rng = XorShift64(0x0f64_d0b1_e5e7_2026);
    while samples.len() < 250_000 {
        let b = rng.next();
        if (b >> 52) & 0x7ff != 0x7ff {
            samples.push(b);
        }
    }
    samples.push(0x7ff8_0000_0000_0000); // NaN
    samples.push(0x7ff0_0000_0000_0000); // +inf
    samples.push(0xfff0_0000_0000_0000); // -inf

    let mut child = Command::new(c_cli)
        .arg("diff-f64")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-f64");
    let child_stdin = child.stdin.take().unwrap();
    let samples_clone = samples.clone();
    let writer = std::thread::spawn(move || {
        let mut w = std::io::BufWriter::new(child_stdin);
        for b in &samples_clone {
            writeln!(w, "{b:016x}").unwrap();
        }
    });
    let out = child.wait_with_output().expect("wait femu_cli diff-f64");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-f64 failed");
    let lines: Vec<String> = BufReader::new(&out.stdout[..]).lines().map(|l| l.unwrap()).collect();
    assert_eq!(lines.len(), samples.len());
    for (b, line) in samples.iter().zip(lines.iter()) {
        let v = f64::from_bits(*b);
        let exp = if v.is_finite() { serde_json::to_string(&v).unwrap() } else { "NONFINITE".to_owned() };
        assert_eq!(line, &exp, "f64 text mismatch for {b:016x}:\n  C    = {line}\n  Rust = {exp}");
    }
    println!(
        "[diff-oracle] Verified {} f64 JSON texts against serde_json::to_string (0 divergences).",
        samples.len()
    );
}

fn run_diff_json(c_cli: &str) {
    let mut samples: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"null".to_vec(),
        b"true".to_vec(),
        b"false".to_vec(),
        b"0".to_vec(),
        b"-0".to_vec(),
        b"0.0".to_vec(),
        b"-0.0".to_vec(),
        b"01".to_vec(),
        b"-01".to_vec(),
        b"9223372036854775807".to_vec(),
        b"-9223372036854775808".to_vec(),
        b"9223372036854775808".to_vec(),
        b"-9223372036854775809".to_vec(),
        b"1e400".to_vec(),
        b"-1e400".to_vec(),
        br#""""#.to_vec(),
        br#""0123456789abcdef0123456789abcdef_zero_copy""#.to_vec(),
        br#""\n\r\t\b\f\"\\\/""#.to_vec(),
        br#""\u00e9\uD83D\uDE00\uD83E\uDDEF""#.to_vec(),
        br#""\uD800""#.to_vec(),
        br#""\uDC00""#.to_vec(),
        br#""\uD800\u0041""#.to_vec(),
        br#""\u+001""#.to_vec(),
        b"\"raw\x1fctrl\"".to_vec(),
        br#"{"b":1,"a":2,"b":3}"#.to_vec(),
        br#"{"nested":[{"k":"\u0000"},true,null,-42.5e-2]}"#.to_vec(),
        br#"{"trailing":1} extra"#.to_vec(),
        br#"[1,]"#.to_vec(),
    ];
    let d64 = "[".repeat(64) + "1" + &"]".repeat(64);
    let d65 = "[".repeat(65) + "1" + &"]".repeat(65);
    samples.push(d64.into_bytes());
    samples.push(d65.into_bytes());

    let mut rng = XorShift64(0xfeed_face_cafe_beef);
    for i in 0..300 {
        if i % 2 == 0 {
            let s = format!(
                "{{\"id\":{},\"flag\":{},\"msg\":\"str_{}_\\u00a9\",\"arr\":[{},\"dup\"],\"id\":{}}}",
                (rng.next() as i64) >> 12,
                if (rng.next() & 1) == 0 { "true" } else { "false" },
                rng.next() % 10000,
                rng.next() % 999,
                (rng.next() as i64) >> 8
            );
            samples.push(s.into_bytes());
        } else {
            let len = (rng.next() % 40) as usize;
            let mut b = Vec::with_capacity(len);
            for _ in 0..len {
                b.push((rng.next() & 0x7f) as u8);
            }
            samples.push(b);
        }
    }

    let mut child = Command::new(c_cli)
        .arg("diff-json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-json");
    let mut child_stdin = child.stdin.take().unwrap();
    let samples_clone = samples.clone();
    let writer = std::thread::spawn(move || {
        for s in &samples_clone {
            writeln!(child_stdin, "{}", to_hex(s)).unwrap();
        }
    });
    let out = child.wait_with_output().expect("wait femu_cli diff-json");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-json failed");

    let lines: Vec<String> = BufReader::new(&out.stdout[..])
        .lines()
        .map(|l| l.unwrap())
        .collect();
    assert_eq!(lines.len(), samples.len());

    for (idx, (sample, line)) in samples.iter().zip(lines.iter()).enumerate() {
        let rust_res = std::str::from_utf8(sample)
            .ok()
            .and_then(|s| parse_json_ref(s).ok());
        match rust_res {
            None => assert!(
                line.starts_with("ERR\t"),
                "JSON false positive at #{idx} ({:?}): {line}",
                String::from_utf8_lossy(sample)
            ),
            Some(rv) => {
                let exp = format!("OK\t{}", summarize_rust_json(&rv));
                assert_eq!(
                    line, &exp,
                    "JSON mismatch at #{idx} ({:?}):\n  C    = {line}\n  Rust = {exp}",
                    String::from_utf8_lossy(sample)
                );
            }
        }
    }
    println!(
        "[diff-oracle] Verified {} JSON parse, UTF-16 surrogate, number, and duplicate-key cases against fireemu_core_types::json (0 divergences).",
        samples.len()
    );
}

fn sha256_once(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

fn hmac_sha256_ref(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hk = sha256_once(key);
        k_pad[..32].copy_from_slice(&hk);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let ih = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&ih);
    outer.finalize()
}

fn run_diff_crypto(c_cli: &str) {
    let mut cases: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (vec![], vec![]),
        (b"abc".to_vec(), b"key".to_vec()),
        (b"123456789".to_vec(), vec![0x0b; 20]),
        (vec![b'a'; 55], vec![b'k'; 64]),
        (vec![b'a'; 56], vec![b'k'; 65]),
        (vec![b'a'; 64], vec![b'k'; 100]),
        (b"YQ==".to_vec(), b"s".to_vec()),
        (b"abcde".to_vec(), b"s".to_vec()),
        (b"AB".to_vec(), b"s".to_vec()),
        (b"eyJhbGciOiJub25lIn0".to_vec(), b"secret".to_vec()),
    ];

    let mut rng = XorShift64(0x0123_4567_89ab_cdef);
    for i in 0..400usize {
        let dlen = if i < 150 { i } else { (rng.next() % 300) as usize };
        let klen = (rng.next() % 110) as usize;
        let mut d = Vec::with_capacity(dlen);
        for _ in 0..dlen {
            if i % 5 == 0 {
                const URL_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=";
                d.push(URL_CHARS[(rng.next() as usize) % URL_CHARS.len()]);
            } else {
                d.push((rng.next() & 0xff) as u8);
            }
        }
        let mut k = Vec::with_capacity(klen);
        for _ in 0..klen {
            k.push((rng.next() & 0xff) as u8);
        }
        cases.push((d, k));
    }

    let mut child = Command::new(c_cli)
        .arg("diff-crypto")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-crypto");
    let mut child_stdin = child.stdin.take().unwrap();
    let cases_clone = cases.clone();
    let writer = std::thread::spawn(move || {
        for (d, k) in &cases_clone {
            writeln!(child_stdin, "{}\t{}", to_hex(d), to_hex(k)).unwrap();
        }
    });
    let out = child.wait_with_output().expect("wait femu_cli diff-crypto");
    writer.join().unwrap();
    assert!(out.status.success(), "femu_cli diff-crypto failed");

    let lines: Vec<String> = BufReader::new(&out.stdout[..])
        .lines()
        .map(|l| l.unwrap())
        .collect();
    assert_eq!(lines.len(), cases.len());

    for (idx, ((d, k), line)) in cases.iter().zip(lines.iter()).enumerate() {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 7);
        let exp_sha = to_hex(&sha256_once(d));
        let exp_hmac = to_hex(&hmac_sha256_ref(k, d));
        let exp_crc = format!("{:08x}", crc32c(d));
        let exp_b64u = base64url_encode(d);
        let exp_b64s = base64_standard(d);

        assert_eq!(cols[0], exp_sha, "SHA-256 mismatch at #{idx}");
        assert_eq!(cols[1], exp_hmac, "HMAC-SHA256 mismatch at #{idx}");
        assert_eq!(cols[2], exp_crc, "CRC32C mismatch at #{idx}");
        assert_eq!(cols[3], exp_b64u, "Base64url encode mismatch at #{idx}");
        assert_eq!(cols[4], exp_b64s, "Base64 std encode mismatch at #{idx}");

        let rust_dec = std::str::from_utf8(d)
            .ok()
            .and_then(|s| base64url_decode(s).ok());
        match rust_dec {
            None => assert_eq!(cols[5], "0", "Base64url decode false positive at #{idx}"),
            Some(bytes) => {
                assert_eq!(cols[5], "1", "Base64url decode false negative at #{idx}");
                assert_eq!(cols[6], to_hex(&bytes), "Base64url decoded bytes mismatch at #{idx}");
            }
        }
    }
    println!(
        "[diff-oracle] Verified {} SHA-256, HMAC-SHA256, ARM64 CRC32C, Base64, and Base64url cases against fireemu crates (0 divergences).",
        cases.len()
    );
}

fn write_bench_fixtures_and_run_rust_bench(iters: u64) {
    let val_a = Value::Map(BTreeMap::from([
        (
            "active".to_string(),
            Value::Boolean(true),
        ),
        (
            "embedding".to_string(),
            Value::Vector(vec![0.125, -0.875, 1.5, 3.25, -2.0, 0.5, 0.0, 4.125]),
        ),
        (
            "owner".to_string(),
            Value::Reference(
                "projects/my-prod-project-01/databases/(default)/documents/users/user_998877"
                    .to_string(),
            ),
        ),
        (
            "score".to_string(),
            Value::Integer((1_i64 << 53) + 1),
        ),
        (
            "tags".to_string(),
            Value::Array(vec![
                Value::String("verified".to_string()),
                Value::String("production-strict".to_string()),
                Value::Timestamp(Timestamp::new(1_700_000_123, 456_000).unwrap()),
            ]),
        ),
    ]));

    let val_b = Value::Map(BTreeMap::from([
        (
            "active".to_string(),
            Value::Boolean(true),
        ),
        (
            "embedding".to_string(),
            Value::Vector(vec![0.125, -0.875, 1.5, 3.25, -2.0, 0.5, 0.0, 4.25]),
        ),
        (
            "owner".to_string(),
            Value::Reference(
                "projects/my-prod-project-01/databases/(default)/documents/users/user_998878"
                    .to_string(),
            ),
        ),
        (
            "score".to_string(),
            Value::Double(9_007_199_254_740_992.0),
        ),
        (
            "tags".to_string(),
            Value::Array(vec![
                Value::String("verified".to_string()),
                Value::String("production-strict".to_string()),
                Value::Timestamp(Timestamp::new(1_700_000_123, 456_000).unwrap()),
            ]),
        ),
    ]));

    let wire_a = encode_pb_value(&val_a).encode_to_vec();
    let wire_b = encode_pb_value(&val_b).encode_to_vec();

    let mut f = File::create("build/bench_fixtures.bin").expect("create bench_fixtures.bin");
    f.write_all(&(wire_a.len() as u32).to_le_bytes()).unwrap();
    f.write_all(&wire_a).unwrap();
    f.write_all(&(wire_b.len() as u32).to_le_bytes()).unwrap();
    f.write_all(&wire_b).unwrap();

    let doc_path_str = "projects/my-prod-project-01/databases/(default)/documents/organizations/org_987654/workspaces/ws_alpha/members/user_1234567890";

    // Rust Benchmark 1: prost decode + Value decode + canonical_cmp
    let mut sink_cmp: i32 = 0;
    let t0 = Instant::now();
    for _ in 0..iters {
        let pba = pb::Value::decode(black_box(&wire_a[..])).unwrap();
        let pbb = pb::Value::decode(black_box(&wire_b[..])).unwrap();
        let da = decode_pb_value_ref(&pba, 0).unwrap();
        let db = decode_pb_value_ref(&pbb, 0).unwrap();
        sink_cmp = sink_cmp.wrapping_add(da.canonical_cmp(&db) as i32);
    }
    let dt_decode_cmp = t0.elapsed().as_nanos() as f64;

    // Rust Benchmark 2: Pre-decoded Value AST `canonical_cmp` (used during BTree/index lookups in Rust fireemu)
    let t0 = Instant::now();
    for _ in 0..iters {
        sink_cmp = sink_cmp.wrapping_add(black_box(&val_a).canonical_cmp(black_box(&val_b)) as i32);
    }
    let dt_ast_cmp = t0.elapsed().as_nanos() as f64;

    // Rust Benchmark 3: DocumentPath::from_resource_name + document_name_size
    let mut sink_bytes: usize = 0;
    let t0 = Instant::now();
    for _ in 0..iters {
        if let Some(dp) = DocumentPath::from_resource_name(black_box(doc_path_str)) {
            sink_bytes = sink_bytes.wrapping_add(document_name_size(&dp).unwrap() as usize);
        }
    }
    let dt_path = t0.elapsed().as_nanos() as f64;

    println!(
        "BENCH_RUST\tdecode_and_order_ns={:.2}\tpredecoded_cmp_ns={:.2}\tpath_parse_ns={:.2}\tsink={}/{}",
        dt_decode_cmp / (iters as f64),
        dt_ast_cmp / (iters as f64),
        dt_path / (iters as f64),
        sink_cmp,
        sink_bytes
    );

    // --- Milestone 2 Reference Benchmarks ---
    // Rust Benchmark 4: 1,000-doc BTreeMap clone snapshot + 4 mutations + restore (matches visible_snapshot clone)
    let mut btree: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for d in 0..1000u32 {
        btree.insert(
            format!("projects/p1/docs/users/user_{d:06}").into_bytes(),
            format!("payload_document_body_{d:06}_0123456789abcdef").into_bytes(),
        );
    }
    let snap_iters = (iters / 10).max(1000);
    let mut sink_snap: usize = 0;
    let t0 = Instant::now();
    for _ in 0..snap_iters {
        let snap = black_box(&btree).clone();
        btree.insert(b"projects/p1/docs/users/user_000100".to_vec(), b"mutated_1".to_vec());
        btree.insert(b"projects/p1/docs/users/user_000500".to_vec(), b"mutated_2".to_vec());
        btree.remove(b"projects/p1/docs/users/user_000750".as_slice());
        btree.insert(b"projects/p1/docs/users/user_001005".to_vec(), b"inserted_new".to_vec());
        btree = snap;
        sink_snap = sink_snap.wrapping_add(btree.len());
    }
    let dt_snap = t0.elapsed().as_nanos() as f64;

    // Rust Benchmark 5: fireemu_core_types::json::parse + `.get("sub")` on realistic Auth token JSON
    let auth_json = concat!(
        "{\"iss\":\"https://securetoken.google.com/my-prod-project-01\",",
        "\"aud\":\"my-prod-project-01\",\"auth_time\":1700000000,",
        "\"user_id\":\"user_9988776655\",\"sub\":\"user_9988776655\",",
        "\"iat\":1700000000,\"exp\":1700003600,\"email\":\"alice@example.com\",",
        "\"email_verified\":true,\"firebase\":{\"sign_in_provider\":\"password\"}}"
    );
    let mut sink_json: usize = 0;
    let t0 = Instant::now();
    for _ in 0..iters {
        let jroot = parse_json_ref(black_box(auth_json)).unwrap();
        if let Some(s) = jroot.get("sub").and_then(|v| v.as_str()) {
            sink_json = sink_json.wrapping_add(s.len());
        }
    }
    let dt_json = t0.elapsed().as_nanos() as f64;

    // Rust Benchmark 6: 1 KiB Storage `Crc32c` + `Sha256` + `base64url_encode`
    let mut blob1k = [0u8; 1024];
    for (i, b) in blob1k.iter_mut().enumerate() {
        *b = (i.wrapping_mul(31).wrapping_add(7)) as u8;
    }
    let mut sink_crc: u32 = 0;
    let t0 = Instant::now();
    for _ in 0..iters {
        let c = crc32c(black_box(&blob1k));
        let digest = sha256_once(black_box(&blob1k));
        let b64 = base64url_encode(&digest);
        sink_crc ^= c ^ (b64.len() as u32);
    }
    let dt_crypto = t0.elapsed().as_nanos() as f64;

    println!(
        "BENCH_RUST_M2\tbtree_snap_cycle_ns={:.2}\tjson_parse_ns={:.2}\tcrypto_1k_ns={:.2}\tsink={}/{}/{}",
        dt_snap / (snap_iters as f64),
        dt_json / (iters as f64),
        dt_crypto / (iters as f64),
        sink_snap,
        sink_json,
        sink_crc
    );

    // --- Milestone 3 Reference Benchmarks ---
    // Rust Benchmark 7: `LogicalInstant::parse_rfc3339` + `to_rfc3339` + `to_rfc3339_protobuf`
    let ts_in = "2026-08-29T21:01:00.123456+09:00";
    let mut sink_rfc: usize = 0;
    let t0 = Instant::now();
    for _ in 0..iters {
        if let Ok(inst) = LogicalInstant::parse_rfc3339(black_box(ts_in)) {
            let s1 = inst.to_rfc3339().unwrap();
            let s2 = inst.to_rfc3339_protobuf().unwrap();
            sink_rfc = sink_rfc.wrapping_add(s1.len() + s2.len());
        }
    }
    let dt_rfc = t0.elapsed().as_nanos() as f64;

    // Rust Benchmark 8: Host guard + REST `:commit` path split + `%`-decode + UTF-8 check
    let raw_path = "/v1/projects/demo-fireemu/databases/(default)/documents/users/alice%3A01:commit";
    let policy = HostPolicy::default();
    let mut sink_wire: usize = 0;
    let t0 = Instant::now();
    for _ in 0..iters {
        let _ = host_guard_admits_ref(&policy, HttpVersion::Http11, [black_box(&b"127.0.0.1:8080"[..])]);
        if let Ok((segs, cm)) = rest_split_and_decode_ref(black_box(raw_path.as_bytes())) {
            sink_wire = sink_wire.wrapping_add(segs.len() + cm.len());
        }
    }
    let dt_rest_wire = t0.elapsed().as_nanos() as f64;

    println!(
        "BENCH_RUST_M3\trfc3339_roundtrip_ns={:.2}\trest_host_and_path_ns={:.2}\tsink={}/{}",
        dt_rfc / (iters as f64),
        dt_rest_wire / (iters as f64),
        sink_rfc,
        sink_wire
    );

    // --- Milestone 4 Reference Benchmarks ---
    // Rust Benchmark 9a & 9b: `fireemu_core_rules::regex::Regex::is_full_match` (email + pathological `^(a+)+b$` on 18 `'a'`s + `'!'`)
    let re_email =
        RulesRegex::new("^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,12}$").unwrap();
    let re_redos = RulesRegex::new("^(a+)+b$").unwrap();
    let email_subj = "alice.verified_2026+fstar@fireemu-prod.example.org";
    let redos_subj = "aaaaaaaaaaaaaaaaaa!";
    let mut sink_re: usize = 0;
    let t0 = Instant::now();
    for _ in 0..iters {
        if let Ok(m) = re_email.is_full_match(black_box(email_subj)) {
            sink_re = sink_re.wrapping_add(usize::from(m));
        }
    }
    let dt_re_email = t0.elapsed().as_nanos() as f64;

    let redos_iters = (iters / 50).max(200);
    // Note: backtracking on 18 `'a'`s hits the 200,000-step budget per call; cap wall-time loop to max(200, min(redos_iters, 500)) so `make bench` stays crisp!
    let rust_redos_iters = redos_iters.min(400);
    let t0 = Instant::now();
    for _ in 0..rust_redos_iters {
        if let Ok(m) = re_redos.is_full_match(black_box(redos_subj)) {
            sink_re = sink_re.wrapping_add(usize::from(m));
        }
    }
    let dt_re_redos = t0.elapsed().as_nanos() as f64;

    // Rust Benchmark 10: `fireemu_core_rules::eval::evaluate_request`
    let bench_rules_src = concat!(
        "rules_version = '2';\n",
        "service cloud.firestore {\n",
        "  match /databases/{db}/documents {\n",
        "    function validBio(b) {\n",
        "      return b is string && b.size() <= 64 && b.matches('^[a-zA-Z0-9 _.-]+$');\n",
        "    }\n",
        "    match /users/{uid} {\n",
        "      allow update: if request.auth != null && request.auth.uid == uid\n",
        "        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['bio', 'score'])\n",
        "        && validBio(request.resource.data.bio) && request.resource.data.score >= resource.data.score;\n",
        "    }\n",
        "  }\n",
        "}\n"
    );
    let loaded_rules = LoadedRules::from_source(bench_rules_src).unwrap();
    let ruleset_ref = loaded_rules.ruleset.as_ref().unwrap();
    let make_res_map = |bio: &str, score: i64| -> RulesValue {
        let data = RulesValue::Map(BTreeMap::from([
            ("bio".to_string(), RulesValue::String(bio.to_string())),
            ("role".to_string(), RulesValue::String("member".to_string())),
            ("score".to_string(), RulesValue::Int(score)),
        ]));
        RulesValue::Map(BTreeMap::from([
            (
                "__name__".to_string(),
                RulesValue::Path(vec![
                    "databases".to_string(),
                    "(default)".to_string(),
                    "documents".to_string(),
                    "users".to_string(),
                    "alice".to_string(),
                ]),
            ),
            ("data".to_string(), data),
            ("id".to_string(), RulesValue::String("alice".to_string())),
        ]))
    };
    let rctx = RequestContext {
        service: RulesService::Firestore,
        method: RulesMethod::Update,
        path: "/databases/(default)/documents/users/alice".to_string(),
        auth: Some(AuthContext {
            uid: "alice".to_string(),
            token: BTreeMap::from([("sub".to_string(), RulesValue::String("alice".to_string()))]),
        }),
        resource: Some(make_res_map("old bio", 10)),
        request_resource: Some(make_res_map("verified fstar bio", 42)),
        time_unix_nanos: 1_788_004_860_000_000_000,
        abstract_path: false,
        request_query: None,
    };
    let cel_iters = (iters / 5).max(10_000);
    let mut sink_cel: u64 = 0;
    let t0 = Instant::now();
    for _ in 0..cel_iters {
        let rep = evaluate_request(black_box(ruleset_ref), black_box(&rctx));
        if rep.decision == Decision::Allow {
            sink_cel = sink_cel.wrapping_add(rep.expressions_evaluated);
        }
    }
    let dt_cel = t0.elapsed().as_nanos() as f64;

    // Rust Benchmark 11: `FirestoreState::run_query` (`where active == true && score >= 500`, `orderBy score DESC`, `limit 10`) over 64 docs
    let mut fs_state = FirestoreState::new();
    let proj = ProjectId::try_new("p1").unwrap();
    let db = DatabaseId::default_database();
    let now = LogicalInstant::from_unix_seconds(1_788_004_860);
    let mut seed_writes = Vec::with_capacity(64);
    for d in 0..64i64 {
        let dp = DocumentPath::from_resource_name(&format!(
            "projects/{}/databases/{}/documents/items/item_{d:03}",
            proj.as_str(),
            db.as_str()
        ))
        .unwrap();
        let fields = BTreeMap::from([
            ("active".to_string(), Value::Boolean(d % 3 != 0)),
            ("score".to_string(), Value::Integer(d * 25)),
        ]);
        seed_writes.push(FsWrite {
            op: WriteOp::Set {
                path: dp,
                fields,
                update_mask: None,
            },
            precondition: None,
            transforms: Vec::new(),
        });
    }
    fs_state.commit(&seed_writes, None, now).unwrap();

    let rust_query = Query {
        scope: QueryScope::collection(None, CollectionId::try_new("items").unwrap()),
        filter: Some(FilterExpr::And(vec![
            FilterExpr::Field {
                field: FieldPath::from_segments(["active"]).unwrap(),
                op: FieldOp::Equal,
                value: Value::Boolean(true),
            },
            FilterExpr::Field {
                field: FieldPath::from_segments(["score"]).unwrap(),
                op: FieldOp::GreaterThanOrEqual,
                value: Value::Integer(500),
            },
        ])),
        order_by: vec![OrderClause {
            field: FieldPath::from_segments(["score"]).unwrap(),
            direction: Direction::Descending,
        }],
        start_at: None,
        end_at: None,
        offset: 0,
        limit: Some(10),
        projection: None,
        find_nearest: None,
        production_refusals: false,
    };
    let q_iters = (iters / 100).max(1000);
    let mut sink_q: usize = 0;
    let t0 = Instant::now();
    for _ in 0..q_iters {
        let docs = fs_state.run_query(black_box(&rust_query), None).unwrap();
        sink_q = sink_q.wrapping_add(docs.len());
    }
    let dt_query = t0.elapsed().as_nanos() as f64;

    println!(
        "BENCH_RUST_M4\tre2_email_ns={:.2}\tre2_redos18_ns={:.2}\tcel_eval_ns={:.2}\tquery_64docs_ns={:.2}\tsink={}/{}/{}",
        dt_re_email / (iters as f64),
        dt_re_redos / (rust_redos_iters as f64),
        dt_cel / (cel_iters as f64),
        dt_query / (q_iters as f64),
        sink_re,
        sink_cel,
        sink_q
    );
}

fn rest_split_and_decode_ref(raw: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<u8>), &'static str> {
    if raw.is_empty() || raw[0] != b'/' {
        return Err("missing leading slash");
    }
    if raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err("ctl");
    }
    let last_slash = raw.iter().rposition(|&b| b == b'/').unwrap_or(0);
    let mut path_part = raw;
    let mut custom_method = Vec::new();
    if let Some(rel_colon) = raw[last_slash + 1..].iter().rposition(|&b| b == b':') {
        let colon_idx = last_slash + 1 + rel_colon;
        let m = &raw[colon_idx + 1..];
        if m.is_empty() {
            return Err("empty custom method");
        }
        custom_method = m.to_vec();
        path_part = &raw[..colon_idx];
    }
    if path_part.len() == 1 {
        return Ok((Vec::new(), custom_method));
    }
    let mut segs = Vec::new();
    for raw_seg in path_part[1..].split(|&b| b == b'/') {
        let mut dec = Vec::with_capacity(raw_seg.len());
        let mut i = 0usize;
        while i < raw_seg.len() {
            let b = raw_seg[i];
            if b == b'%' {
                if i + 2 >= raw_seg.len() {
                    return Err("pct eof");
                }
                let hi = (raw_seg[i + 1] as char).to_digit(16).ok_or("pct hex")?;
                let lo = (raw_seg[i + 2] as char).to_digit(16).ok_or("pct hex")?;
                let byte = ((hi << 4) | lo) as u8;
                if byte == b'/' || byte == 0 {
                    return Err("encoded slash or nul");
                }
                dec.push(byte);
                i += 3;
            } else {
                dec.push(b);
                i += 1;
            }
        }
        std::str::from_utf8(&dec).map_err(|_| "utf8")?;
        segs.push(dec);
    }
    Ok((segs, custom_method))
}

fn grpc_pct_encode_ref(msg: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(msg.len());
    for &b in msg {
        if b == b'%' || !(0x20..=0x7e).contains(&b) {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0xf) as usize] as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

fn run_diff_clock(c_cli: &str) {
    let mut child = Command::new(c_cli)
        .arg("diff-clock")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-clock");

    let mut rfc_cases: Vec<Vec<u8>> = vec![
        b"1970-01-01T00:00:00Z".to_vec(),
        b"0000-01-01T00:00:00.001Z".to_vec(),
        b"0000-01-01T00:00:00+23:59".to_vec(),
        b"1969-12-31T23:59:59.000001Z".to_vec(),
        b"1969-12-31T23:59:59.999999999Z".to_vec(),
        b"2000-02-29T12:34:56.789z".to_vec(),
        b"2100-02-29T12:34:56Z".to_vec(),
        b"2024-02-29T00:00:00-00:00".to_vec(),
        b"2023-02-29T00:00:00Z".to_vec(),
        b"2026-08-29T12:01:00Z".to_vec(),
        b"2026-08-29t21:01:00.125+09:00".to_vec(),
        b"2026-08-29T06:31:00.123456-05:30".to_vec(),
        b"2026-06-30T23:59:60Z".to_vec(),
        b"9999-12-31T23:59:59.999999999Z".to_vec(),
        b"9999-12-31T23:59:59-23:59".to_vec(),
        b"2026-08-29T12:00:00.Z".to_vec(),
        b"2026-08-29T12:00:00.1234567890Z".to_vec(),
        b"2026-08-29 12:00:00Z".to_vec(),
        b"2026-13-01T00:00:00Z".to_vec(),
        b"2026-00-01T00:00:00Z".to_vec(),
        b"2026-08-00T00:00:00Z".to_vec(),
        b"2026-08-29T24:00:00Z".to_vec(),
        b"2026-08-29T12:60:00Z".to_vec(),
        b"2026-08-29T12:00:00+24:00".to_vec(),
        b"2026-08-29T12:00:00+00:60".to_vec(),
        b"2026-08-29T12:00:00Z ".to_vec(),
        b"".to_vec(),
    ];

    let mut rng: u64 = 0x517cc1b727220a95;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for _ in 0..300 {
        let y = next_u64() % 10000;
        let m = (next_u64() % 14) as u32;
        let d = (next_u64() % 33) as u32;
        let hh = (next_u64() % 26) as u32;
        let mm = (next_u64() % 62) as u32;
        let ss = (next_u64() % 62) as u32;
        let frac_mode = next_u64() % 4;
        let frac = match frac_mode {
            0 => String::new(),
            1 => format!(".{:03}", next_u64() % 1000),
            2 => format!(".{:06}", next_u64() % 1_000_000),
            _ => format!(".{:09}", next_u64() % 1_000_000_000),
        };
        let tz = match next_u64() % 3 {
            0 => "Z".to_string(),
            1 => format!("+{:02}:{:02}", next_u64() % 25, next_u64() % 61),
            _ => format!("-{:02}:{:02}", next_u64() % 25, next_u64() % 61),
        };
        let sep = if (next_u64() & 1) == 0 { 'T' } else { 't' };
        rfc_cases.push(format!("{y:04}-{m:02}-{d:02}{sep}{hh:02}:{mm:02}:{ss:02}{frac}{tz}").into_bytes());
    }

    // Shared simulated OS clock reading for `VirtualClock::following_with`
    let sim_reading = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
    let sim_clone = sim_reading.clone();
    let mut rust_vc = VirtualClock::following_with(
        LogicalInstant::from_unix_seconds(1_788_004_860),
        std::sync::Arc::new(move || i128::from(sim_clone.load(std::sync::atomic::Ordering::SeqCst))),
        0,
    );

    #[derive(Clone)]
    enum ClockOp {
        Rfc(Vec<u8>),
        Sample(i64),
        Adv(i64, i64),
        Set(i64, bool, i64),
    }

    let mut ops: Vec<ClockOp> = rfc_cases.into_iter().map(ClockOp::Rfc).collect();
    let mut cur_r: i64 = 0;
    for step in 0..120 {
        // Occasionally jump simulated OS clock backwards to test `PeakDrift` clamping!
        if step % 7 == 3 {
            cur_r -= 25_000_000;
        } else {
            cur_r += (next_u64() % 80_000_000) as i64;
        }
        match next_u64() % 3 {
            0 => ops.push(ClockOp::Sample(cur_r)),
            1 => {
                let dms = (next_u64() % 5000) as i64 - 500;
                ops.push(ClockOp::Adv(dms, cur_r));
            }
            _ => {
                let ts = 1_788_004_860 + ((next_u64() % 400) as i64 - 200);
                let ab = (next_u64() & 1) != 0;
                ops.push(ClockOp::Set(ts, ab, cur_r));
            }
        }
    }

    {
        let stdin = child.stdin.as_mut().unwrap();
        for op in &ops {
            match op {
                ClockOp::Rfc(b) => writeln!(stdin, "RFC\t{}", to_hex(b)).unwrap(),
                ClockOp::Sample(r) => writeln!(stdin, "VC_SAMPLE\t{r}").unwrap(),
                ClockOp::Adv(dms, r) => writeln!(stdin, "VC_ADV\t{dms}\t{r}").unwrap(),
                ClockOp::Set(ts, ab, r) => {
                    writeln!(stdin, "VC_SET\t{ts}\t{}\t{r}", if *ab { 1 } else { 0 }).unwrap()
                }
            }
        }
    }

    let out = child.wait_with_output().expect("wait diff-clock");
    assert!(out.status.success(), "femu_cli diff-clock failed");
    let reader = BufReader::new(&out.stdout[..]);
    let lines: Vec<String> = reader.lines().map(|l| l.unwrap()).collect();
    assert_eq!(lines.len(), ops.len());

    for (idx, (op, line)) in ops.iter().zip(lines.iter()).enumerate() {
        let parts: Vec<&str> = line.split('\t').collect();
        match op {
            ClockOp::Rfc(raw) => {
                let ref_res = std::str::from_utf8(raw)
                    .ok()
                    .and_then(|s| LogicalInstant::parse_rfc3339(s).ok());
                match ref_res {
                    None => assert_eq!(parts[1], "ERR", "RFC mismatch #{idx}: {:?}", String::from_utf8_lossy(raw)),
                    Some(inst) => {
                        assert_eq!(parts[1], "OK", "RFC false reject #{idx}: {:?}", String::from_utf8_lossy(raw));
                        let hi: i64 = parts[2].parse().unwrap();
                        let lo: u64 = parts[3].parse().unwrap();
                        let c_nanos = ((hi as i128) << 64) | (lo as i128);
                        assert_eq!(c_nanos, inst.as_nanos(), "RFC nanos #{idx}");
                        let ref_std = inst.to_rfc3339().unwrap_or_else(|_| "ERR".to_string());
                        let ref_pb = inst.to_rfc3339_protobuf().unwrap_or_else(|_| "ERR".to_string());
                        assert_eq!(parts[4], ref_std, "to_rfc3339 #{idx}");
                        assert_eq!(parts[5], ref_pb, "to_rfc3339_protobuf #{idx}");
                    }
                }
            }
            ClockOp::Sample(r) => {
                sim_reading.store(*r, std::sync::atomic::Ordering::SeqCst);
                let ref_now = rust_vc.now().to_rfc3339().unwrap();
                assert_eq!(parts[1], ref_now, "VC_SAMPLE #{idx}");
            }
            ClockOp::Adv(dms, r) => {
                sim_reading.store(*r, std::sync::atomic::Ordering::SeqCst);
                let ref_ok = rust_vc.advance(LogicalDuration::from_millis(*dms)).is_ok();
                assert_eq!(parts[1] == "1", ref_ok, "VC_ADV ok #{idx}");
                assert_eq!(parts[2].parse::<u64>().unwrap(), rust_vc.snapshot().revision, "VC_ADV rev #{idx}");
                assert_eq!(parts[4].parse::<u128>().unwrap(), rust_vc.snapshot().elapsed_nanos, "VC_ADV elapsed #{idx}");
            }
            ClockOp::Set(ts, ab, r) => {
                sim_reading.store(*r, std::sync::atomic::Ordering::SeqCst);
                let target = LogicalInstant::from_unix_seconds(*ts);
                let ref_ok = if *ab {
                    rust_vc.try_set_allow_backwards(target).is_ok()
                } else {
                    rust_vc.set(target).is_ok()
                };
                assert_eq!(parts[1] == "1", ref_ok, "VC_SET ok #{idx}");
                assert_eq!(parts[2].parse::<u64>().unwrap(), rust_vc.snapshot().revision, "VC_SET rev #{idx}");
                assert_eq!(parts[3].parse::<u32>().unwrap(), rust_vc.backwards_sets(), "VC_SET bwd #{idx}");
                assert_eq!(parts[4].parse::<u128>().unwrap(), rust_vc.snapshot().elapsed_nanos, "VC_SET elapsed #{idx}");
            }
        }
    }
    println!(
        "[diff-oracle] {} RFC 3339 + VirtualClock (`INV-TIME-001` & `PeakDrift`) ops matched reference `fireemu` 100%.",
        ops.len()
    );
}

fn run_diff_wire(c_cli: &str) {
    let mut child = Command::new(c_cli)
        .arg("diff-wire")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-wire");

    let host_samples: Vec<(bool, bool, usize, &[u8])> = vec![
        (false, false, 0, b""),
        (false, false, 1, b"localhost"),
        (false, false, 1, b"LOCALHOST.:8080"),
        (false, false, 1, b"sub.localhost:9099"),
        (false, false, 1, b"host.docker.internal:8080"),
        (false, false, 1, b"internal"),
        (false, true, 1, b"internal"),
        (false, true, 1, b"firestore_svc:8080"),
        (false, false, 1, b"firestore_svc:8080"),
        (false, false, 1, b"ns.firebaseio.com"),
        (false, false, 1, b"ns.firebasedatabase.app:443"),
        (false, false, 1, b"preview.cloudworkstations.dev"),
        (false, false, 1, b"codespace-8080.app.github.dev"),
        (false, false, 1, b"box.home.arpa"),
        (false, false, 1, b"my.local."),
        (false, false, 1, b"unit.test"),
        (false, false, 1, b"127.0.0.1:8080"),
        (false, false, 1, b"10.0.2.2"),
        (false, false, 1, b"010.0.0.1"),
        (false, false, 1, b"256.0.0.1"),
        (false, false, 1, b"[::1]:8080"),
        (false, false, 1, b"[::]"),
        (false, false, 1, b"[::ffff:127.0.0.1]:8080"),
        (false, false, 1, b"[2001:db8::1]"),
        (false, false, 1, b"[2001:db8:::1]"),
        (false, false, 1, b"[::1]:70000"),
        (false, false, 1, b"[::1]:"),
        (false, false, 1, b"localhost:0"),
        (false, false, 1, b"localhost:65535"),
        (false, false, 1, b"localhost:65536"),
        (false, false, 1, b"evil.example.com"),
        (true, false, 1, b"evil.example.com"),
        (false, false, 2, b"localhost"),
        (true, false, 2, b"localhost"),
        (false, false, 1, b"..localhost"),
        (false, false, 1, b"localhost.."),
    ];

    let rest_paths: Vec<&[u8]> = vec![
        b"/",
        b"/v1/projects/p/databases/(default)/documents/users/alice",
        b"/v1/projects/p/databases/(default)/documents/users/id%3A01:commit",
        b"/v1/projects/p/databases/(default)/documents:runQuery",
        b"/v1/projects/p/databases/(default)/documents/users/a+b%20c",
        b"/v1/projects/p/databases/(default)/documents/users/a%2Fb",
        b"/v1/projects/p/databases/(default)/documents/users/a%2fb",
        b"/v1/projects/p/databases/(default)/documents/users/a%00b",
        b"/v1/projects/p/databases/(default)/documents/users/bad%2",
        b"/v1/projects/p/databases/(default)/documents/users/bad%ZZ",
        b"/v1/projects/p/databases/(default)/documents/users/%FF",
        b"/v1/projects/p/databases/(default)/documents/users/trailing:",
        b"no_leading_slash",
    ];

    let grpc_msgs: Vec<Vec<u8>> = vec![
        b"Request payload size exceeds the limit: 11534336 bytes.".to_vec(),
        b"100% deterministic\nline2\t\x7f\x00\xff ~!".to_vec(),
        (0u8..=255u8).collect(),
    ];

    {
        let stdin = child.stdin.as_mut().unwrap();
        for &(is_h2, single_lbl, hc, hbytes) in &host_samples {
            writeln!(
                stdin,
                "HOST\t{}\t{}\t{}\t{}",
                if is_h2 { 1 } else { 0 },
                if single_lbl { 1 } else { 0 },
                hc,
                to_hex(hbytes)
            )
            .unwrap();
        }
        for p in &rest_paths {
            writeln!(stdin, "RESTPATH\t{}", to_hex(p)).unwrap();
        }
        for m in &grpc_msgs {
            writeln!(stdin, "GRPCMSG\t{}", to_hex(m)).unwrap();
        }
    }

    let out = child.wait_with_output().expect("wait diff-wire");
    assert!(out.status.success(), "femu_cli diff-wire failed");
    let lines: Vec<String> = BufReader::new(&out.stdout[..]).lines().map(|l| l.unwrap()).collect();
    assert_eq!(lines.len(), host_samples.len() + rest_paths.len() + grpc_msgs.len());

    let mut cursor = 0usize;
    for &(is_h2, single_lbl, hc, hbytes) in &host_samples {
        let policy = HostPolicy::new(Vec::new(), single_lbl);
        let iter: Vec<&[u8]> = (0..hc).map(|_| hbytes).collect();
        // The standalone guard accepts HTTP/1.0. The framing suite checks mandatory Host on HTTP/1.1.
        let version = if is_h2 { HttpVersion::Http2 } else { HttpVersion::Http10 };
        let ref_ok = host_guard_admits_ref(&policy, version, iter).is_ok();
        let parts: Vec<&str> = lines[cursor].split('\t').collect();
        assert_eq!(
            parts[1] == "1",
            ref_ok,
            "HostGuard mismatch for {:?} (h2={is_h2}, single={single_lbl}, hc={hc})",
            String::from_utf8_lossy(hbytes)
        );
        cursor += 1;
    }

    for &p in &rest_paths {
        let ref_res = rest_split_and_decode_ref(p);
        let parts: Vec<&str> = lines[cursor].split('\t').collect();
        match ref_res {
            Err(_) => assert_eq!(parts[1], "ERR", "RESTPATH expected ERR for {:?}", String::from_utf8_lossy(p)),
            Ok((segs, cm)) => {
                assert_eq!(parts[1], "OK", "RESTPATH expected OK for {:?}", String::from_utf8_lossy(p));
                assert_eq!(parts[2], to_hex(&cm), "RESTPATH custom_method {:?}", String::from_utf8_lossy(p));
                let seg_hex: String = segs.iter().map(|s| to_hex(s)).collect::<Vec<_>>().join(",");
                assert_eq!(parts[3], seg_hex, "RESTPATH segments {:?}", String::from_utf8_lossy(p));
            }
        }
        cursor += 1;
    }

    for m in &grpc_msgs {
        let ref_enc = grpc_pct_encode_ref(m);
        let parts: Vec<&str> = lines[cursor].split('\t').collect();
        assert_eq!(parts[1], ref_enc, "GRPCMSG mismatch");
        cursor += 1;
    }

    println!(
        "[diff-oracle] {} HostGuard + REST `:customMethod`/`%2F` + `grpc-message` cases matched reference `fireemu` 100%.",
        lines.len()
    );
}

fn run_diff_re2(c_cli: &str) {
    let match_cases: Vec<(&str, &str)> = vec![
        ("^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,6}$", "alice+tag@example.org"),
        ("^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,6}$", "ALICE@example.org"),
        ("(?i)^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,6}$", "ALICE@EXAMPLE.ORG"),
        ("(?s)^a.b$", "a\nb"),
        ("^a.b$", "a\nb"),
        ("(?m)^foo$\\n^bar$", "foo\nbar"),
        ("^\\Ahello\\z$", "hello"),
        ("\\bword\\b", "word"),
        ("\\bword\\b", "sword"),
        ("a\\Bb", "ab"),
        ("^\\Q[a-z]+(foo)\\E$", "[a-z]+(foo)"),
        ("^[[:alpha:]]+[[:digit:]]{2,4}$", "FireEmu2026"),
        ("^[[:^digit:]]+$", "abc_XYZ"),
        ("^[[:^digit:]]+$", "abc9"),
        ("^\\p{L}+_\\d+\\s+\\w+$", "Verified_42\tok_1"),
        ("^\\P{Nd}+$", "no_digits_here"),
        ("^(?:ab|cd){2,3}?e$", "abcde"),
        ("^(a|ab)*c$", "ababc"),
        ("^\\x41\\x{1F525}z$", "A🔥z"),
        // Unsupported RE2 / invalid syntax must be rejected by BOTH compilers:
        ("(a)\\1", "aa"),
        ("(?=a)a", "a"),
        ("(?!a)b", "b"),
        ("(?<=a)b", "ab"),
        ("(?<!a)b", "zb"),
        ("[z-a]", "m"),
        ("a{5,2}", "aaa"),
        ("a{1001}", "a"),
        ("(((((((((a)))))))))", "a"), // depth 9 > PARSE_DEPTH_BUDGET (8)
        ("((((((((a))))))))", "a"),   // depth 8 == PARSE_DEPTH_BUDGET (8)
        ("(unclosed", "unclosed"),
    ];

    let repl_cases: Vec<(&str, &str, &str)> = vec![
        ("([a-z]+)=([0-9]+)", "a=12, b=345!", "$2:$1($$)"),
        ("[0-9]+", "id-42-and-99", "#$0#"),
        ("(a*?)", "aba", "[$1]"),
        ("(a+)", "aaabaa", "<$1>"),
        ("\\s+", "one   two\t\nthree", "_"),
    ];

    let mut child = Command::new(c_cli)
        .arg("diff-re2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-re2");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for &(pat, subj) in &match_cases {
            writeln!(stdin, "MATCH\t{}\t{}", to_hex(pat.as_bytes()), to_hex(subj.as_bytes())).unwrap();
        }
        for &(pat, subj, rep) in &repl_cases {
            writeln!(
                stdin,
                "REPL\t{}\t{}\t{}",
                to_hex(pat.as_bytes()),
                to_hex(subj.as_bytes()),
                to_hex(rep.as_bytes())
            )
            .unwrap();
        }
    }
    let out = child.wait_with_output().expect("wait diff-re2");
    assert!(out.status.success(), "femu_cli diff-re2 failed");
    let lines: Vec<String> = BufReader::new(&out.stdout[..]).lines().map(|l| l.unwrap()).collect();
    assert_eq!(lines.len(), match_cases.len() + repl_cases.len());

    let mut idx = 0usize;
    for &(pat, subj) in &match_cases {
        let parts: Vec<&str> = lines[idx].split('\t').collect();
        match RulesRegex::new(pat) {
            Err(_) => assert_eq!(parts[1], "ERR", "RE2 expected compile ERR for {pat:?}"),
            Ok(re) => {
                let rm = re.is_full_match(subj).expect("rust regex match");
                assert_eq!(parts[1], "OK", "RE2 expected OK for {pat:?}");
                assert_eq!(parts[2] == "1", rm, "RE2 match divergence on ({pat:?}, {subj:?})");
            }
        }
        idx += 1;
    }
    for &(pat, subj, rep) in &repl_cases {
        let parts: Vec<&str> = lines[idx].split('\t').collect();
        let re = RulesRegex::new(pat).unwrap();
        let rr = re.replace_all(subj, rep).unwrap();
        assert_eq!(parts[1], "OK", "RE2 replace expected OK for {pat:?}");
        assert_eq!(parts[2], to_hex(rr.as_bytes()), "RE2 replace divergence on ({pat:?}, {subj:?}, {rep:?})");
        idx += 1;
    }
    println!(
        "[diff-oracle] {} RE2 Thompson/PikeVM compile + `is_full_match` + `replace_all` cases matched `fireemu_core_rules::regex` 100%.",
        lines.len()
    );
}

fn json_firestore_val_to_rules(jv: &JsonValue) -> RulesValue {
    if jv.get("nullValue").is_some() {
        return RulesValue::Null;
    }
    if let Some(b) = jv.get("booleanValue").and_then(JsonValue::as_bool) {
        return RulesValue::Bool(b);
    }
    if let Some(s) = jv.get("integerValue").and_then(JsonValue::as_str) {
        return RulesValue::Int(s.parse().unwrap());
    }
    if let Some(dv) = jv.get("doubleValue") {
        let n = match dv {
            JsonValue::Float(f) => *f,
            JsonValue::Int(i) => *i as f64,
            _ => 0.0,
        };
        return RulesValue::Float(n);
    }
    if let Some(s) = jv.get("stringValue").and_then(JsonValue::as_str) {
        return RulesValue::String(s.to_string());
    }
    if let Some(JsonValue::Array(arr)) = jv.get("arrayValue").and_then(|a| a.get("values")) {
        return RulesValue::List(arr.iter().map(json_firestore_val_to_rules).collect());
    }
    if let Some(JsonValue::Object(fields)) = jv.get("mapValue").and_then(|m| m.get("fields")) {
        let mut out = BTreeMap::new();
        for (k, v) in fields {
            out.insert(k.clone(), json_firestore_val_to_rules(v));
        }
        return RulesValue::Map(out);
    }
    RulesValue::Map(BTreeMap::new())
}

fn wrap_firestore_resource_ref(path: &str, raw_json: &str) -> Option<RulesValue> {
    if raw_json.is_empty() {
        return None;
    }
    let jv = parse_json_ref(raw_json).unwrap();
    let data = json_firestore_val_to_rules(&jv);
    let segs: Vec<String> = path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let doc_id = segs.last().cloned().unwrap_or_default();
    Some(RulesValue::Map(BTreeMap::from([
        ("__name__".to_string(), RulesValue::Path(segs)),
        ("data".to_string(), data),
        ("id".to_string(), RulesValue::String(doc_id)),
    ])))
}

fn run_diff_cel(c_cli: &str) {
    // 1. Static compile / lint parity checks (valid v1/v2 + recursion + cycle + 12-let + 8-arg + v2 glob in v1)
    let compile_cases: Vec<&str> = vec![
        "rules_version = '3'; service cloud.firestore {}",
        "rules_version = '1'; service cloud.firestore { match /users/{rest=**} { allow read: if true; } }",
        "rules_version = '2'; service cloud.firestore { function f(x) { return f(x); } match /u/{id} { allow read: if f(1); } }",
        "rules_version = '2'; service cloud.firestore { function a(x) { return b(x); } function b(x) { return a(x); } match /u/{id} { allow read: if a(1); } }",
        "rules_version = '2'; service cloud.firestore { function f(a,b,c,d,e,f1,g,h) { return true; } }",
        concat!(
            "rules_version = '2'; service cloud.firestore { function f() { ",
            "let l1=1; let l2=2; let l3=3; let l4=4; let l5=5; let l6=6; ",
            "let l7=7; let l8=8; let l9=9; let l10=10; let l11=11; let l12=12; return l12 == 12; } }"
        ),
    ];

    let active_ruleset_src = concat!(
        "rules_version = '2';\n",
        "service cloud.firestore {\n",
        "  match /databases/{db}/documents {\n",
        "    function helperOk(uid) {\n",
        "      let one = 1;\n",
        "      let eqCross = (one == 1.0) && !([1] == [1.0]);\n",
        "      let utf16Ok = ('🔥a'.size() == 3) && ('🔥a'[0:2] == '🔥');\n",
        "      let setOk = [1, 2, 2, 3].toSet().hasAll([1, 3].toSet());\n",
        "      return eqCross && utf16Ok && setOk && request.auth != null && request.auth.uid == uid;\n",
        "    }\n",
        "    match /kleene/{mode} {\n",
        "      allow get: if (mode == 'or_lhs_err' && ((1 / 0 == 0) || true))\n",
        "                 || (mode == 'or_rhs_err' && (true || (1 / 0 == 0)))\n",
        "                 || (mode == 'and_lhs_err' && !((1 / 0 == 0) && false))\n",
        "                 || (mode == 'ternary_strict' && ((1 / 0 == 0) ? true : true));\n",
        "    }\n",
        "    match /users/{uid} {\n",
        "      allow get: if helperOk(uid);\n",
        "      allow delete: if request.resource.data.x == 1;\n", // `request.resource` absent on delete -> soft error -> deny!
        "      allow update: if helperOk(uid)\n",
        "        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['bio', 'score'])\n",
        "        && math.abs(-7) == 7 && hashing.sha256('abc').toHexString().size() == 64\n",
        "        && duration.value(2, 'h').seconds() == 7200;\n",
        "    }\n",
        "    match /orgs/{org}/{rest=**} {\n",
        "      allow list: if org == 'acme' && rest.size() >= 2;\n",
        "    }\n",
        "  }\n",
        "}\n"
    );

    // (method_id, path, uid, existing_res_json, req_res_json)
    let old_doc = "{\"mapValue\":{\"fields\":{\"bio\":{\"stringValue\":\"old\"},\"role\":{\"stringValue\":\"user\"},\"score\":{\"integerValue\":\"5\"}}}}";
    let new_ok  = "{\"mapValue\":{\"fields\":{\"bio\":{\"stringValue\":\"new\"},\"role\":{\"stringValue\":\"user\"},\"score\":{\"integerValue\":\"9\"}}}}";
    let new_bad = "{\"mapValue\":{\"fields\":{\"bio\":{\"stringValue\":\"new\"},\"role\":{\"stringValue\":\"admin\"},\"score\":{\"integerValue\":\"9\"}}}}";

    let eval_cases: Vec<(u8, RulesMethod, &str, &str, &str, &str)> = vec![
        (0, RulesMethod::Get, "/databases/(default)/documents/kleene/or_lhs_err", "", "", ""),
        (0, RulesMethod::Get, "/databases/(default)/documents/kleene/or_rhs_err", "", "", ""),
        (0, RulesMethod::Get, "/databases/(default)/documents/kleene/and_lhs_err", "", "", ""),
        (0, RulesMethod::Get, "/databases/(default)/documents/kleene/ternary_strict", "", "", ""),
        (0, RulesMethod::Get, "/databases/(default)/documents/users/alice", "alice", old_doc, ""),
        (0, RulesMethod::Get, "/databases/(default)/documents/users/alice", "bob", old_doc, ""),
        (0, RulesMethod::Get, "/databases/(default)/documents/users/alice", "", old_doc, ""),
        (4, RulesMethod::Delete, "/databases/(default)/documents/users/alice", "alice", old_doc, ""),
        (3, RulesMethod::Update, "/databases/(default)/documents/users/alice", "alice", old_doc, new_ok),
        (3, RulesMethod::Update, "/databases/(default)/documents/users/alice", "alice", old_doc, new_bad),
        (1, RulesMethod::List, "/databases/(default)/documents/orgs/acme/teams/core", "", "", ""),
        (1, RulesMethod::List, "/databases/(default)/documents/orgs/other/teams/core", "", "", ""),
    ];

    let mut child = Command::new(c_cli)
        .arg("diff-cel")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-cel");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for src in &compile_cases {
            writeln!(stdin, "COMPILE\t{}", to_hex(src.as_bytes())).unwrap();
        }
        writeln!(stdin, "COMPILE\t{}", to_hex(active_ruleset_src.as_bytes())).unwrap();
        for &(m_id, _, path, uid, res_j, req_j) in &eval_cases {
            writeln!(
                stdin,
                "EVAL\t0\t{}\t{}\t{}\t{}\t{}",
                m_id,
                to_hex(path.as_bytes()),
                to_hex(uid.as_bytes()),
                to_hex(res_j.as_bytes()),
                to_hex(req_j.as_bytes())
            )
            .unwrap();
        }
    }
    let out = child.wait_with_output().expect("wait diff-cel");
    assert!(out.status.success(), "femu_cli diff-cel failed");
    let lines: Vec<String> = BufReader::new(&out.stdout[..]).lines().map(|l| l.unwrap()).collect();
    assert_eq!(lines.len(), compile_cases.len() + 1 + eval_cases.len());

    let mut cursor = 0usize;
    for src in &compile_cases {
        let ref_ok = LoadedRules::from_source(src).is_ok();
        let parts: Vec<&str> = lines[cursor].split('\t').collect();
        assert_eq!(parts[1] == "1", ref_ok, "CEL compile mismatch on:\n{src}");
        cursor += 1;
    }

    let loaded = LoadedRules::from_source(active_ruleset_src).expect("rust compile active rules");
    assert_eq!(lines[cursor], "COMPILE\t1", "C compile active rules");
    cursor += 1;
    let rs = loaded.ruleset.as_ref().unwrap();

    for &(_, r_method, path, uid, res_j, req_j) in &eval_cases {
        let auth = if uid.is_empty() {
            None
        } else {
            Some(AuthContext {
                uid: uid.to_string(),
                token: BTreeMap::from([("sub".to_string(), RulesValue::String(uid.to_string()))]),
            })
        };
        let rctx = RequestContext {
            service: RulesService::Firestore,
            method: r_method,
            path: path.to_string(),
            auth,
            resource: wrap_firestore_resource_ref(path, res_j),
            request_resource: wrap_firestore_resource_ref(path, req_j),
            time_unix_nanos: 1_788_004_860_000_000_000,
            abstract_path: false,
            request_query: None,
        };
        let ref_allow = evaluate_request(rs, &rctx).decision == Decision::Allow;
        let parts: Vec<&str> = lines[cursor].split('\t').collect();
        assert_eq!(
            parts[1] == "1",
            ref_allow,
            "CEL eval divergence on method={r_method:?} path={path} uid={uid}"
        );
        cursor += 1;
    }

    println!(
        "[diff-oracle] {} CEL Security Rules static lint + Kleene 4-valued / UTF-16 / `map.diff()` / namespace evaluations matched `fireemu_core_rules` 100%.",
        lines.len()
    );
}

fn from_hex_bytes(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    assert!(bytes.len() % 2 == 0);
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16).unwrap() as u8;
        let lo = (chunk[1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn json_val_to_fs_value(j: &JsonValue) -> Value {
    let JsonValue::Object(_) = j else {
        panic!("expected Firestore Value JSON object, got {j:?}");
    };
    if j.get("nullValue").is_some() {
        return Value::Null;
    }
    if let Some(JsonValue::Bool(b)) = j.get("booleanValue") {
        return Value::Boolean(*b);
    }
    if let Some(JsonValue::String(s)) = j.get("integerValue") {
        return Value::Integer(s.parse::<i64>().unwrap());
    }
    if let Some(dv) = j.get("doubleValue") {
        return match dv {
            JsonValue::Float(d) => Value::Double(*d),
            JsonValue::Int(i) => Value::Double(*i as f64),
            JsonValue::String(s) if s == "NaN" => Value::Double(f64::NAN),
            JsonValue::String(s) if s == "Infinity" => Value::Double(f64::INFINITY),
            JsonValue::String(s) if s == "-Infinity" => Value::Double(f64::NEG_INFINITY),
            other => panic!("unexpected doubleValue {other:?}"),
        };
    }
    if let Some(JsonValue::String(s)) = j.get("stringValue") {
        return Value::String(s.clone());
    }
    if let Some(av) = j.get("arrayValue") {
        let items = av
            .get("values")
            .and_then(|v| match v {
                JsonValue::Array(arr) => Some(arr.iter().map(json_val_to_fs_value).collect()),
                _ => None,
            })
            .unwrap_or_default();
        return Value::Array(items);
    }
    panic!("unhandled JSON value {j:?}");
}

fn assert_fs_values_match(c_val: &Value, r_val: &Value, ctx: &str) {
    match (c_val, r_val) {
        (Value::Double(cd), Value::Double(rd)) if cd.is_nan() && rd.is_nan() => {}
        (Value::Double(cd), Value::Double(rd)) => {
            assert!(
                cd.to_bits() == rd.to_bits() || (cd - rd).abs() <= 1e-12,
                "Double mismatch in {ctx}: C={cd:?} ({:#x}) vs Rust={rd:?} ({:#x})",
                cd.to_bits(),
                rd.to_bits()
            );
        }
        (Value::Array(ca), Value::Array(ra)) => {
            assert_eq!(ca.len(), ra.len(), "Array len mismatch in {ctx}: C={ca:?} vs Rust={ra:?}");
            for (i, (ce, re)) in ca.iter().zip(ra.iter()).enumerate() {
                assert_fs_values_match(ce, re, &format!("{ctx}[{i}]"));
            }
        }
        _ => assert_eq!(c_val, r_val, "Value mismatch in {ctx}: C={c_val:?} vs Rust={r_val:?}"),
    }
}

fn run_diff_m5(c_cli: &str) {
    let mut rust_fs = FirestoreState::new();
    let now = LogicalInstant::from_unix_seconds(1_788_004_860);

    // 1. Seed document `tf/d1` with cross-type numeric tie candidates, arrays with NaN & Int(1), and i64::MAX - 1
    let dp_tf = DocumentPath::from_resource_name(
        "projects/p1/databases/(default)/documents/tf/d1",
    )
    .unwrap();
    rust_fs
        .commit(
            &[FsWrite {
                op: WriteOp::Set {
                    path: dp_tf.clone(),
                    fields: BTreeMap::from([
                        ("max_tie".to_string(), Value::Integer(1)),
                        ("min_tie".to_string(), Value::Double(-0.0)),
                        ("max_nan".to_string(), Value::Integer(42)),
                        ("sat_hi".to_string(), Value::Integer(i64::MAX - 1)),
                        (
                            "arr_u".to_string(),
                            Value::Array(vec![
                                Value::Integer(1),
                                Value::Double(f64::NAN),
                                Value::String("keep".to_string()),
                            ]),
                        ),
                        (
                            "arr_r".to_string(),
                            Value::Array(vec![
                                Value::Integer(1),
                                Value::Double(1.0),
                                Value::Double(f64::NAN),
                                Value::Integer(2),
                            ]),
                        ),
                    ]),
                    update_mask: None,
                },
                precondition: None,
                transforms: vec![],
            }],
            None,
            now,
        )
        .unwrap();

    // Apply all 6 transform edge cases in Rust `FirestoreState`
    let tf_res_rust = rust_fs
        .commit(
            &[FsWrite {
                op: WriteOp::Set {
                    path: dp_tf.clone(),
                    fields: BTreeMap::new(),
                    update_mask: Some(vec![]),
                },
                precondition: None,
                transforms: vec![
                    FsFieldTransform {
                        field: FieldPath::from_segments(["max_tie"]).unwrap(),
                        kind: TransformKind::Maximum(Value::Double(1.0)),
                    },
                    FsFieldTransform {
                        field: FieldPath::from_segments(["min_tie"]).unwrap(),
                        kind: TransformKind::Minimum(Value::Integer(0)),
                    },
                    FsFieldTransform {
                        field: FieldPath::from_segments(["max_nan"]).unwrap(),
                        kind: TransformKind::Maximum(Value::Double(f64::NAN)),
                    },
                    FsFieldTransform {
                        field: FieldPath::from_segments(["sat_hi"]).unwrap(),
                        kind: TransformKind::Increment(Value::Integer(10)),
                    },
                    FsFieldTransform {
                        field: FieldPath::from_segments(["arr_u"]).unwrap(),
                        kind: TransformKind::AppendMissingElements(vec![
                            Value::Double(1.0),
                            Value::Double(f64::NAN),
                            Value::Integer(9),
                        ]),
                    },
                    FsFieldTransform {
                        field: FieldPath::from_segments(["arr_r"]).unwrap(),
                        kind: TransformKind::RemoveAllFromArray(vec![
                            Value::Double(1.0),
                            Value::Double(f64::NAN),
                        ]),
                    },
                ],
            }],
            None,
            now,
        )
        .unwrap();

    // 2. Seed aggregation collection `aggs` in Rust `FirestoreState`:
    //    - `a0`: missing `val` (must be excluded from `[COUNT, SUM(val)]` AND excluded before `limit`!)
    //    - `a1`: `val = null` (included in `COUNT`, 0 numeric contributors)
    //    - `a2`: `val = i64::MAX`
    //    - `a3`: `val = 10` (triggers `i64 -> f64` overflow promotion in `SUM`!)
    //    - `nancol/n1`: `val = NaN`
    let seed_agg_docs: Vec<(&str, BTreeMap<String, Value>)> = vec![
        ("projects/p1/databases/(default)/documents/aggs/a0", BTreeMap::from([("tag".to_string(), Value::Integer(1))])),
        ("projects/p1/databases/(default)/documents/aggs/a1", BTreeMap::from([("val".to_string(), Value::Null)])),
        ("projects/p1/databases/(default)/documents/aggs/a2", BTreeMap::from([("val".to_string(), Value::Integer(i64::MAX))])),
        ("projects/p1/databases/(default)/documents/aggs/a3", BTreeMap::from([("val".to_string(), Value::Integer(10))])),
        ("projects/p1/databases/(default)/documents/nullonly/z1", BTreeMap::from([("val".to_string(), Value::Null)])),
        ("projects/p1/databases/(default)/documents/nancol/n1", BTreeMap::from([("val".to_string(), Value::Double(f64::NAN))])),
    ];
    let agg_writes: Vec<FsWrite> = seed_agg_docs
        .iter()
        .map(|(p, f)| FsWrite {
            op: WriteOp::Set {
                path: DocumentPath::from_resource_name(p).unwrap(),
                fields: f.clone(),
                update_mask: None,
            },
            precondition: None,
            transforms: vec![],
        })
        .collect();
    rust_fs.commit(&agg_writes, None, now).unwrap();

    let q_aggs = Query {
        scope: QueryScope::collection(None, CollectionId::try_new("aggs").unwrap()),
        filter: None,
        order_by: vec![],
        start_at: None,
        end_at: None,
        offset: 0,
        limit: None,
        projection: None,
        find_nearest: None,
        production_refusals: true,
    };
    let q_aggs_lim2 = Query {
        limit: Some(2),
        ..q_aggs.clone()
    };
    let q_nullonly = Query {
        scope: QueryScope::collection(None, CollectionId::try_new("nullonly").unwrap()),
        ..q_aggs.clone()
    };
    let q_nancol = Query {
        scope: QueryScope::collection(None, CollectionId::try_new("nancol").unwrap()),
        ..q_aggs.clone()
    };

    let agg_spec = vec![
        Aggregation::Count { up_to: Some(2) },
        Aggregation::Count { up_to: None },
        Aggregation::Sum(FieldPath::from_segments(["val"]).unwrap()),
        Aggregation::Avg(FieldPath::from_segments(["val"]).unwrap()),
    ];
    let r_agg_all = rust_fs.run_aggregation(&q_aggs, &agg_spec, None).unwrap();
    let r_agg_lim2 = rust_fs.run_aggregation(&q_aggs_lim2, &agg_spec, None).unwrap();
    let r_agg_null = rust_fs.run_aggregation(&q_nullonly, &agg_spec, None).unwrap();
    let r_agg_nan = rust_fs.run_aggregation(&q_nancol, &agg_spec, None).unwrap();

    // 3. Seed vector `vecs` collection in Rust `FirestoreState` and run EUCLIDEAN, COSINE, DOT_PRODUCT `findNearest`!
    let seed_vec_docs: Vec<(&str, Vec<f64>)> = vec![
        ("projects/p1/databases/(default)/documents/vecs/v1", vec![1.0, 0.0]),
        ("projects/p1/databases/(default)/documents/vecs/v2", vec![0.0, 1.0]),
        ("projects/p1/databases/(default)/documents/vecs/v3", vec![1.0, 1.0]),
        ("projects/p1/databases/(default)/documents/vecs/v4_tie", vec![1.0, 0.0]),
        ("projects/p1/databases/(default)/documents/vecs/v5_dim3", vec![1.0, 0.0, 0.0]),
    ];
    let vec_writes: Vec<FsWrite> = seed_vec_docs
        .iter()
        .map(|(p, emb)| FsWrite {
            op: WriteOp::Set {
                path: DocumentPath::from_resource_name(p).unwrap(),
                fields: BTreeMap::from([("emb".to_string(), Value::Vector(emb.clone()))]),
                update_mask: None,
            },
            precondition: None,
            transforms: vec![],
        })
        .collect();
    rust_fs.commit(&vec_writes, None, now).unwrap();

    let make_vec_q = |measure: DistanceMeasure, thresh: Option<f64>| Query {
        scope: QueryScope::collection(None, CollectionId::try_new("vecs").unwrap()),
        filter: None,
        order_by: vec![],
        start_at: None,
        end_at: None,
        offset: 0,
        limit: None,
        projection: None,
        find_nearest: Some(FindNearest {
            vector_field: FieldPath::from_segments(["emb"]).unwrap(),
            query_vector: vec![1.0, 0.0],
            distance_measure: measure,
            limit: 3,
            distance_result_field: Some(FieldPath::from_segments(["dist"]).unwrap()),
            distance_threshold: thresh,
        }),
        production_refusals: true,
    };
    let r_vec_euc = {
        let q = make_vec_q(DistanceMeasure::Euclidean, Some(1.1));
        let (paths, _) = rust_fs.run_query_paths_with_stats(&q, None).unwrap();
        paths
    };
    let r_vec_cos = {
        let q = make_vec_q(DistanceMeasure::Cosine, Some(0.5));
        let (paths, _) = rust_fs.run_query_paths_with_stats(&q, None).unwrap();
        paths
    };
    let r_vec_dot = {
        let q = make_vec_q(DistanceMeasure::DotProduct, Some(0.5));
        let (paths, _) = rust_fs.run_query_paths_with_stats(&q, None).unwrap();
        paths
    };

    // Now run the exact same sequence through `femu_cli diff-m5`!
    let c_reqs: Vec<(&str, &str, String)> = vec![
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:commit",
            format!(
                "{{\"writes\":[{{\"update\":{{\"name\":\"projects/p1/databases/(default)/documents/tf/d1\",\"fields\":{{\"max_tie\":{{\"integerValue\":\"1\"}},\"min_tie\":{{\"doubleValue\":-0.0}},\"max_nan\":{{\"integerValue\":\"42\"}},\"sat_hi\":{{\"integerValue\":\"{}\"}},\"arr_u\":{{\"arrayValue\":{{\"values\":[{{\"integerValue\":\"1\"}},{{\"doubleValue\":\"NaN\"}},{{\"stringValue\":\"keep\"}}]}}}},\"arr_r\":{{\"arrayValue\":{{\"values\":[{{\"integerValue\":\"1\"}},{{\"doubleValue\":1.0}},{{\"doubleValue\":\"NaN\"}},{{\"integerValue\":\"2\"}}]}}}}}}}}}}]}}",
                i64::MAX - 1
            ),
        ),
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:commit",
            "{\"writes\":[{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/tf/d1\",\"fieldTransforms\":[{\"fieldPath\":\"max_tie\",\"maximum\":{\"doubleValue\":1.0}},{\"fieldPath\":\"min_tie\",\"minimum\":{\"integerValue\":\"0\"}},{\"fieldPath\":\"max_nan\",\"maximum\":{\"doubleValue\":\"NaN\"}},{\"fieldPath\":\"sat_hi\",\"increment\":{\"integerValue\":\"10\"}},{\"fieldPath\":\"arr_u\",\"appendMissingElements\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":\"NaN\"},{\"integerValue\":\"9\"}]}},{\"fieldPath\":\"arr_r\",\"removeAllFromArray\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":\"NaN\"}]}}]}}]}".to_string(),
        ),
        (
            "GET",
            "/v1/projects/p1/databases/(default)/documents/tf/d1",
            String::new(),
        ),
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:commit",
            format!(
                "{{\"writes\":[\
                {{\"update\":{{\"name\":\"projects/p1/databases/(default)/documents/aggs/a0\",\"fields\":{{\"tag\":{{\"integerValue\":\"1\"}}}}}}}},\
                {{\"update\":{{\"name\":\"projects/p1/databases/(default)/documents/aggs/a1\",\"fields\":{{\"val\":{{\"nullValue\":null}}}}}}}},\
                {{\"update\":{{\"name\":\"projects/p1/databases/(default)/documents/aggs/a2\",\"fields\":{{\"val\":{{\"integerValue\":\"{}\"}}}}}}}},\
                {{\"update\":{{\"name\":\"projects/p1/databases/(default)/documents/aggs/a3\",\"fields\":{{\"val\":{{\"integerValue\":\"10\"}}}}}}}},\
                {{\"update\":{{\"name\":\"projects/p1/databases/(default)/documents/nullonly/z1\",\"fields\":{{\"val\":{{\"nullValue\":null}}}}}}}},\
                {{\"update\":{{\"name\":\"projects/p1/databases/(default)/documents/nancol/n1\",\"fields\":{{\"val\":{{\"doubleValue\":\"NaN\"}}}}}}}}\
                ]}}",
                i64::MAX
            ),
        ),
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:runAggregationQuery",
            "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"aggs\"}]},\"aggregations\":[{\"alias\":\"c_cap\",\"count\":{\"upTo\":\"2\"}},{\"alias\":\"c_all\",\"count\":{}},{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"val\"}}},{\"alias\":\"a\",\"avg\":{\"field\":{\"fieldPath\":\"val\"}}}]}}".to_string(),
        ),
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:runAggregationQuery",
            "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"aggs\"}],\"limit\":2},\"aggregations\":[{\"alias\":\"c_cap\",\"count\":{\"upTo\":\"2\"}},{\"alias\":\"c_all\",\"count\":{}},{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"val\"}}},{\"alias\":\"a\",\"avg\":{\"field\":{\"fieldPath\":\"val\"}}}]}}".to_string(),
        ),
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:runAggregationQuery",
            "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"nullonly\"}]},\"aggregations\":[{\"alias\":\"c_cap\",\"count\":{\"upTo\":\"2\"}},{\"alias\":\"c_all\",\"count\":{}},{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"val\"}}},{\"alias\":\"a\",\"avg\":{\"field\":{\"fieldPath\":\"val\"}}}]}}".to_string(),
        ),
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:runAggregationQuery",
            "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"nancol\"}]},\"aggregations\":[{\"alias\":\"c_cap\",\"count\":{\"upTo\":\"2\"}},{\"alias\":\"c_all\",\"count\":{}},{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"val\"}}},{\"alias\":\"a\",\"avg\":{\"field\":{\"fieldPath\":\"val\"}}}]}}".to_string(),
        ),
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:commit",
            "{\"writes\":[\
            {\"update\":{\"name\":\"projects/p1/databases/(default)/documents/vecs/v1\",\"fields\":{\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}}}}},\
            {\"update\":{\"name\":\"projects/p1/databases/(default)/documents/vecs/v2\",\"fields\":{\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":0.0},{\"doubleValue\":1.0}]}}}}}}}},\
            {\"update\":{\"name\":\"projects/p1/databases/(default)/documents/vecs/v3\",\"fields\":{\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":1.0}]}}}}}}}},\
            {\"update\":{\"name\":\"projects/p1/databases/(default)/documents/vecs/v4_tie\",\"fields\":{\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}}}}},\
            {\"update\":{\"name\":\"projects/p1/databases/(default)/documents/vecs/v5_dim3\",\"fields\":{\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0},{\"doubleValue\":0.0}]}}}}}}}}\
            ]}".to_string(),
        ),
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:runQuery",
            "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"vecs\"}],\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}},\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":3,\"distanceResultField\":\"dist\",\"distanceThreshold\":1.1}}}".to_string(),
        ),
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:runQuery",
            "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"vecs\"}],\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}},\"distanceMeasure\":\"COSINE\",\"limit\":3,\"distanceResultField\":\"dist\",\"distanceThreshold\":0.5}}}".to_string(),
        ),
        (
            "POST",
            "/v1/projects/p1/databases/(default)/documents:runQuery",
            "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"vecs\"}],\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}},\"distanceMeasure\":\"DOT_PRODUCT\",\"limit\":3,\"distanceResultField\":\"dist\",\"distanceThreshold\":0.5}}}".to_string(),
        ),
    ];

    let mut child = Command::new(c_cli)
        .arg("diff-m5")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-m5");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for (m, p, b) in &c_reqs {
            writeln!(stdin, "{m}\t{p}\t{}", to_hex(b.as_bytes())).unwrap();
        }
    }
    let out = child.wait_with_output().expect("wait diff-m5");
    assert!(out.status.success(), "femu_cli diff-m5 failed");
    let lines: Vec<String> = BufReader::new(&out.stdout[..]).lines().map(|l| l.unwrap()).collect();
    assert_eq!(lines.len(), c_reqs.len());

    let parse_resp = |idx: usize| -> JsonValue {
        let parts: Vec<&str> = lines[idx].split('\t').collect();
        assert_eq!(parts[0], "200", "expected 200 on req {idx}, got {}", lines[idx]);
        let raw = from_hex_bytes(parts[1]);
        let s = std::str::from_utf8(&raw).expect("valid UTF-8 C JSON response");
        parse_json_ref(s).expect("parse C JSON response")
    };

    // Compare `transformResults` (req 1) against `tf_res_rust.write_results[0].transform_results`
    let j_tf_commit = parse_resp(1);
    let Some(JsonValue::Array(wr_arr)) = j_tf_commit.get("writeResults") else { panic!() };
    let Some(JsonValue::Array(tr_arr)) = wr_arr[0].get("transformResults") else { panic!() };
    let r_trs = &tf_res_rust.write_results[0].transform_results;
    assert_eq!(tr_arr.len(), r_trs.len());
    for (i, (cj, rv)) in tr_arr.iter().zip(r_trs.iter()).enumerate() {
        let cv = json_val_to_fs_value(cj);
        assert_fs_values_match(&cv, rv, &format!("transformResults[{i}]"));
    }

    // Compare stored fields of `tf/d1` (req 2) against `rust_fs.get(&dp_tf)`
    let j_tf_doc = parse_resp(2);
    let Some(doc_fields) = j_tf_doc.get("fields") else { panic!() };
    let r_doc = rust_fs.get(&dp_tf).unwrap();
    for (rk, rv) in &r_doc.fields {
        let cj = doc_fields.get(rk).unwrap();
        let cv = json_val_to_fs_value(cj);
        assert_fs_values_match(&cv, rv, &format!("stored tf/d1.{rk}"));
    }

    // Compare all 4 aggregation queries (reqs 4..=7) against `FirestoreState::run_aggregation`
    let aliases = ["c_cap", "c_all", "s", "a"];
    for (idx, (label, r_vals)) in [
        (4usize, ("aggs_all", &r_agg_all)),
        (5usize, ("aggs_lim2", &r_agg_lim2)),
        (6usize, ("nullonly", &r_agg_null)),
        (7usize, ("nancol", &r_agg_nan)),
    ] {
        let j_arr = parse_resp(idx);
        let JsonValue::Array(items) = &j_arr else { panic!() };
        assert_eq!(items.len(), 1);
        let res_obj = items[0].get("result").unwrap();
        let af_obj = res_obj.get("aggregateFields").unwrap();
        for (ai, alias) in aliases.iter().enumerate() {
            let cj = af_obj.get(alias).unwrap();
            let cv = json_val_to_fs_value(cj);
            assert_fs_values_match(&cv, &r_vals[ai], &format!("agg {label}.{alias}"));
        }
    }

    // Compare all 3 `findNearest` queries (reqs 9..=11) against `FirestoreState`
    for (idx, (label, r_paths)) in [
        (9usize, ("findNearest(EUCLIDEAN)", &r_vec_euc)),
        (10usize, ("findNearest(COSINE)", &r_vec_cos)),
        (11usize, ("findNearest(DOT_PRODUCT)", &r_vec_dot)),
    ] {
        let j_arr = parse_resp(idx);
        let JsonValue::Array(items) = &j_arr else { panic!() };
        let c_names: Vec<String> = items
            .iter()
            .filter_map(|it| it.get("document"))
            .filter_map(|d| d.get("name"))
            .map(|n| match n {
                JsonValue::String(s) => s.clone(),
                _ => panic!(),
            })
            .collect();
        let r_names: Vec<String> = r_paths.iter().map(DocumentPath::resource_name).collect();
        assert_eq!(c_names, r_names, "{label} path ordering mismatch");
    }

    println!(
        "[diff-oracle] FieldTransforms, RunAggregationQuery, & findNearest (EUCLIDEAN/COSINE/DOT_PRODUCT) matched `fireemu_core_firestore` 100% (0 divergences)."
    );
}

fn run_diff_m6(c_cli: &str) {
    let now = LogicalInstant::from_unix_seconds(1_788_004_860);
    let mut rust_st = StorageState::new(0x1234_5678);
    let bkt = BucketName::try_new("bkt").unwrap();

    let seeded = [
        ("a.txt", b"alpha".as_slice()),
        ("dir/c.txt", b"charlie".as_slice()),
        ("dir/d.txt", b"delta".as_slice()),
        ("dir/sub/e.txt", b"echo".as_slice()),
        ("dir2/f.txt", b"foxtrot".as_slice()),
        ("z.txt", b"zulu".as_slice()),
    ];
    for (nm, data) in &seeded {
        let mut meta = NewMetadata::default();
        meta.content_type = Some("text/plain".to_owned());
        if *nm == "dir/c.txt" {
            let mut cm = BTreeMap::new();
            cm.insert("k1".to_owned(), "v1".to_owned());
            cm.insert("k2".to_owned(), "v2".to_owned());
            meta.custom = Some(cm);
        }
        rust_st
            .put(
                &bkt,
                &ObjectName::try_new(*nm).unwrap(),
                data.to_vec(),
                meta,
                StPrecondition::default(),
                now,
            )
            .unwrap();
    }

    // Metadata PATCH on `dir/c.txt`: delete `k1`, update `k2` -> `"v2_new"`, add `k3` -> `"v3"`, bump `metageneration` 1 -> 2
    let mut patch_map = BTreeMap::new();
    patch_map.insert("k1".to_owned(), None);
    patch_map.insert("k2".to_owned(), Some("v2_new".to_owned()));
    patch_map.insert("k3".to_owned(), Some("v3".to_owned()));
    let patch = MetadataPatch {
        cache_control: Some(Some("public, max-age=60".to_owned())),
        custom: Some(CustomMetadataPatch::Merge(patch_map)),
        ..MetadataPatch::default()
    };
    let (r_patched, ()) = rust_st
        .update_metadata_with_admission(
            &bkt,
            &ObjectName::try_new("dir/c.txt").unwrap(),
            &patch,
            StPrecondition {
                if_metageneration_match: Some(1),
                ..StPrecondition::default()
            },
            now,
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(r_patched.metageneration, 2);

    // Precondition checks against `r_patched` (`generation == 2, metageneration == 2`)
    let pre_412 = StPrecondition {
        if_generation_match: Some(99),
        ..StPrecondition::default()
    };
    assert!(matches!(
        pre_412.check(Some(&r_patched)),
        Err(StError::PreconditionFailed(_))
    ));
    let pre_304 = StPrecondition {
        if_metageneration_not_match: Some(2),
        ..StPrecondition::default()
    };
    assert!(matches!(
        pre_304.check(Some(&r_patched)),
        Err(StError::NotModified(_))
    ));

    // Reference GCS `list_matching_production` pages (`delimiter=/`, `maxResults=2`, and `startOffset`/`endOffset`)
    let r_gcs_p1 = rust_st.list_matching_production(
        &bkt,
        "",
        Some("/"),
        None,
        Some(2),
        false,
        &|_| true,
    );
    let r_gcs_p2 = rust_st.list_matching_production(
        &bkt,
        "",
        Some("/"),
        r_gcs_p1.next_page_token.as_deref(),
        Some(2),
        false,
        &|_| true,
    );
    let r_gcs_offsets = rust_st.list_matching_production(
        &bkt,
        "",
        None,
        None,
        Some(10),
        false,
        &|name| name >= "dir/" && name < "dir2/z",
    );

    // Reference Firebase `/v0` `list_after_where` pages (`prefix="dir/"`, `delimiter="/"`, `maxResults=2`)
    let r_fb_p1 = rust_st.list_after_where(&bkt, "dir/", Some("/"), None, 2, &|_, _| true);
    let r_fb_p2 = rust_st.list_after_where(
        &bkt,
        "dir/",
        Some("/"),
        r_fb_p1.next_page_token.as_deref(),
        2,
        &|_, _| true,
    );

    // Reference `fireemu-core-rules` Storage `Method::List` wildcard & `request.path` proofs
    let st_rules_src = "\
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /dir/{single} {
      allow get, list: if true;
    }
    match /rec/{allPaths=**} {
      allow list: if request.path == /b/$(bucket)/o/rec;
    }
  }
}";
    let loaded_rules = LoadedRules::from_source(st_rules_src).unwrap();
    let rs_st = loaded_rules.ruleset.as_ref().unwrap();
    let eval_st_list = |prefix_no_slash: &str, delimiter: &str| -> bool {
        let marker = if delimiter == "/" {
            ABSTRACT_SEGMENT
        } else if delimiter.is_empty() {
            ABSTRACT_LIST_PREFIX
        } else {
            ABSTRACT_PREFIX
        };
        let path = if prefix_no_slash.is_empty() {
            format!("/b/bkt/o/{marker}")
        } else {
            format!("/b/bkt/o/{prefix_no_slash}/{marker}")
        };
        let ctx = RequestContext {
            service: RulesService::Storage,
            method: RulesMethod::List,
            path,
            auth: None,
            resource: Some(RulesValue::Null),
            request_resource: None,
            time_unix_nanos: 1_788_004_860_000_000_000,
            abstract_path: true,
            request_query: None,
        };
        evaluate_request(rs_st, &ctx).decision == Decision::Allow
    };
    let r_allow_dir_slash = eval_st_list("dir", "/");
    let r_allow_dir_rec = eval_st_list("dir", "");
    let r_allow_dir_dash = eval_st_list("dir", "-");
    let r_allow_rec_nodelim = eval_st_list("rec", "");
    let r_allow_rec_slash = eval_st_list("rec", "/");
    assert_eq!(
        (
            r_allow_dir_slash,
            r_allow_dir_rec,
            r_allow_dir_dash,
            r_allow_rec_nodelim,
            r_allow_rec_slash
        ),
        (true, false, false, true, false)
    );

    // Drive `femu_cli diff-m6` over the identical sequence and verify 0 divergences!
    let fb_p1_b64 = base64_standard(r_fb_p1.next_page_token.as_deref().unwrap().as_bytes());
    let mut c_lines: Vec<String> = Vec::new();
    // 0..=5: seed 6 objects (`dir/c.txt` via `uploadType=multipart` with `{"k1":"v1","k2":"v2"}` at `metageneration=1`)
    for (nm, data) in &seeded {
        if *nm == "dir/c.txt" {
            let mp = format!(
                "--b\r\nContent-Type: application/json\r\n\r\n{{\"name\":\"{nm}\",\"contentType\":\"text/plain\",\"metadata\":{{\"k1\":\"v1\",\"k2\":\"v2\"}}}}\r\n--b\r\nContent-Type: text/plain\r\n\r\n{}\r\n--b--",
                std::str::from_utf8(data).unwrap()
            );
            c_lines.push(format!(
                "POST\t/upload/storage/v1/b/bkt/o?uploadType=multipart\tBearer owner\t{}",
                to_hex(mp.as_bytes())
            ));
        } else {
            c_lines.push(format!(
                "POST\t/upload/storage/v1/b/bkt/o?name={nm}&contentType=text/plain\tBearer owner\t{}",
                to_hex(data)
            ));
        }
    }
    // 6: PATCH `dir/c.txt` (`ifMetagenerationMatch=1`) -> 200 (`metageneration == "2"`)
    c_lines.push(format!(
        "PATCH\t/storage/v1/b/bkt/o/dir%2Fc.txt?ifMetagenerationMatch=1\tBearer owner\t{}",
        to_hex(b"{\"cacheControl\":\"public, max-age=60\",\"metadata\":{\"k1\":null,\"k2\":\"v2_new\",\"k3\":\"v3\"}}")
    ));
    // 7: Precondition fail `ifGenerationMatch=99` -> 412
    c_lines.push(
        "GET\t/storage/v1/b/bkt/o/dir%2Fc.txt?ifGenerationMatch=99\tBearer owner\t".to_owned(),
    );
    // 8: Precondition not-match hit `ifMetagenerationNotMatch=2` -> 304
    c_lines.push(
        "GET\t/storage/v1/b/bkt/o/dir%2Fc.txt?ifMetagenerationNotMatch=2\tBearer owner\t"
            .to_owned(),
    );
    // 9: GCS list page 1 (`delimiter=/&maxResults=2`)
    c_lines.push("GET\t/storage/v1/b/bkt/o?delimiter=/&maxResults=2\tBearer owner\t".to_owned());
    // 10: GCS list page 2 (`delimiter=/&maxResults=2&pageToken=...`)
    c_lines.push(format!(
        "GET\t/storage/v1/b/bkt/o?delimiter=/&maxResults=2&pageToken={}\tBearer owner\t",
        r_gcs_p1.next_page_token.as_deref().unwrap()
    ));
    // 11: GCS list with `startOffset=dir/&endOffset=dir2/z`
    c_lines.push(
        "GET\t/storage/v1/b/bkt/o?startOffset=dir/&endOffset=dir2/z&maxResults=10\tBearer owner\t"
            .to_owned(),
    );
    // 12: Load `st_rules_src`
    c_lines.push(format!("RULES\t{}", to_hex(st_rules_src.as_bytes())));
    // 13: `/v0` list page 1 (`prefix=dir/&delimiter=/&maxResults=2`) -> 200
    c_lines.push("GET\t/v0/b/bkt/o?prefix=dir/&delimiter=/&maxResults=2\t\t".to_owned());
    // 14: `/v0` list page 2 (`prefix=dir/&delimiter=/&maxResults=2&pageToken=...`) -> 200
    c_lines.push(format!(
        "GET\t/v0/b/bkt/o?prefix=dir/&delimiter=/&maxResults=2&pageToken={fb_p1_b64}\t\t"
    ));
    // 15..=18: `/v0` list rules proofs (`dir/` no delim -> 403, `dir/` delim `-` -> 403, `rec/` no delim -> 200, `rec/` delim `/` -> 403)
    c_lines.push("GET\t/v0/b/bkt/o?prefix=dir/\t\t".to_owned());
    c_lines.push("GET\t/v0/b/bkt/o?prefix=dir/&delimiter=-\t\t".to_owned());
    c_lines.push("GET\t/v0/b/bkt/o?prefix=rec/\t\t".to_owned());
    c_lines.push("GET\t/v0/b/bkt/o?prefix=rec/&delimiter=/\t\t".to_owned());

    let mut child = Command::new(c_cli)
        .arg("diff-m6")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-m6");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for l in &c_lines {
            writeln!(stdin, "{l}").unwrap();
        }
    }
    let out = child.wait_with_output().expect("wait diff-m6");
    assert!(out.status.success(), "femu_cli diff-m6 failed");
    let lines: Vec<String> = BufReader::new(&out.stdout[..])
        .lines()
        .map(|l| l.unwrap())
        .collect();
    assert_eq!(lines.len(), c_lines.len());

    let parse_status_json = |idx: usize| -> (u16, Option<JsonValue>) {
        let parts: Vec<&str> = lines[idx].split('\t').collect();
        let code: u16 = parts[0].parse().unwrap();
        let jv = if parts.len() > 1 && !parts[1].is_empty() {
            let raw = from_hex_bytes(parts[1]);
            let s = std::str::from_utf8(&raw).unwrap();
            Some(parse_json_ref(s).unwrap())
        } else {
            None
        };
        (code, jv)
    };

    // Check PATCH (idx 6), 412 (idx 7), 304 (idx 8)
    let (st6, j6) = parse_status_json(6);
    assert_eq!(st6, 200);
    let j6 = j6.unwrap();
    assert_eq!(
        j6.get("metageneration"),
        Some(&JsonValue::String(r_patched.metageneration.to_string()))
    );
    assert_eq!(
        j6.get("crc32c"),
        Some(&JsonValue::String(r_patched.crc32c_base64()))
    );
    let m6 = j6.get("metadata").unwrap();
    assert!(m6.get("k1").is_none());
    assert_eq!(
        m6.get("k2"),
        Some(&JsonValue::String("v2_new".to_owned()))
    );
    assert_eq!(m6.get("k3"), Some(&JsonValue::String("v3".to_owned())));

    assert_eq!(parse_status_json(7).0, 412);
    assert_eq!(parse_status_json(8), (304, None));

    // Compare GCS list pages (idx 9, 10, 11) against `StorageState::list_matching_production`
    let extract_str_vec = |jv: &JsonValue, key: &str, subkey: Option<&str>| -> Vec<String> {
        let Some(JsonValue::Array(arr)) = jv.get(key) else {
            return Vec::new();
        };
        arr.iter()
            .map(|e| {
                let v = match subkey {
                    Some(sk) => e.get(sk).unwrap(),
                    None => e,
                };
                match v {
                    JsonValue::String(s) => s.clone(),
                    _ => panic!(),
                }
            })
            .collect()
    };

    for (idx, r_page) in [(9usize, &r_gcs_p1), (10usize, &r_gcs_p2), (11usize, &r_gcs_offsets)] {
        let (code, jv) = parse_status_json(idx);
        assert_eq!(code, 200);
        let jv = jv.unwrap();
        let c_pfxs = extract_str_vec(&jv, "prefixes", None);
        let c_itms = extract_str_vec(&jv, "items", Some("name"));
        let r_itms: Vec<String> = r_page.items.iter().map(|m| m.name.as_str().to_owned()).collect();
        assert_eq!(c_pfxs, r_page.prefixes, "GCS prefixes mismatch on req {idx}");
        assert_eq!(c_itms, r_itms, "GCS items mismatch on req {idx}");
        let c_tok = match jv.get("nextPageToken") {
            Some(JsonValue::String(s)) => Some(s.clone()),
            _ => None,
        };
        assert_eq!(c_tok, r_page.next_page_token, "GCS nextPageToken mismatch on req {idx}");
    }

    // Compare Firebase `/v0` list pages (idx 13, 14) against `StorageState::list_after_where`
    for (idx, r_page) in [(13usize, &r_fb_p1), (14usize, &r_fb_p2)] {
        let (code, jv) = parse_status_json(idx);
        assert_eq!(code, 200);
        let jv = jv.unwrap();
        let c_pfxs = extract_str_vec(&jv, "prefixes", None);
        let c_itms = extract_str_vec(&jv, "items", Some("name"));
        let r_itms: Vec<String> = r_page.items.iter().map(|m| m.name.as_str().to_owned()).collect();
        assert_eq!(c_pfxs, r_page.prefixes, "/v0 prefixes mismatch on req {idx}");
        assert_eq!(c_itms, r_itms, "/v0 items mismatch on req {idx}");
        let c_tok = match jv.get("nextPageToken") {
            Some(JsonValue::String(s)) => Some(s.clone()),
            _ => None,
        };
        let r_tok = r_page
            .next_page_token
            .as_ref()
            .map(|t| base64_standard(t.as_bytes()));
        assert_eq!(c_tok, r_tok, "/v0 nextPageToken mismatch on req {idx}");
    }

    // Compare Storage `Method::List` wildcard & `request.path` decisions (idx 13, 15..=18)
    assert_eq!(parse_status_json(13).0 == 200, r_allow_dir_slash);
    assert_eq!(parse_status_json(15).0 == 200, r_allow_dir_rec);
    assert_eq!(parse_status_json(16).0 == 200, r_allow_dir_dash);
    assert_eq!(parse_status_json(17).0 == 200, r_allow_rec_nodelim);
    assert_eq!(parse_status_json(18).0 == 200, r_allow_rec_slash);

    println!(
        "[diff-oracle] Storage list (/v0 & GCS), preconditions (412/304), metadata PATCH, & Storage Rules Method::List proofs matched `fireemu_core_storage` & `fireemu_core_rules` 100% (0 divergences)."
    );
}

fn run_diff_m7(c_cli: &str) {
    use fireemu_core_events::event::{EventSource, EventType, LogicalEvent};
    use fireemu_core_events::retry::RetryPolicy;
    use fireemu_core_events::state::{EventRecord, EventState};
    use fireemu_core_functions::cron::{fixed_offset_seconds, Schedule};
    use fireemu_core_functions::env::{
        parse_strict, validate_key, RESERVED_KEYS, RESERVED_PREFIXES, RESERVED_PREFIX_ALLOWLIST,
    };
    use fireemu_core_functions::pattern::PathPattern;
    use fireemu_core_types::ids::{CorrelationId, Epoch, EventId, SessionId};
    use fireemu_core_types::time::{LogicalDuration, LogicalInstant};

    let hex_encode = |bytes: &[u8]| -> String {
        const H: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(H[(b >> 4) as usize] as char);
            s.push(H[(b & 0xf) as usize] as char);
        }
        s
    };

    let mut child = Command::new(c_cli)
        .arg("diff-m7")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn femu_cli diff-m7");

    let patterns = [
        "users/{uid}",
        "/users/{uid}/",
        "users/{uid}/posts/{postId}",
        "posts/*/comments/{cid}",
        "orgs/{org}/**",
        "docs/{rest=**}",
        "**",
        "{all=**}",
        "collectionOnly",
        "a/b/c",
        "",
        "/",
        "users//posts",
        "a/**/b",
        "a/{x=**}/b",
        "users/{unclosed",
        "users/{bad-name}",
        "users/{}",
        "users/{a=*}",
        "users/{id}/posts/{id}",
    ];
    let doc_paths = [
        "users/alice",
        "/users/bob/",
        "users/u1/posts/p9",
        "posts/p1/comments/c2",
        "orgs/acme",
        "orgs/acme/teams/core/members/m1",
        "docs/a/b/c",
        "docs",
        "a/b/c",
        "collectionOnly",
    ];

    let mut env_keys: Vec<String> = vec![
        "MY_API_KEY".into(),
        "_LEADING_UNDERSCORE".into(),
        "A1_B2_C3".into(),
        "FIREBASE_SECRET_REF_MY_SEC".into(),
        "EXT_MIGRATED_SYSTEM_FOO".into(),
        "EXT_SELECTED_EVENTS_BAR".into(),
        "lower_case".into(),
        "9DIGIT_FIRST".into(),
        "HYPHEN-KEY".into(),
        "".into(),
    ];
    for k in RESERVED_KEYS {
        env_keys.push((*k).to_owned());
    }
    for p in RESERVED_PREFIXES {
        env_keys.push(format!("{p}CUSTOM"));
    }
    for a in RESERVED_PREFIX_ALLOWLIST {
        env_keys.push((*a).to_owned());
    }

    let dotenv_files = [
        "APP_ENV=staging\nexport RETRY_LIMIT = 3 \nEMPTY_BEFORE_HASH=# comment\n",
        "SINGLE='literal\\nvalue'\nDOUBLE=\"line\\none\\ttab\\\"quote\\\\slash\"\nUNQUOTED=hello world # trailing\n",
        "MULTI=\"first line\nsecond line\"\nAFTER_MULTI=ok\n",
        "CRLF_A=1\r\nCRLF_B=\"two\\r\\n\"\r\n",
        "FIREBASE_SECRET_REF_TOKEN=sec123\n",
        "GOOD=1\nnot an assignment\n",
        "BAD KEY=2\n",
        "lower_key=1\n",
        "FIREBASE_CONFIG={}\n",
        "FIREBASE_CUSTOM=nope\n",
        "EXT_SELECTED_EVENTS=bare_allowlist_forbidden\n",
    ];

    let tzs = [
        "UTC",
        "Etc/UTC",
        "GMT",
        "Etc/GMT",
        "Asia/Tokyo",
        "Asia/Seoul",
        "Japan",
        "Asia/Shanghai",
        "Asia/Singapore",
        "Asia/Hong_Kong",
        "Asia/Taipei",
        "Asia/Kuala_Lumpur",
        "Asia/Bangkok",
        "Asia/Jakarta",
        "Asia/Ho_Chi_Minh",
        "Asia/Kolkata",
        "Asia/Calcutta",
        "Asia/Dubai",
        "Africa/Johannesburg",
        "Africa/Lagos",
        "Africa/Nairobi",
        "Asia/Riyadh",
        "America/Phoenix",
        "Pacific/Honolulu",
        "America/Los_Angeles",
        "Mars/Olympus",
    ];

    let schedules = [
        "*/5 * * * *",
        "15 9 * * mon-fri",
        "0 0 1,15 jan,jul *",
        "30 14 * * 0,7",
        "0 12 13 * 5",
        "5/20 */6 * * *",
        "@hourly",
        "@daily",
        "@midnight",
        "@weekly",
        "@monthly",
        "@yearly",
        "@annually",
        "every minute",
        "every 5 minutes",
        "every 15 mins",
        "every 2 hours",
        "every day 09:00",
        "every monday 14:30",
        "1,15 of jan,jul 08:05",
        "10 of month 23:45",
        "1st friday of quarter 9:00",
        "2nd,third wed,thu of feb,aug 13:50",
        "1st,5th sunday 00:00",
        "",
        "every 0 minutes",
        "every 1441 minutes",
        "60 * * * *",
        "* 24 * * *",
        "0 0 32 * *",
        "0 0 * 13 *",
        "0 0 * * 8",
        "1st bogus 9:00",
        "too many fields * * * *",
    ];

    let mut lines_in: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();

    // 1. PathPattern parse & match
    for pat in &patterns {
        lines_in.push(format!("PAT_PARSE\t{}", hex_encode(pat.as_bytes())));
        match PathPattern::parse(pat) {
            Ok(p) => {
                expected.push(format!("OK\t{}", usize::from(p.is_document_pattern())));
                for dp in &doc_paths {
                    lines_in.push(format!(
                        "PAT_MATCH\t{}\t{}",
                        hex_encode(pat.as_bytes()),
                        hex_encode(dp.as_bytes())
                    ));
                    if let Some(caps) = p.matches(dp) {
                        let joined = caps
                            .into_iter()
                            .map(|(k, v)| format!("{k}={v}"))
                            .collect::<Vec<_>>()
                            .join("&");
                        expected.push(format!("MATCH\t{joined}"));
                    } else {
                        expected.push("NOMATCH".to_owned());
                    }
                }
            }
            Err(_) => expected.push("ERR".to_owned()),
        }
    }

    // 2. Dotenv key validation & strict file parsing
    for k in &env_keys {
        lines_in.push(format!("ENV_KEY\t{}", hex_encode(k.as_bytes())));
        expected.push(if validate_key(k).is_ok() { "OK" } else { "ERR" }.to_owned());
    }
    for df in &dotenv_files {
        lines_in.push(format!("DOTENV\t{}", hex_encode(df.as_bytes())));
        match parse_strict(df) {
            Ok(map) => {
                let mut row = String::from("OK");
                for (k, v) in map {
                    row.push('\t');
                    row.push_str(&k);
                    row.push('=');
                    row.push_str(&hex_encode(v.as_bytes()));
                }
                expected.push(row);
            }
            Err(_) => expected.push("ERR".to_owned()),
        }
    }

    // 3. Fixed-offset timezones & Cron/Groc schedule evaluation
    for tz in &tzs {
        lines_in.push(format!("TZ_FIXED\t{}", hex_encode(tz.as_bytes())));
        match fixed_offset_seconds(Some(tz)) {
            Ok(off) => expected.push(format!("OK\t{off}")),
            Err(_) => expected.push("ERR".to_owned()),
        }
    }

    let anchors: [i64; 4] = [
        1_700_000_000, // 2023-11-14
        1_709_164_800, // 2024-02-29 (leap day!)
        1_788_004_860, // 2026-08-29
        1_800_000_000, // 2027-01-15
    ];
    let offsets: [i64; 3] = [0, 32_400, -25_200];

    for sc in &schedules {
        lines_in.push(format!("SCHED_PARSE\t{}", hex_encode(sc.as_bytes())));
        match Schedule::parse(sc) {
            Ok(s) => {
                expected.push("OK".to_owned());
                for &off in &offsets {
                    for &anc in &anchors {
                        lines_in.push(format!(
                            "SCHED_NEXT\t{}\t{off}\t{anc}",
                            hex_encode(sc.as_bytes())
                        ));
                        match s.next_after(LogicalInstant::from_unix_seconds(anc), off) {
                            Some(nxt) => {
                                let nsec = (nxt.as_nanos() / 1_000_000_000) as i64;
                                expected.push(format!("OK\t{nsec}"));
                            }
                            None => expected.push("NONE".to_owned()),
                        }
                    }
                    // Catch-up `runs_between` over 6-hour and 45-day windows
                    for &(win_secs, cap) in &[(21_600_i64, 50_usize), (3_888_000_i64, 32_usize)] {
                        let from_s = anchors[2];
                        let to_s = from_s + win_secs;
                        lines_in.push(format!(
                            "SCHED_RUNS\t{}\t{off}\t{from_s}\t{to_s}\t{cap}",
                            hex_encode(sc.as_bytes())
                        ));
                        let runs = s.runs_between(
                            LogicalInstant::from_unix_seconds(from_s),
                            LogicalInstant::from_unix_seconds(to_s),
                            off,
                            cap,
                        );
                        let csv = runs
                            .into_iter()
                            .map(|t| ((t.as_nanos() / 1_000_000_000) as i64).to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        expected.push(format!("OK\t{csv}"));
                    }
                }
            }
            Err(_) => expected.push("ERR".to_owned()),
        }
    }

    // 3b. IANA zones: the C side bundles the same database the reference bundles, so every name must
    // resolve the same way and a year of daily runs must land on the same instants (gaps skipped,
    // folds at their first occurrence, POSIX footer rules past the last explicit transition).
    let mut zone_names: Vec<String> = jiff_tzdb::available().map(str::to_owned).collect();
    zone_names.sort();
    // A database bump in the reference must be followed by regenerating the C bundle
    // (scripts/gen-tzdb-bundle.py); the release and the number of names are compared first.
    lines_in.push("TZ_VERSION".to_owned());
    expected.push(format!("{}\t{}", jiff_tzdb::VERSION, zone_names.len()));
    let odd_names = [
        "asia/tokyo", "AMERICA/NEW_YORK", "America/new_york", "America/New_York/", "/America/New_York",
        "../UTC", "America/../UTC", "Factory", "localtime", "posixrules", "zone.tab", "tzdata.zi",
        "EST5EDT", "Etc/GMT+5", "Etc/GMT-14", "+09:00", "-03:30", "UTC+9", "Z", " UTC", "UTC ",
        "America/Argentina/ComodRivadavia", "America/Nowhere", "Europe", "America/Indiana",
    ];
    for name in zone_names.iter().map(String::as_str).chain(odd_names) {
        lines_in.push(format!("TZ_RESOLVE\t{}", hex_encode(name.as_bytes())));
        expected.push(if fireemu_adapter_functions::zone::iana(name).is_some() {
            "IANA".to_owned()
        } else {
            match fixed_offset_seconds(Some(name)) {
                Ok(off) => format!("FIXED\t{off}"),
                Err(_) => "ERR".to_owned(),
            }
        });
    }
    let all_years: [i64; 11] = [1850, 1915, 1943, 1974, 1996, 2011, 2026, 2027, 2038, 2100, 2500];
    let mut seen_rules: std::collections::HashSet<&'static [u8]> = std::collections::HashSet::new();
    for name in &zone_names {
        let Some(tz) = fireemu_adapter_functions::zone::iana(name) else {
            continue;
        };
        let zone = fireemu_adapter_functions::zone::IanaZone(tz);
        let (_, tzif) = jiff_tzdb::get(name).expect("listed zone has data");
        // Aliases share rules with a zone already swept; one year is enough to tie the name to them.
        let mut plan: Vec<(&str, i64)> = vec![("30 2 * * *", 2026)];
        if seen_rules.insert(tzif) {
            for &year in &all_years {
                plan.push(("30 2 * * *", year));
                plan.push(("30 0 * * *", year));
            }
            for &year in &[1943_i64, 2011, 2026] {
                plan.push(("0 1 * * *", year));
                plan.push(("59 23 * * *", year));
            }
        }
        for (expr, year) in plan {
            let from_s = fireemu_core_functions::cron::days_from_civil(year, 1, 1) * 86_400 - 86_400;
            let to_s = from_s + 368 * 86_400;
            lines_in.push(format!(
                "SCHED_RUNS_TZ\t{}\t{}\t{from_s}\t{to_s}\t400",
                hex_encode(expr.as_bytes()),
                hex_encode(name.as_bytes())
            ));
            let runs = Schedule::parse(expr).expect("valid cron").runs_between_in(
                LogicalInstant::from_unix_seconds(from_s),
                LogicalInstant::from_unix_seconds(to_s),
                &zone,
                400,
            );
            let csv = runs
                .into_iter()
                .map(|t| ((t.as_nanos() / 1_000_000_000) as i64).to_string())
                .collect::<Vec<_>>()
                .join(",");
            expected.push(format!("OK\t{csv}"));
        }
    }

    // 4. RetryPolicy backoff recurrence (exponential + +2s linear phase + cap)
    let retry_configs: [(u64, u64, i32); 4] = [
        (10_000, 600_000, 5),
        (4_000, 20_000, 1),
        (2_000, 100_000, 3),
        (5_000, 80_000, -1),
    ];
    for &(min_ms, max_ms, md) in &retry_configs {
        let pol = if md < 0 {
            RetryPolicy::try_new(
                10,
                LogicalDuration::from_nanos(i128::from(min_ms) * 1_000_000),
                LogicalDuration::from_nanos(i128::from(max_ms) * 1_000_000),
            )
            .unwrap()
        } else {
            RetryPolicy::try_with_limits(
                10,
                LogicalDuration::from_nanos(i128::from(min_ms) * 1_000_000),
                LogicalDuration::from_nanos(i128::from(max_ms) * 1_000_000),
                md as u32,
                None,
            )
            .unwrap()
        };
        for att in 1..=10 {
            lines_in.push(format!("RETRY_BACKOFF\t{min_ms}\t{max_ms}\t{md}\t{att}"));
            let b_ms = (pol.backoff_for_attempt(att).as_nanos() / 1_000_000) as u64;
            expected.push(format!("OK\t{b_ms}"));
        }
    }

    // 5. EventRecord state machine (`INV-EVENT-001`) parity
    let pol3 = RetryPolicy::try_new(
        3,
        LogicalDuration::from_nanos(10_000_000_000),
        LogicalDuration::from_nanos(60_000_000_000),
    )
    .unwrap();
    let mut rec = EventRecord::new(LogicalEvent {
        event_id: EventId::new(1),
        session_id: SessionId::new(1),
        epoch: Epoch::new(1),
        source: EventSource::Manual,
        event_type: EventType::try_new("google.cloud.firestore.document.v1.written").unwrap(),
        subject: "documents/users/u1".into(),
        logical_time: LogicalInstant::from_nanos(1_000_000_000),
        causation_id: None,
        correlation_id: CorrelationId::new(1),
        payload: b"{}".to_vec(),
    });
    let state_code = |st: &EventState| -> u8 {
        match st {
            EventState::Pending => 0,
            EventState::Leased => 1,
            EventState::Running => 2,
            EventState::RetryWaiting { .. } => 3,
            EventState::Succeeded => 4,
            EventState::DeadLettered { .. } => 5,
            EventState::Cancelled => 6,
            EventState::DiscardedStaleEpoch => 7,
        }
    };

    // Walk full retry cycle `Pending -> Leased -> Running -> RetryWaiting -> Pending -> ... -> DeadLettered`
    // plus terminal non-regression probes (`INV-EVENT-001`)!
    let scripted_actions: &[(u8, u64, u64)] = &[
        (1, 1000, 1),     // illegal Start from Pending
        (0, 1000, 1),     // Lease -> Leased
        (1, 1000, 1),     // Start -> Running (attempt 1)
        (3, 1000, 1),     // ScheduleRetry -> RetryWaiting (due 11000)
        (5, 5000, 1),     // RetryDue before due -> rejected
        (5, 11000, 1),    // RetryDue at due -> Pending
        (0, 11000, 1),    // Lease
        (1, 11000, 1),    // Start (attempt 2)
        (3, 11000, 1),    // ScheduleRetry -> RetryWaiting (due 31000)
        (5, 31000, 1),    // RetryDue -> Pending
        (0, 31000, 1),    // Lease
        (1, 31000, 1),    // Start (attempt 3 == max)
        (4, 31000, 1),    // DeadLetter at max -> DeadLettered (terminal!)
        (0, 40000, 1),    // Terminal non-regression: Lease rejected
        (6, 40000, 1),    // Terminal non-regression: Cancel rejected
        (7, 40000, 2),    // Terminal non-regression: DiscardStale rejected
    ];
    let mut tracked_due_ms: u64 = 1000;
    for &(act, now_ms, cur_ep) in scripted_actions {
        let st_before = state_code(rec.state());
        let att_before = rec.attempt();
        lines_in.push(format!(
            "EV_STEP\t{st_before}\t{att_before}\t{act}\t3\t{now_ms}\t{tracked_due_ms}\t1\t{cur_ep}"
        ));
        let ok = match act {
            0 => rec.lease().is_ok(),
            1 => rec.start().is_ok(),
            2 => rec.succeed().is_ok(),
            3 | 4 => match rec.fail(&pol3, LogicalInstant::from_nanos(i128::from(now_ms) * 1_000_000)) {
                Ok(out) => {
                    if let fireemu_core_events::state::FailureOutcome::RetryScheduled { retry_at } = out {
                        tracked_due_ms = (retry_at.as_nanos() / 1_000_000) as u64;
                    }
                    true
                }
                Err(_) => false,
            },
            5 => rec
                .retry_due(LogicalInstant::from_nanos(i128::from(now_ms) * 1_000_000))
                .is_ok(),
            6 => rec.cancel().is_ok(),
            7 => rec.discard_stale(Epoch::new(cur_ep)).is_ok(),
            _ => false,
        };
        expected.push(format!(
            "{}\t{}\t{}",
            usize::from(ok),
            state_code(rec.state()),
            rec.attempt()
        ));
    }

    // The zone sweep makes both directions larger than a pipe buffer, so feed stdin from its own
    // thread while the output is drained.
    let mut child_stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        for l in &lines_in {
            writeln!(child_stdin, "{l}").unwrap();
        }
        lines_in
    });
    let out = child.wait_with_output().expect("wait diff-m7");
    let lines_in = writer.join().expect("diff-m7 stdin writer");
    assert!(out.status.success(), "femu_cli diff-m7 exited non-zero");
    let stdout_str = String::from_utf8(out.stdout).unwrap();
    let got: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(
        got.len(),
        expected.len(),
        "diff-m7 output line count mismatch"
    );
    for (idx, (g, e)) in got.iter().zip(expected.iter()).enumerate() {
        assert_eq!(
            *g,
            e.as_str(),
            "diff-m7 divergence at row {idx} (input: `{}`)",
            lines_in[idx]
        );
    }

    println!(
        "[diff-oracle] Cloud Functions PathPattern, Dotenv, Cron/Groc Schedule, RetryPolicy, & EventRecord state machine ({} differential cases) matched `fireemu_core_functions` & `fireemu_core_events` 100% (0 divergences).",
        expected.len()
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("diff");
    let c_cli = args.get(2).map(String::as_str).unwrap_or("./build/femu_cli");

    match mode {
        "own-grammars" => own_grammars::run(c_cli),
        "google-json" => google_json::run(),
        "json-esf" => json_esf::run(),
        "proto-diag" => proto_diag::run(),
        "proto-conformance" => proto_conformance::run(c_cli, &args[args.len().min(3)..]),
        "diff" => {
            run_diff_order_and_wire(c_cli);
            run_diff_paths_and_utf8(c_cli);
            run_diff_btree(c_cli);
            run_diff_json(c_cli);
            run_diff_f64(c_cli);
            run_diff_crypto(c_cli);
            run_diff_clock(c_cli);
            run_diff_wire(c_cli);
            run_diff_re2(c_cli);
            run_diff_cel(c_cli);
            run_diff_m5(c_cli);
            run_diff_m6(c_cli);
            run_diff_m7(c_cli);
            pubsub::run_diff_pubsub(c_cli);
            rtdb::run_diff_rtdb(c_cli);
            rtdb_rules::run_diff_rtdb_rules(c_cli);
        }
        "diff-pubsub" => pubsub::run_diff_pubsub(c_cli),
        "rtdb" => rtdb::run_diff_rtdb(c_cli),
        "rtdb-regex" => rtdb::run_diff_rtdb_regex(c_cli),
        "rtdb-regex-worker" => rtdb::run_rtdb_regex_worker(),
        "rtdb-rules" => rtdb_rules::run_diff_rtdb_rules(c_cli),
        "rtdb-rules-answers" => rtdb_rules::run_rtdb_rules_answers(),
        "cel-programs" => cel_fuzz::run_programs(),
        "cel-fuzz" => cel_fuzz::run_diff_cel_fuzz(c_cli, args.get(3..).unwrap_or(&[])),
        "order-fuzz" => order_fuzz::run(c_cli, args.get(3..).unwrap_or(&[])),
        "query-fuzz" => query_fuzz::run(),
        "btree-fuzz" => run_btree_fuzz(c_cli, args.get(3..).unwrap_or(&[])),
        "bench" => {
            let iters: u64 = args
                .get(3)
                .and_then(|s| s.parse().ok())
                .unwrap_or(500_000);
            write_bench_fixtures_and_run_rust_bench(iters);
        }
        _ => {
            eprintln!("Usage: femu-diff-oracle <diff|bench> [c_cli] [iters]");
            std::process::exit(1);
        }
    }
}
