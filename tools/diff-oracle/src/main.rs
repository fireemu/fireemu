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
use fireemu_core_firestore::size::document_name_size;
use fireemu_core_firestore::value::{GeoPoint, Timestamp, Value};
use fireemu_core_types::hash::{base64_standard, crc32c, Sha256};
use fireemu_core_types::ids::DocumentId;
use fireemu_core_types::json::{parse as parse_json_ref, JsonValue};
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
    let mut rng = XorShift64(0x1357_9bdf_2468_ace0);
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
        if idx % 5 == 0 {
            format!("long_shared_prefix_0000_{:04}", idx % 120).into_bytes()
        } else {
            format!("k{:03}", idx % 120).into_bytes()
        }
    };

    for step in 0..3000u64 {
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
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("diff");
    let c_cli = args.get(2).map(String::as_str).unwrap_or("./build/femu_cli");

    match mode {
        "diff" => {
            run_diff_order_and_wire(c_cli);
            run_diff_paths_and_utf8(c_cli);
            run_diff_btree(c_cli);
            run_diff_json(c_cli);
            run_diff_crypto(c_cli);
        }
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
