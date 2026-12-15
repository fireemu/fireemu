use super::{from_hex_bytes, pb, to_hex, XorShift64};
use prost::{
    encoding::{decode_key, decode_varint, encode_varint, WireType},
    Message,
};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    io::{BufRead, BufReader, BufWriter, Write},
    process::{Command, Stdio},
    time::Instant,
};

const TYPES: [&str; 8] = [
    "Value",
    "Document",
    "Write",
    "GetDocumentRequest",
    "RunQueryRequest",
    "CommitRequest",
    "BatchGetDocumentsRequest",
    "TargetChange",
];
const DB: &str = "projects/p/databases/(default)";
type Case = (usize, Vec<u8>);

fn generate(kind: usize, rng: &mut XorShift64) -> Vec<u8> {
    use pb::value::ValueType as V;
    let n = rng.next();
    let name = format!("{DB}/documents/c/{n}");
    let bytes = n.to_le_bytes().to_vec();
    let scalar = pb::Value {
        value_type: Some(match rng.next() % 8 {
            0 => V::IntegerValue(n as i64),
            1 => V::BooleanValue(n & 1 != 0),
            2 => V::BytesValue(bytes.clone()),
            3 => V::StringValue(format!("λ\0{n}")),
            4 => V::DoubleValue((n as i64) as f64 / 17.0),
            5 => V::ReferenceValue(name.clone()),
            6 => V::NullValue(0),
            _ => V::TimestampValue(prost_types::Timestamp {
                seconds: (n % 2000000000) as i64,
                nanos: (n % 1000000000) as i32,
            }),
        }),
    };
    let value = match rng.next() % 3 {
        0 => pb::Value {
            value_type: Some(V::ArrayValue(pb::ArrayValue {
                values: vec![scalar.clone(), scalar],
            })),
        },
        1 => pb::Value {
            value_type: Some(V::MapValue(pb::MapValue {
                fields: [("k".into(), scalar)].into(),
            })),
        },
        _ => scalar,
    };
    let doc = pb::Document {
        name: name.clone(),
        fields: [("field".into(), value.clone())].into(),
        ..Default::default()
    };
    let write = pb::Write {
        operation: Some(if n & 1 == 0 {
            pb::write::Operation::Update(doc.clone())
        } else {
            pb::write::Operation::Delete(name.clone())
        }),
        ..Default::default()
    };
    match kind {
        0 => value.encode_to_vec(),
        1 => doc.encode_to_vec(),
        2 => write.encode_to_vec(),
        3 => pb::GetDocumentRequest {
            request_options: None,
            name,
            mask: Some(pb::DocumentMask {
                field_paths: vec![format!("f{n}"), "k".into()],
            }),
            consistency_selector: Some(pb::get_document_request::ConsistencySelector::Transaction(
                bytes,
            )),
        }
        .encode_to_vec(),
        4 => pb::RunQueryRequest {
            parent: format!("{DB}/documents"),
            query_type: Some(pb::run_query_request::QueryType::StructuredQuery(
                pb::StructuredQuery {
                    offset: (n % 1000) as i32,
                    ..Default::default()
                },
            )),
            ..Default::default()
        }
        .encode_to_vec(),
        5 => pb::CommitRequest {
            request_options: None,
            database: DB.into(),
            writes: vec![write.clone(), write],
            transaction: bytes,
        }
        .encode_to_vec(),
        6 => pb::BatchGetDocumentsRequest {
            database: DB.into(),
            documents: vec![name, format!("{DB}/documents/c/{}", rng.next())],
            ..Default::default()
        }
        .encode_to_vec(),
        _ => pb::TargetChange {
            target_ids: vec![n as i32, rng.next() as i32],
            ..Default::default()
        }
        .encode_to_vec(),
    }
}

fn delimited(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut wire = vec![tag];
    encode_varint(body.len() as u64, &mut wire);
    wire.extend(body);
    wire
}

fn boundaries() -> Vec<Case> {
    let mut cases = Vec::new();
    // Cross every schema with the same unknown-field and framing corpus.
    for kind in 0..TYPES.len() {
        let base = match kind {
            0 => "1001",
            2 => "120161",
            _ => "",
        };
        for suffix in [
            "",
            "f80100",
            "f8018000",
            "f801ffffffffffffffffff01",
            "f801ffffffffffffffffff02",
            "f8018080808080808080808000",
            "f80180",
            "f9010001020304050607",
            "f90100",
            "fa010161",
            "fa018000",
            "fa0102ff",
            "fa01ffffffffffffffffff01",
            "fb01fc01",
            "fb010801fc01",
            "fb010b0cfc01",
            "fb010b08010cfc01",
            "fb010b14fc01",
            "fb010c",
            "fb010b0c",
            "fb010000fc01",
            "fb01fe01fc01",
            "fb01",
            "fc01",
            "fd0101020304",
            "fd0101",
            "fe01",
            "ff01",
            "0000",
            "f8ffffff0f01",
            "808080801001",
        ] {
            cases.push((kind, from_hex_bytes(&format!("{base}{suffix}"))));
        }
    }
    for (kind, hex) in [
        (0, ""),
        (0, "f80101"),         // Unknown fields leave the oneof unset.
        (0, "4a020a00"),       // An empty Value still occupies an array element.
        (0, "32050a030a016b"), // A missing map value defaults to an empty Value.
        (0, "a20100"), // Function
        (0, "aa0100"), // Pipeline
        (0, "a201030a0166a2010412021001"), // Merge name and argument.
        (0, "aa01050a030a0173aa01020a00"), // Append a second stage.
        (0, "a201030a01661001a20100"), // A different member clears the name.
        (0, "4a050a03aa0100"), // Pipeline inside an array.
        (0, "a201030a01ff1001"), // Validate even a replaced message.
        (0, "108100"),
        (0, "900001"),
        (0, "108080808080808080808000"),
        (0, "8a01810061"),
        (0, "8a010261"),
        (0, "8a01ffffffffffffffffff01"),
        (0, "10ffffffffffffffffff01"),
        (0, "10011002"),
        (0, "10010801"),
        (0, "8a0101ff"),
        (0, "4a040a0210014a040a021002"),
        (1, "0a01610a0162"),
        (1, "0a01ff"),
        (1, "12070a016b1202100112070a016b12021002"),
        (1, "12020a01"),
        (2, "0a020a01"),
        (2, "1201612a0162"),
        (2, "1201ff"),
        (3, "0a01610a0162"),
        (3, "0a01ff"),
        (3, "12020a01"),
        (3, "0a810061"),
        (3, "0a01611a0101"),
        (4, "0a01610a0162"),
        (4, "0a01ff"),
        (5, "12031201611203120162"),
        (5, "0a01ff"),
        (5, "1203ff"),
        (6, "1201611200120162"),
        (6, "120161120162"),
        (6, "1201ff"),
        (7, "1001120302ac021004"),
        (7, "120180"),
        (7, "10"),
        (7, "1314"),
    ] {
        cases.push((kind, from_hex_bytes(hex)));
    }
    // Nested group recursion boundaries against prost's RECURSION_LIMIT (100):
    // depth 99 with inner scalar OK, depth 100 empty OK, depth 100 with inner scalar ERR,
    // depth 101 empty ERR.
    let nested_group = |depth: usize, inner: &[u8]| -> Vec<u8> {
        let mut g = Vec::with_capacity(depth * 4 + inner.len());
        for _ in 0..depth {
            g.extend_from_slice(&[0xfb, 0x01]);
        }
        g.extend_from_slice(inner);
        for _ in 0..depth {
            g.extend_from_slice(&[0xfc, 0x01]);
        }
        g
    };
    for kind in 0..TYPES.len() {
        let base = match kind {
            0 => from_hex_bytes("1001"),
            2 => from_hex_bytes("120161"),
            _ => Vec::new(),
        };
        for (depth, inner) in [
            (99usize, &[0x08u8, 0x01][..]),
            (100, &[][..]),
            (100, &[0x08u8, 0x01][..]),
            (101, &[][..]),
        ] {
            let mut wire = base.clone();
            wire.extend(nested_group(depth, inner));
            cases.push((kind, wire));
        }
    }
    // Shared message + group recursion budget inside Value -> ArrayValue -> Value (depth 2):
    // remaining budget is 98 (98 empty OK, 98 + varint ERR, 99 empty ERR).
    for (depth, inner) in [
        (98usize, &[][..]),
        (98, &[0x08u8, 0x01][..]),
        (99, &[][..]),
    ] {
        let mut inner_val = nested_group(depth, inner);
        inner_val.extend_from_slice(&[0x10, 0x01]);
        cases.push((0, delimited(74, &delimited(10, &inner_val))));
    }
    let mut v = vec![16, 1];
    for depth in 1..=51 {
        v = delimited(74, &delimited(10, &v));
        if matches!(depth, 19..=21 | 49..=51) {
            cases.push((0, v.clone()));
        }
    }
    cases
}

// Each generated map has a single entry, so prost's HashMap iteration order cannot affect the result.
fn reference(kind: usize, wire: &[u8]) -> Result<String, prost::DecodeError> {
    let encoded = match kind {
        0 => {
            return Ok(format!(
                "OK {}",
                to_hex(&pb::Value::decode(wire)?.encode_to_vec())
            ))
        }
        1 => {
            return Ok(format!(
                "OK {}",
                to_hex(&pb::Document::decode(wire)?.encode_to_vec())
            ))
        }
        2 => pb::Write::decode(wire)?.encode_to_vec(),
        3 => pb::GetDocumentRequest::decode(wire)?.encode_to_vec(),
        4 => pb::RunQueryRequest::decode(wire)?.encode_to_vec(),
        5 => pb::CommitRequest::decode(wire)?.encode_to_vec(),
        6 => pb::BatchGetDocumentsRequest::decode(wire)?.encode_to_vec(),
        _ => {
            let mut result = "OK".to_owned();
            for id in pb::TargetChange::decode(wire)?.target_ids {
                write!(result, " 2={}", id as u32).unwrap();
            }
            return Ok(result);
        }
    };
    let mut fields = Vec::new();
    let mut buf = encoded.as_slice();
    while !buf.is_empty() {
        let (tag, wt) = decode_key(&mut buf)?;
        assert_eq!(wt, WireType::LengthDelimited);
        let len = decode_varint(&mut buf)? as usize;
        let (data, rest) = buf.split_at(len);
        fields.push((tag, data));
        buf = rest;
    }
    fields.sort_by_key(|f| f.0);
    let mut result = "OK".to_owned();
    for (tag, data) in fields {
        write!(result, " {tag}={}", to_hex(data)).unwrap();
    }
    Ok(result)
}

fn normalize(kind: usize, line: String) -> String {
    if kind > 1 || line == "ERR" {
        return line;
    }
    let encoded = from_hex_bytes(line.strip_prefix("OK ").unwrap());
    let bytes = if kind == 0 {
        // A synthetic Document and map entry would consume two extra recursion levels.
        pb::Value::decode(&encoded[..])
            .expect("invalid C Value encoding")
            .encode_to_vec()
    } else {
        pb::Document::decode(&encoded[..])
            .expect("invalid C document encoding")
            .encode_to_vec()
    };
    format!("OK {}", to_hex(&bytes))
}

pub fn run(cli: &str, args: &[String]) {
    let start = Instant::now();
    let (mut count, mut seed) = (50000usize, 0x7b26194du64);
    for pair in args.chunks(2) {
        match pair[0].as_str() {
            "--count" => count = pair[1].parse().unwrap(),
            "--seed" => seed = pair[1].parse().unwrap(),
            _ => panic!("expected --count N or --seed N"),
        }
    }
    let mut rng = XorShift64(if seed == 0 { 1 } else { seed });
    let mut cases = boundaries();
    let fixed = cases.len();
    for i in 0..count {
        let kind = i % TYPES.len();
        cases.push((kind, generate(kind, &mut rng)));
    }
    let mut known: BTreeMap<String, String> = serde_json::from_reader(
        std::fs::File::open(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test/conformance/proto_known_differences.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert!(known.values().all(|reason| !reason.trim().is_empty()));
    // The CLI returns a boolean failure status on gRPC INTERNAL, including prost-style
    // string decoding failures. Isolate those probes from the line protocol.
    // The h2c suite separately asserts the exact status and field context.
    cases.retain(|(kind, wire)| {
        if !matches!(
            (*kind, wire.as_slice()),
            (2 | 6, [18, 1, 255]) | (3..=5, [10, 1, 255])
        ) {
            return true;
        }
        assert!(reference(*kind, wire).is_err());
        let mut probe = Command::new(cli)
            .arg("diff-pb-conformance")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(probe.stdin.take().unwrap(), "{kind}\t{}", to_hex(wire)).unwrap();
        let result = probe.wait_with_output().unwrap();
        assert_eq!(
            result.status.code(),
            Some(1),
            "unexpected status for {}",
            TYPES[*kind]
        );
        assert!(result.stdout.is_empty());
        false
    });
    let mut child = Command::new(cli)
        .arg("diff-pb-conformance")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = BufWriter::new(child.stdin.take().unwrap());
    let output = child.stdout.take().unwrap();
    let mut unexpected = 0;
    let mut differences = 0;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for (kind, wire) in &cases {
                writeln!(stdin, "{kind}\t{}", to_hex(wire)).unwrap();
            }
            stdin.flush().unwrap();
            drop(stdin);
        });
        let mut lines = BufReader::new(output).lines();
        for (kind, wire) in &cases {
            let expected = reference(*kind, wire).unwrap_or_else(|_| "ERR".into());
            let actual = normalize(*kind, lines.next().expect("missing C response").unwrap());
            if actual != expected {
                differences += 1;
                let key = format!(
                    "{} {} prost=[{expected}] C=[{actual}]",
                    TYPES[*kind],
                    to_hex(wire)
                );
                if known.remove(&key).is_none() {
                    if unexpected < 30 {
                        eprintln!("NEW {key}");
                    }
                    unexpected += 1;
                }
            }
        }
        assert!(lines.next().is_none(), "extra C response");
    });
    assert!(child.wait().unwrap().success());
    for key in known.keys() {
        eprintln!("STALE {key}");
    }
    eprintln!("proto-conformance seed={seed} generated={count} boundary={fixed} differences={differences} new={unexpected} stale={} elapsed={:?}",known.len(),start.elapsed());
    assert_eq!(unexpected + known.len(), 0);
}
