//! Fuzz-style property tests for import archive parsers (`leveldb`, `firestore`, `managed`).
//!
//! Feeds arbitrary byte sequences, random truncations, and single-bit corruptions of valid
//! encoded artifacts into the parsers to assert they never panic and always return `Ok` or `Err`.

use std::collections::BTreeMap;

use fireemu_core_export::{firestore, leveldb, managed};
use fireemu_core_firestore::value::Value;
use proptest::prelude::*;

fn sample_document() -> firestore::ExportDocument {
    let mut fields = BTreeMap::new();
    fields.insert("title".to_owned(), Value::String("hello".to_owned()));
    fields.insert("count".to_owned(), Value::Integer(42));
    fields.insert("flag".to_owned(), Value::Boolean(true));
    firestore::ExportDocument {
        project: "demo-app".to_owned(),
        path: vec![("items".to_owned(), "doc1".to_owned())],
        fields,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn leveldb_read_log_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = leveldb::read_log(&bytes);
    }

    #[test]
    fn firestore_parsers_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = firestore::read_output(&bytes);
        let _ = firestore::read_entity(&bytes);
        let _ = firestore::read_entity_database(&bytes);
    }

    #[test]
    fn managed_export_parsers_never_panic_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = managed::read_overall(&bytes);
        let _ = managed::read_partition_outputs(&bytes);
        let _ = managed::read_managed_output(&bytes);
    }

    #[test]
    fn truncated_or_bit_flipped_valid_output_never_panics(
        cut in 0usize..1024,
        flip_index in 0usize..1024,
        flip_mask in 1u8..=255u8,
    ) {
        let doc = sample_document();
        let entity = firestore::write_entity(&doc).unwrap();
        let output = firestore::write_output(&[doc]).unwrap();

        let cut_entity = &entity[..cut.min(entity.len())];
        let _ = firestore::read_entity(cut_entity);
        let _ = firestore::read_entity_database(cut_entity);

        let cut_output = &output[..cut.min(output.len())];
        let _ = firestore::read_output(cut_output);
        let _ = leveldb::read_log(cut_output);

        if !entity.is_empty() {
            let mut corrupted = entity.clone();
            let idx = flip_index % corrupted.len();
            corrupted[idx] ^= flip_mask;
            let _ = firestore::read_entity(&corrupted);
            let _ = firestore::read_entity_database(&corrupted);
        }
        if !output.is_empty() {
            let mut corrupted = output.clone();
            let idx = flip_index % corrupted.len();
            corrupted[idx] ^= flip_mask;
            let _ = firestore::read_output(&corrupted);
            let _ = leveldb::read_log(&corrupted);
        }
    }
}
