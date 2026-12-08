//! Files of an import directory (`--import`): the LevelDB log framing and the Firestore and
//! managed-export records inside it.
#![no_main]

use fireemu_core_export::{firestore, leveldb, managed};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = leveldb::read_log(data);
    let _ = firestore::read_output(data);
    let _ = firestore::read_entity(data);
    let _ = firestore::read_entity_database(data);
    let _ = firestore::OverallMetadata::parse_all(data);
    let _ = firestore::PartitionMetadata::parse(data);
    let _ = managed::read_overall(data);
    let _ = managed::read_partition_outputs(data);
    let _ = managed::read_managed_output(data);
});
