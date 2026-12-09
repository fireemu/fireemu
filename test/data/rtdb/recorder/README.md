# REST traces of the reference

`../rest-reference.trace` and `../rest-pict.trace` were recorded from the reference (`~/work/firebase-emulator`, `fireemu-adapter-database`) in a copy patched with `recorder.patch` (it logs every request `Database::handle_from` takes and its answer to the file named by `RTDB_REC`).

- `rest-reference.trace`: `RTDB_REC=<log> cargo test -p fireemu-adapter-database` in the copy, then `python3 make-trace.py <log> ../rest-reference.trace` (at most 40 databases per test).
- `rest-pict.trace`: copy `pict_rest.rs` to the copy's `crates/fireemu-adapter-database/tests/`, run `RTDB_REC=<log> PICT_TSV=<this repo>/verification/pict/rtdb-rest.tsv cargo test -p fireemu-adapter-database --test pict_rest`, then `python3 make-trace.py <log> ../rest-pict.trace 1000`.

`test/test_rtdb_5.inc` replays both against `femu_rtdb_rest_handle` and compares every answer byte for byte.
