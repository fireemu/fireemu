# REST traces of the reference

`../rest-reference.trace` and `../rest-pict.trace` were recorded from the reference (`~/work/firebase-emulator`, `fireemu-adapter-database`) in a copy patched with `recorder.patch` (it logs every request `Database::handle_from` takes and its answer to the file named by `RTDB_REC`).

- `rest-reference.trace`: `RTDB_REC=<log> cargo test -p fireemu-adapter-database` in the copy, then `python3 make-trace.py <log> ../rest-reference.trace` (at most 40 databases per test).
- `rest-pict.trace`: copy `pict_rest.rs` to the copy's `crates/fireemu-adapter-database/tests/`, run `RTDB_REC=<log> PICT_TSV=<this repo>/verification/pict/rtdb-rest.tsv cargo test -p fireemu-adapter-database --test pict_rest`, then `python3 make-trace.py <log> ../rest-pict.trace 1000`.

`test/test_rtdb_5.inc` replays both against `femu_rtdb_rest_handle` and compares every answer byte for byte.
- `rest-edges.trace`: copy `edges_rest.rs` to the copy's `crates/fireemu-adapter-database/tests/`, run `RTDB_EDGES=1 RTDB_REC=<log> cargo test -p fireemu-adapter-database --test edges_rest`, then `python3 make-trace.py <log> ../rest-edges.trace 10000`. The cases are the boundaries mutation testing of `native/rtdb/femu_rtdb_{request,rest}.c` found unpinned, each in the emulator, strict and locked profiles.
- `../request-table.tsv`: copy `request_table.rs` likewise and run `REQUEST_TABLE=<this repo>/test/data/rtdb/request-table.tsv cargo test -p fireemu-adapter-database --test request_table`. It holds the reference's `request::duration_nanos` (D rows: text, OK and nanoseconds, FORMAT or RANGE) and `request::percent_decode` (P rows: text, decoded bytes), in hexadecimal; `test_rtdb_5_request_table` compares every row.
