# Firestore Assertion Queries Specification

- Status: active design specification (Phase 1 implementation target)
- Specification date: 2026-12-28
- Target: `fireemu`
- Phased delivery:
  - **Phase 1 (this delivery)**: Loopback-only, read-only Firestore assertion port, `TestWorld` (`fireemu/testing`) exposure with `FIRESTORE_EMULATOR_HOST` conflict guard, `fireemu.toml` / CLI opt-in, improved `stderr` diagnostic guidance, and full formal verification (PAL, TLA+, PICT, TMT, ASan/UBSan).
  - **Phase 2 (planned)**: Per-request assertion-scoped low-privilege token header/gRPC metadata on the main Firestore port (strictly separated from `controlToken`, ignored on the Functions worker port, refused under `productionExact = true`) for `fireemu exec` Node Admin / Go / Python single-client workflows, plus WebChannel `Listen` support bound to connection kind/SID and multi-language SDK helpers (Go, Python, Swift).
  - **Optional future (Phase 3, only if independent demand arises)**: Control API `POST /v1/sessions/<id>/firestore:inspectQuery` for SDK-free inspection.

## 1. Problem statement and decision summary

Under the default `strict` profile, `fireemu` enforces `firestore.missingIndexes = "refuse"`, rejecting queries that require a composite index absent from `firestore.indexes.json` with `FAILED_PRECONDITION`, matching production Cloud Firestore.

This catches missing application indexes before deployment, but creates friction when test suites issue ad-hoc queries solely to assert persisted state (for example, multi-field filters or `collectionGroup` queries that the production app never runs). Adding those assertion-only indexes to `firestore.indexes.json` pollutes production deployments (extra write/storage cost and consumption of the 200 composite index quota).

### Rejected approaches
1. **Merging a test-only index file (`testIndexFile`)**: Rejected because zigzag merge and prefix matching can allow application queries to accidentally succeed against test-only indexes (false negatives), and `fs_index_charge` / `fs_delete_charge` write-limit accounting would diverge from production.
2. **Global temporary toggle via Control API (`withIndexCheckDisabled`)**: Rejected because `svc->profile.missing_indexes` is shared across the service; concurrent tests, background Cloud Functions triggers, and active `Listen` re-evaluations would silently bypass index enforcement.
3. **Bypassing on `Authorization: Bearer owner`**: Rejected because production Cloud Functions and Admin SDK backends send `Bearer owner` in the emulator and are subject to composite index enforcement in production.
4. **Reusing `controlToken` as a data-plane header value**: Rejected because `controlToken` grants full daemon control privileges (reset, clock, snapshots) and must never be placed in SDK `customHeaders` where endpoint misconfiguration could leak it.
5. **Reusing `firestore.missingIndexes = "report"` wholesale**: Rejected because `report` records missing indexes into `svc->missing_reports` (contaminating `GET /v1/firestore/missingIndexes` and `--write-missing-indexes`) and also relaxes unrelated checks such as `__name__`-trailing aggregation rejections.

### Selected architecture
- **Phase 1** introduces a **loopback-only, read-only Firestore assertion listener** (`assert_firestore_listen_fd`) modeled on `open_worker_firestore` (`engine/native/io/femu_server.c`). It shares the exact same `femu_server_t` store, MVCC state, and virtual clock, but tags accepted connections with `assertion_firestore = true`.
- On an assertion connection:
  - Only an explicit **allowlist of read-only RPCs** is accepted; writes, commits, Admin APIs, `Explain`, and any read RPC carrying `transaction` or `newTransaction` are rejected.
  - All query structural validation, cursor checks, `__name__`-trailing aggregation rejections, vector clause validation, Security Rules evaluation, and App Check enforcement remain identical to the main Firestore port.
  - Only the final missing-index refusal, `fs_report_missing()` ledger recording, and `rejected_missing_indexes` counter increment are bypassed.
- **Phase 2** will add an independent, session-and-epoch-scoped low-privilege assertion token header/metadata on the main port for environments where `FIRESTORE_EMULATOR_HOST` overrides `settings.host` (such as Node Admin SDK under `fireemu exec`), while keeping the Functions worker port and `productionExact = true` strictly closed.

## 2. Phase 1 requirements and invariants

### 2.1 Listener and transport scope
1. **Loopback-only binding**: Even when `daemon.allowNonLoopbackHosts = true`, the assertion listener binds strictly to `127.0.0.1:0` (ephemeral loopback port).
2. **Lifecycle and opt-in**:
   - In `TestWorld` (`createTestWorld()`), the assertion port is enabled by default under `strict` (unless `productionExact = true` without explicit opt-in, or explicitly disabled).
   - Under `productionExact = true`, `firestore.assertionPort` defaults to `false`; explicit `firestore.assertionPort = true` takes precedence (matching existing `productionExact` override rules).
   - In CLI / `fireemu.toml`, `firestore.assertionPort` (boolean, default `false` for standalone `fireemu up` / `fireemu exec`, or `true` when explicitly configured / requested via CLI flag) controls whether the listener opens. When opened, its address is reported in daemon metadata/capabilities/ready payload without injecting it into `FIRESTORE_EMULATOR_HOST` or child process default environments.
   - Cloned worlds/sessions receive their own independent assertion listener (or reject cross-session reuse) and never leak parent assertion ports.
   - On `world.reset({ mode: 'restart' })`, parent worlds expose the new generation's assertion address via dynamic getters; clones preserve their existing port-rebinding contract.

### 2.2 Strict read-only allowlist (Must not use a write denylist)
On any connection tagged `assertion_firestore`:
- **Allowed gRPC methods** (unary / server-streaming read-only queries without transactions):
  - `google.firestore.v1.Firestore/GetDocument`
  - `google.firestore.v1.Firestore/BatchGetDocuments`
  - `google.firestore.v1.Firestore/ListDocuments`
  - `google.firestore.v1.Firestore/ListCollectionIds`
  - `google.firestore.v1.Firestore/RunQuery`
  - `google.firestore.v1.Firestore/RunAggregationQuery`
- **Allowed REST routes** (read-only document/query endpoints matching the above):
  - `GET /v1/projects/{p}/databases/{db}/documents/...`
  - `POST /v1/projects/{p}/databases/{db}/documents:batchGet`
  - `POST /v1/projects/{p}/databases/{db}/documents...:runQuery`
  - `POST /v1/projects/{p}/databases/{db}/documents...:runAggregationQuery`
  - `POST /v1/projects/{p}/databases/{db}/documents...:listCollectionIds`
- **Explicitly rejected on the assertion port**:
  - All write/mutation/admin RPCs (`CreateDocument`, `UpdateDocument`, `DeleteDocument`, `Commit`, `BatchWrite`, `Write`, `BeginTransaction`, `Rollback`, `PartitionQuery`, all Firestore Admin API routes, Emulator clear/rules routes).
  - **Transactional reads**: Any `GetDocument`, `BatchGetDocuments`, `ListDocuments`, `RunQuery`, or `RunAggregationQuery` that specifies `transaction` or `newTransaction` is rejected with `FAILED_PRECONDITION` / `INVALID_ARGUMENT` (consistent explicit error stating assertion port is read-only and non-transactional).
  - **`Explain` queries**: Any `RunQuery` or `RunAggregationQuery` with `explain_options` (`explain != FS_EXPLAIN_NONE`) is rejected in Phase 1.
  - **WebChannel / `Listen`**: Rejected in Phase 1 with a clear unsupported/read-only error (deferred to Phase 2 with SID-bound connection verification).
  - **Functions worker isolation**: The Functions worker port (`worker_firestore`) never enables assertion bypass, and the Functions runner never receives the assertion port.

### 2.3 Exact bypass point in `fs_index_gate`
In `engine/native/services/femu_fs_query.inc`:
1. Run `validate_structured_query`, strict cursor check (`femu_fs_aggregate_cursor_fits`), aggregation normalization and `fs_key_index_message` (`__name__`-trailing fields), and `validate_find_nearest_clause` **unconditionally** — identical to the main port.
2. When `assertion_bypass` is active:
   - If `explain != FS_EXPLAIN_NONE`, refuse explicitly.
   - Skip `fs_report_missing()`, skip `svc->rejected_missing_indexes++`, and skip the missing-index `FAILED_PRECONDITION` refusal (return `FEMU_SVC_OK` with `p->kind = FEMU_FS_PLAN_ASSUMED` or equivalent non-refusing plan).
   - Never mutate `svc->missing_reports` or `svc->rejected_missing_indexes`.
3. Request-scoped state must be saved/restored around every dispatch (matching `worker_firestore` save/restore in `femu_server.c`) so connection/request flags never leak across pooled/pipelined/HTTP2 requests.

### 2.4 Security Rules and App Check
Security Rules and App Check evaluation remain **unchanged** on the assertion port. Index enforcement is orthogonal to authorization:
- An unauthenticated or user-token request on the assertion port is still evaluated against Security Rules and App Check.
- An Admin/owner-authenticated request (`Authorization: Bearer owner`) bypasses Security Rules as usual, and on the assertion port also bypasses missing composite index refusal.

### 2.5 `fireemu/testing` (`TestWorld`) API and Node env conflict guard
- Expose assertion connection details **only** under `world.firestore`:
  - `world.firestore.assertAddress`: `{ host: string, port: number } | null`
  - `world.firestore.assertHost`: `string | null` (e.g. `"127.0.0.1:54322"`)
  - `world.firestore.assertSettings()`: returns `{ host, ssl: false }` (or throws an explicit error if the assertion port is disabled, OR if `process.env.FIRESTORE_EMULATOR_HOST` is currently set to a different host — preventing silent misconnection in `@google-cloud/firestore` where `FIRESTORE_EMULATOR_HOST` overrides `settings.host`).
- **Exposure boundary**: `world.endpoints`, `world.environment`, `world.injectEnv()`, `world.run()`, and `world.wireBrowser()` MUST NOT include the assertion port.

### 2.6 Diagnostic `stderr` message
Keep the gRPC/REST `FAILED_PRECONDITION` response body 100% identical to production Firestore.
Update the one-time `stderr` hint in `femu_fs_query.inc`:
- When assertion port is enabled: mention both adding the index to `firestore.indexes.json` (`--write-missing-indexes`) for app queries and using the assertion port (`world.firestore.assertAddress`) for test-only assertion queries.
- When assertion port is disabled: keep the existing concise hint (optionally noting `firestore.assertionPort` for test-only assertions).

## 3. Formal verification and testing gates (Phase 1)

1. **C-with-PAL**:
   - Extract pure C decision logic into a PAL-annotated header (e.g., `engine/native/services/femu_fs_assertion_gate.h`):
     - Read-only RPC allowlist & transaction/explain rejection decision.
     - Assertion bypass policy decision (combining `assertion_connection`, `worker_connection`, `explain`, `strict`, `refuse`, and ledger-skip outcome).
   - Prove with zero assumes via `engine/scripts/prove-kernel.sh` and register in `engine/scripts/verify-pal.sh`.
   - Verify `python3 -B engine/scripts/test-verify-pal.py` and `python3 -B engine/scripts/check-proved-c.py` (`0 legacy`).
2. **TLA+ (TLC)**:
   - Add a TLA+ model (e.g., `FsAssertionIsolation`) modeling concurrent main-port queries, assertion-port queries, Functions worker queries, and `missingIndexes` ledger updates, verifying:
     - Positive `.cfg`: main-port and worker queries always refuse missing indexes and record to ledger; assertion-port queries never pollute the ledger and never leak bypass state to concurrent/subsequent main or worker requests; assertion-port writes/transactions are always refused.
     - Negative `.cfg`: deliberately broken variant storing bypass state in shared service state (or leaking across HTTP/2 dispatch) violates isolation and is caught by TLC.
   - Register in `engine/scripts/verify-tla.sh`.
3. **PICT**:
   - Add combinatorial model (`engine/verification/pict/`) covering profile (`strict`, `emulator`), `productionExact`, `firestore.assertionPort`, port kind (`main`, `assertion`, `worker`), RPC kind (`RunQuery`, `RunAggregationQuery`, `GetDocument`, `Commit`, `RunQuery+newTransaction`, `RunQuery+explain`, `Listen`), and auth (`user`, `owner`), with `.seed.tsv` for critical paths.
4. **Targeted Mutation Testing (TMT)**:
   - Run `tmtc` (`engine/scripts/run-mutation.sh`) on changed C files and `targeted-mutation` on changed JS/TS files; kill all real gaps.
5. **ASan + UBSan & Suite Tests**:
   - Full C suite tests (`make -C engine test` & `make -C engine test-asan`) and `npm` testing suite (`testing-config.test.mjs`, `TestWorld` tests).
