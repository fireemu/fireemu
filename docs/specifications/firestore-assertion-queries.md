# Firestore Assertion Queries Specification

- Status: implemented through Phase 2
- Specification date: 2026-12-28
- Target: `fireemu`
- Phased delivery:
  - **Phase 1**: Loopback-only, read-only Firestore assertion port, `TestWorld` (`fireemu/testing`) exposure with `FIRESTORE_EMULATOR_HOST` conflict guard, `fireemu.toml` / CLI opt-in, improved `stderr` diagnostic guidance, and full formal verification (PAL, TLA+, PICT, TMT, ASan/UBSan).
  - **Phase 2**: Per-request assertion-scoped low-privilege token header/gRPC metadata on the main Firestore port (strictly separated from `controlToken`, rejected on the Functions worker port, refused under `productionExact = true`) for `fireemu exec` Node Admin / Go / Python single-client workflows, plus WebChannel `Listen` support bound to connection kind/SID and multi-language SDK helpers (Go, Python, Swift).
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
- **Phase 2** adds an independent, session-and-epoch-scoped low-privilege assertion token header/metadata on the main port for environments where `FIRESTORE_EMULATOR_HOST` overrides `settings.host` (such as Node Admin SDK under `fireemu exec`), while keeping the Functions worker port and `productionExact = true` strictly closed.

## 2. Shared requirements and invariants

### 2.1 Listener and transport scope
1. **Loopback-only binding**: Even when `daemon.allowNonLoopbackHosts = true`, the assertion listener binds strictly to `127.0.0.1:0` (ephemeral loopback port).
2. **Lifecycle and opt-in**:
   - In `TestWorld` (`createTestWorld()`), the assertion port is enabled by default under `strict` (unless `productionExact = true` without explicit opt-in, or explicitly disabled).
   - Under `productionExact = true`, `firestore.assertionPort` defaults to `false`; explicit `firestore.assertionPort = true` takes precedence (matching existing `productionExact` override rules).
   - In CLI / `fireemu.toml`, `firestore.assertionPort` (boolean, default `false` for standalone `fireemu up` / `fireemu exec`, or `true` when explicitly configured / requested via CLI flag) controls whether the listener opens. When opened, its address is reported in daemon metadata/capabilities/ready payload without injecting it into `FIRESTORE_EMULATOR_HOST` or child process default environments.
   - Cloned worlds/sessions receive their own independent assertion listener (or reject cross-session reuse) and never leak parent assertion ports.
   - On `world.reset({ mode: 'restart' })`, parent worlds expose the new generation's assertion address via dynamic getters; clones preserve their existing port-rebinding contract.

### 2.2 Strict read-only allowlist (Must not use a write denylist)
The same allowlist applies to the dedicated listener and every request authenticated with the assertion token.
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
- **Allowed subscriptions**: gRPC `google.firestore.v1.Firestore/Listen` and HTTP/1 WebChannel `/google.firestore.v1.Firestore/Listen/channel`, including forward requests, backchannel polls and termination.
- **Explicitly rejected in assertion mode**:
  - All write/mutation/admin RPCs (`CreateDocument`, `UpdateDocument`, `DeleteDocument`, `Commit`, `BatchWrite`, `Write`, `BeginTransaction`, `Rollback`, `PartitionQuery`, all Firestore Admin API routes, Emulator clear/rules routes).
  - **Transactional reads**: Any `GetDocument`, `BatchGetDocuments`, `ListDocuments`, `RunQuery`, or `RunAggregationQuery` that specifies `transaction` or `newTransaction` is rejected with `FAILED_PRECONDITION` / `INVALID_ARGUMENT` (consistent explicit error stating assertion port is read-only and non-transactional).
  - **`Explain` queries**: Any `RunQuery` or `RunAggregationQuery` with `explain_options` (`explain != FS_EXPLAIN_NONE`) is rejected.
  - **Streaming writes**: Both gRPC `Write` and WebChannel `Write/channel` complete the empty SDK handshake without opening a writable stream. The next message (and on gRPC, an initial request that already contains writes) fails with `FAILED_PRECONDITION` so `@firebase/firestore` rejects `setDoc` and `deleteDoc` immediately instead of retrying indefinitely.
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
Security Rules and App Check evaluation remain **unchanged** in assertion mode. Index enforcement is orthogonal to authorization:
- An unauthenticated or user-token request on the assertion port is still evaluated against Security Rules and App Check.
- An Admin/owner-authenticated request (`Authorization: Bearer owner`) bypasses Security Rules as usual, and on the assertion port also bypasses missing composite index refusal.

### 2.5 `fireemu/testing` (`TestWorld`) API and Node env conflict guard
- Expose assertion connection details **only** under `world.firestore`:
  - `world.firestore.assertAddress`: `{ host: string, port: number } | null`
  - `world.firestore.assertHost`: `string | null` (e.g. `"127.0.0.1:54322"`)
  - `world.firestore.assertHeaders`: `Readonly<Record<string, string>> | null`, a frozen map containing only `x-fireemu-assertion-token` when available.
  - `world.firestore.assertSettings()`: returns `{ host, ssl: false }` (or throws an explicit error if the assertion port is disabled, OR if `process.env.FIRESTORE_EMULATOR_HOST` is currently set to a different host — preventing silent misconnection in `@google-cloud/firestore` where `FIRESTORE_EMULATOR_HOST` overrides `settings.host`).
- **Exposure boundary**: `world.endpoints`, `world.environment`, `world.injectEnv()`, `world.run()`, and `world.wireBrowser()` MUST NOT include the assertion address, token or header map.

### Standalone exec commands

Run `fireemu exec --firestore-assertion-port --firestore-assertion-env -- node test.mjs` to read assertion settings directly from the child environment without a ready file. The port flag opens the listener. The environment flag independently exports the available values from the current daemon.

- `FIREEMU_FIRESTORE_ASSERT_HOST` contains `firestoreAssertHost` (loopback host and port) when the assertion listener is enabled.
- `FIREEMU_FIRESTORE_ASSERT_TOKEN` contains the private `assertionToken` for reads on the regular port when available. Keep it out of logs. With `productionExact = true`, the token is absent even when the listener is enabled.

By default, exec removes both variables from the child environment. With opt-in, it still removes any variable whose value is unavailable, including stale inherited values. Functions workers receive neither variable. The flag is unavailable with `up`, `emulators:start` and `exec --attach`.

A snapshot’s `DocumentReference` stays bound to the read-only assertion client. For writes or deletes, recreate the reference with `db.doc(ref.path)` on a regular client using `FIRESTORE_EMULATOR_HOST` without assertion headers.

### 2.6 Diagnostic `stderr` message
Keep the gRPC/REST `FAILED_PRECONDITION` response body 100% identical to production Firestore.
Update the one-time `stderr` hint in `femu_fs_query.inc`:
- When assertion port is enabled: mention both adding the index to `firestore.indexes.json` (`--write-missing-indexes`) for app queries and using the assertion port (`world.firestore.assertAddress`) for test-only assertion queries.
- When assertion port is disabled: keep the existing concise hint (optionally noting `firestore.assertionPort` for test-only assertions).

In either case the hint mentions `world.firestore.assertHeaders` when the main port accepts tokens. It never prints the credential.

## 3. Token, stream and session lifetime

### 3.1 Credential and transport

Each daemon generation and clone generates an independent 32-byte random credential encoded as 64 lowercase hex digits. The private ready file and authenticated clone descriptor expose `assertionToken` only when Firestore is running and `productionExact` is false. Treat these descriptors as secrets. Capabilities may advertise the loopback assertion address but never the credential. The control token grants no assertion privileges and must never be sent to the Firestore endpoint.

`firestore.assertionPort` controls the separate listener only. The main data port accepts one `x-fireemu-assertion-token` HTTP header or gRPC metadata entry. A WebChannel request can also carry the header inside the decoded `$httpHeaders` query parameter or `headers` form field. All occurrences across these sources count together. An empty, malformed, repeated, stale or foreign credential fails with HTTP 401 or gRPC `UNAUTHENTICATED`. The server compares the credential bytes in constant time. A supplied credential is checked even on the dedicated listener. Functions workers and production-exact worlds reject it unconditionally. An explicitly enabled dedicated listener still works without a token in production-exact worlds.

The parent restarts with a new process and credential. Clone restart preserves the listener addresses and requests `rotateAssertionToken: true` on the authenticated baseline restore. The server prepares fresh randomness before committing the restore, advances the assertion generation and returns the new token. With `productionExact=true` and `assertionPort=true`, restart advances the generation without issuing a token. Ordinary state resets and checkpoint restores preserve the credential. Recreate clients and metadata after a restart.

### 3.2 Concurrent reads and subscriptions

HTTP/1 determines the mode afresh for each request. HTTP/2 records the decision and generation on the individual stream at HEADERS completion. A pending assertion read cannot complete under a new generation. A stream with no token on the main port always follows the ordinary index policy, even if another stream on that connection carries a token.

Each gRPC and WebChannel listener retains its own assertion flag for the initial target evaluation and all notifications. Every WebChannel SID is bound to its effective assertion mode, channel kind and origin. A token-based client must supply its credential on each main-port request, including polls and termination. A mode mismatch yields an unknown-session error and leaves the original session intact. An assertion SID alone grants no privileges. The full Web SDK can use `initializeFirestore(app, world.firestore.assertSettings())` with the dedicated listener for `getDocs()` and `onSnapshot()`.

### 3.3 SDK access

When `FIRESTORE_EMULATOR_HOST` points to this world's main Firestore endpoint, use a separate read-only Node client. Verify the destination before attaching a credential. An absent header map means assertion metadata is unavailable.

```js
const customHeaders = world.firestore.assertHeaders;
if (!customHeaders || process.env.FIRESTORE_EMULATOR_HOST !== world.environment.FIRESTORE_EMULATOR_HOST) {
  throw new Error('Expected this world’s main Firestore emulator');
}
const reads = new Firestore({ projectId: world.projectId, customHeaders });
try {
  await reads.collection('items').orderBy('a').orderBy('b').get();
} finally {
  await reads.terminate();
}
```

- Go worlds and clones provide `FirestoreAssertAddress() string` (empty when disabled) and `WithFirestoreAssertionBypass(ctx) (context.Context, error)`. The latter appends outgoing gRPC metadata, preserves unrelated values and rejects an existing assertion header or an unavailable token.
- Python provides `assert_address` (an endpoint), `assert_headers` (a dictionary) and `assertion_metadata` (a tuple of key/value pairs). Unavailable values are `None`.
- Swift worlds and clones expose optional `assertAddress`, `assertHost` and `assertHeaders`. SDKs that cannot set request metadata can use the dedicated address.

## 4. Formal verification and testing gates

1. **C-with-PAL**:
   - Extract pure C decision logic into a PAL-annotated header (e.g., `engine/native/services/femu_fs_assertion_gate.h`):
     - Read-only RPC allowlist & transaction/explain rejection decision.
     - Credential cardinality, worker and production-exact guards, authenticated clone rotation, read routing, SID matching and listener isolation.
     - Assertion bypass policy decision (combining `assertion_connection`, `worker_connection`, `explain`, `strict`, `refuse`, and ledger-skip outcome).
   - Prove with zero assumes via `engine/scripts/prove-kernel.sh` and register in `engine/scripts/verify-pal.sh`.
   - Verify `python3 -B engine/scripts/test-verify-pal.py` and `python3 -B engine/scripts/check-proved-c.py` (`0 legacy`).
2. **TLA+ (TLC)**:
   - Add a TLA+ model (e.g., `FsAssertionIsolation`) modeling concurrent main-port queries, assertion-port queries, Functions worker queries, and `missingIndexes` ledger updates, verifying:
     - Positive `.cfg`: main-port and worker queries always refuse missing indexes and record to ledger; assertion-port queries never pollute the ledger and never leak bypass state to concurrent/subsequent main or worker requests; assertion-port writes/transactions are always refused.
     - Negative `.cfg`: deliberately broken variant storing bypass state in shared service state (or leaking across HTTP/2 dispatch) violates isolation and is caught by TLC.
   - `FsAssertionStreams` models concurrent streams, generations, clone credentials, SID reuse and write notifications. Its seven negative configurations break stream isolation, SID binding, notification scope, clone isolation, token expiry, dedicated-port expiry or queued response cancellation. Both models are registered in `engine/scripts/verify-tla.sh`.
3. **PICT**:
   - Add combinatorial model (`engine/verification/pict/`) covering profile (`strict`, `emulator`), `productionExact`, `firestore.assertionPort`, port kind (`main`, `assertion`, `worker`), RPC kind (`RunQuery`, `RunAggregationQuery`, `GetDocument`, `Commit`, `RunQuery+newTransaction`, `RunQuery+explain`, `Listen`), WebChannel Listen and Write, token state, SID mode and auth (`user`, `owner`), with `.seed.tsv` for critical paths.
4. **Targeted Mutation Testing (TMT)**:
   - Run `tmtc` (`engine/scripts/run-mutation.sh`) on changed C files and `targeted-mutation` on changed JS/TS files; kill all real gaps.
5. **ASan + UBSan & Suite Tests**:
   - Full C suite tests (`make -C engine test` & `make -C engine test-asan`) and `npm` testing suite (`testing-config.test.mjs`, `TestWorld` tests).
