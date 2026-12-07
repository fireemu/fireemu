# fireemu-fstar

High-performance **F\*, Pulse, and C with PAL** edition of [Fireemu](https://github.com/fireemu/fireemu), built around zero-copy protocol codecs, bump/snapshot arenas, memcomparable Firestore index keys, and a layered formal verification stack modeled after `pulsec` (with explicit trust boundaries in [VERIFICATION.md](VERIFICATION.md)).

## Why F\*, Pulse & C with PAL?

A Firebase emulator operates under a **closed-world specification**: RPC endpoints, Protobuf wire tags, canonical value ordering, path limits, and Security Rules semantics are fixed in advance. Instead of routing every request through general-purpose heap-allocating layers (`hyper` -> `tonic` -> `prost` -> recursive `Value` AST -> `BTreeMap` -> `prost`), `fireemu-fstar` exploits the fixed specification directly:

- **Per-request bump arenas & cursor-rewind checkpoints (`femu_arena`)**: Zero per-object `free` overhead during request execution, rewinding allocation cursors across retained chunks without `free()` syscalls (`O(chunks + checkpoint_slots)` scan of the chunk list and checkpoint table; note that arena checkpoints rewind allocation cursors rather than copy-on-write contents of pre-checkpoint bytes — persistent document state snapshots belong to Milestone 2's CoW tree). State transitions (`checkpoint`, `restore`, `rebaseline`, `resetState`) are model-checked in TLA+/TLC.
- **Unpatched F\*/Pulse Proto3 wire scanner (`FemuPbWire`)**: Proved memory-safe, terminating, overflow-free, and functionally equivalent to its pure specification for Proto3 non-group wire types (`{0, 1, 2, 5}`; deprecated Protobuf2 `group` wire types `3`/`4` are intentionally rejected), then extracted to dependency-free C11 via KaRaMeL.
- **Order-isomorphic Memcomparable Keys (`femu_order_key`)**: Encodes all 12 Firestore `Value` types — including unified 80-bit cross-numeric `int64_t` / `double` keys (`-0.0 == +0.0 == 0`, `±2^53 ± 1`, `INT64_MIN == -2^63`, `INT64_MAX < 2^63`), `'/'`-segmented References (`"a/b" < "a!"`), dimension-first Vectors, and UTF-8 Maps — into flat byte slices ordered by `memcmp`. The byte-format specification across all 12 recursive `Value` variants (parameterized over pre-normalized fixed-width scalar byte tuples) is proved order-isomorphic in F\* (`FemuOrderSpec.fst`), the 80-bit `Number` encoding is proved across all $2^{128}$ pairs in Z3 (`QF_BV`), low-level IEEE-754 bit-order / big-endian / bounds helpers are proved in C with PAL, and the composite C encoder/decoder is cross-checked against Rust `fireemu`.
- **Z3-verified SIMD 16-byte lane scanners (`femu_simd_scan.h`, `femu_utf8`, `femu_json`)**: Little-endian ARM64 NEON and x86-64 SSE2 16-byte lane scanners (with automatic portable scalar fallback on other targets, including big-endian AArch64) proved bit-exact (`QF_BV`) against scalar specs for ASCII fast paths in RFC 3629 UTF-8 validation, UTF-16 code-unit counting, zero-byte escaping, `'/'`-segmented Reference key encoding, and JSON string delimiter/escape scanning.
- **Persistent Copy-on-Write B+Tree Store (`femu_cow_btree`)**: Refcounted path-copying B+Tree over arbitrary memcomparable slices with 8-byte zero-padded big-endian prefix acceleration (`femu_btree_key_prefix_be64`, proved order-sound in `FemuBTreeSpec.fst` and Z3), in-place updates when `refcount == 1`, OOM-atomic bottom-up CoW path-copying when shared, worst-case $O(1)$ new-slot `checkpoint` (for fixed snapshot-table & key-fanout constants), and $O(1)$ root-pointer `restore` / `rebaseline` / `reset_state` / `delete_checkpoint` plus $O(U)$ synchronous reclamation of any $U$ uniquely-owned nodes whose refcount reaches `0` (`CowSnapshotStore.tla`, `405,944` distinct states).
- **Zero-Copy SIMD Tape JSON & Self-Contained Verified Crypto (`femu_json`, `femu_crypto`)**: Unescaped JSON strings slice directly into the input buffer without copying; `\uXXXX` + UTF-16 surrogate pairs are decoded via unpatched Pulse-extracted `FemuJsonEscape`; number parsing/formatting is `LC_NUMERIC`-independent on Apple/POSIX platforms; constant-time MAC comparison (`ct_memeq`) and RFC 4648 / RFC 7515 Base64/Base64url sextet codecs are extracted unpatched from `FemuCrypto.fst`, paired with a PAL memory-safe 64-round `SHA-256` block compressor, `HMAC-SHA256`, ARMv8 hardware `CRC32C` (`__crc32cd` modeled bit-exact in Z3), and `alg`/`crit`-hardened `HS256`/`"none"` JWT verification.
- **Non-Blocking Reactor, Exact 128-bit Virtual Clock, & Multiplexed `h2c` / gRPC / HTTP/1.1 Wire (`femu-io`, `femu-wire`)**: Single-threaded `kqueue`/`epoll`/`poll` reactor with atomic `0600` `fsync` + `link()` `ready.json` publication (`readiness.rs` publication parity; `withdraw` checks `(st_dev, st_ino)` + exact byte parity before POSIX `unlink` and assumes a caller-owned parent directory because `lstat`+`unlink` is non-atomic across hostile concurrent directory writers), `--owner-stdin` EOF & `SIGTERM`/`SIGINT` lifecycle supervision, exact 128-bit nanosecond `LogicalInstant` + RFC 3339 codec (`0000..=9999`), `VirtualClock` (`INV-TIME-001` monotonicity, `PeakDrift` wall-clock step-back clamping, `SnapshotHook` session-time capture/restore), `(deadline, seq)` deterministic FIFO min-heap timers, HTTP/1.x DNS-rebinding `Host` guard (`host_guard.rs` parity, with prior-knowledge `h2c` exempt just like reference `fireemu`), zero-copy HTTP/1.1 + REST `:customMethod` / `%2F`-safe path decoder, connection-persistent RFC 7541 HPACK dynamic/static/Huffman header decoder, multi-stream `h2c` transport, and unpatched Pulse-extracted HTTP/2 9-byte frame, gRPC 5-byte frame (`11 MiB` normalized `INVALID_ARGUMENT`), HPACK prefix-integer, and `grpc-message` percent-encoding kernels (`FemuWireSpec`).
- **Non-Backtracking Thompson/PikeVM Regex, Kleene 4-Valued CEL Bytecode VM, & Unified CoW Services (`femu-re2`, `femu-cel`, `femu-services`)**: Non-backtracking Ken Thompson / PikeVM sparse-set NFA regular expression engine (`FemuRe2Spec` unpatched Pulse sparse-set deduplication + PAL 256-bit ASCII class bitsets & compiler bounds, zero execution recursion, rejecting backreferences and lookarounds at compile time just like RE2, with guaranteed $O(|S| \cdot |N|)$ linear-time `is_full_match` for `string.matches()` and anchored-offset non-backtracking PikeVM scans for `replace_all` / `split`); Firebase Security Rules (`rules_version = '1' | '2'`, `service cloud.firestore` & `service firebase.storage`) compiler, Tarjan cycle-free static linter (`firebase-rules-2026-08-25` catalog limits), and flat non-recursive bytecode VM (`FemuCelSpec` unpatched Pulse 4-valued Kleene `{False, True, SoftErr, HardErr}` algebra, commutative soft-error-absorbing `||`/`&&`, strict `?:`, `1,000` expression budget, lazy-memoized `let` bindings, exact `int64_t`/`double` comparison via 80-bit memcomparable keys, UTF-16 `size()`/slicing, `list.toSet()`, `map.diff().affectedKeys()`, cross-numerically sound `PartialMap` `list` query authorization, and cached `get`/`exists`/`getAfter`/`firestore.get`); and end-to-end **Firestore** (all 12 `Value` variants stored in lossless `"FPB1"` binary Protobuf leaves, `Precondition` `exists`/`updateTime`, `DocumentMask`, single-document CRUD over both REST v1 and unary `h2c` gRPC `GetDocument`/`CreateDocument`/`UpdateDocument`/`DeleteDocument`, plus atomic CoW-staged `:commit` with `REQUEST_TIME` & saturating `increment`, `:batchGet`, and `:runQuery` `StructuredQuery` over REST v1), **Auth** (Identity Toolkit REST with per-session CSPRNG HS256 JWT signing & ownership/admin guards integrated with `request.auth`), and **Storage** (`/v0/b/{bucket}/o` with `%2F` object names, `resource` metadata & `request.resource` rules, cross-service `firestore.get()`, CSPRNG UUIDv4 `downloadTokens`, and privileged Admin GCS `/b/{bucket}/o` with hardware `CRC32C`), all unified under `TestWorld` $O(1)$ CoW B+Tree snapshots (`checkpoint`, `:restore`, `/reset`).

## Reference Benchmarks vs. Rust `fireemu` (Milestones 1–4)

Reference measurements on Apple Silicon (`darwin-arm64`, `-O3` vs. Rust `--release` with LTO on identical inputs and CLI flags):

### 1. Daemon Cold Startup, Binary Size, & Live Loopback `TestWorld` RPCs

Measured end-to-end with `up --only firestore --firestore-port 0 --http-port 0 --ready-file <path> --owner-stdin --log-verbosity quiet` (both runtimes perform atomic `0600` temp creation + `fsync()` + `link()` before reporting readiness):

| Metric | `fireemu-fstar` (`femu_cli`) | Rust `fireemu` | Improvement |
| --- | ---: | ---: | ---: |
| Release binary size | **230 KB** (`230,184` B) | 39.53 MB (`39,528,688` B) | **171.7x smaller** |
| Cold startup (`spawn` → `fsync` + atomic `ready.json`) | **2.48 ms** | 7.86 ms | **3.18x faster** |
| Cold startup + live TCP `GET /health/ready` (`200 OK`) | **2.84 ms** | 8.32 ms | **2.93x faster** |
| Full supervised lifecycle (`spawn` → `ready` → `/health/ready` → stdin EOF exit) | **4.25 ms** | 9.84 ms | **2.31x faster** |
| Live loopback TCP `TestWorld` 3-RPC cycle (`snapshots` + `clock:advance` + `:restore`, Bearer auth) | **60.13 µs** | 114.51 µs | **1.90x faster** |

### 2. Core Subsystem Microbenchmarks (500,000 iterations)

| Workload | `fireemu-fstar` (ns/op) | Rust `fireemu` (ns/op) | Speedup |
| --- | ---: | ---: | ---: |
| Pathological regex `^(a+)+b$` on 18 `'a'`s + `'!'` (`femu_re2` PikeVM NFA vs. backtracking budget) | **637.80** | 3,884,583.65 | **6,090.6x** |
| 1,000-doc `TestWorld` snapshot + 4 mutations + restore (`femu_cow_btree` vs. `BTreeMap::clone`) | **916.14** | 26,810.33 | **29.26x** |
| CEL Security Rules evaluation (`auth.uid` + `map.diff()` + `function` + `matches`, flat VM vs. AST walk) | **1,077.93** | 10,517.49 | **9.76x** |
| RFC 3339 parse + canonical & Protobuf-shortest UTC format (`femu_clock` vs. `LogicalInstant`) | **48.51** | 297.39 | **6.13x** |
| Pre-encoded index key `memcmp` vs. `Value::canonical_cmp` AST walk | **3.02** | 14.58 | **4.83x** |
| UTF-8 + Firestore `DocumentPath` parse & storage-size charge | **148.64** | 301.83 | **2.03x** |
| Composite `Value` pair Protobuf decode + canonical order comparison | **1,197.22** | 2,264.55 | **1.89x** |
| Auth ID-token JSON parse + `"sub"` lookup (`femu_json` zero-copy vs. `fireemu_core_types::json`) | **354.73** | 518.21 | **1.46x** |
| Typical email regex `is_full_match` (`^[a-zA-Z0-9._%+-]+@...`) | **1,437.22** | 1,457.71 | **1.01x** |
| 64-doc Firestore `StructuredQuery` (`where` + `orderBy DESC` + `limit 10`, `"FPB1"` CoW leaf decode vs. in-RAM `Arc<Document>`) | 14,268.40 | 8,660.33 | 0.61x (see note) |
| 1 KiB Storage `CRC32C` + portable PAL-verified `SHA-256` + `Base64url` | 5,076.17 | 2,747.00 | 0.54x (see note) |

*(Notes: (1) `femu_services` stores self-contained `"FPB2"` binary Protobuf leaves inside `femu_cow_btree` so `TestWorld` `checkpoint`/`:restore` across Firestore + Auth + Storage uses $O(1)$ root-pointer swaps plus $O(U)$ reclamation of any uniquely-owned post-snapshot nodes without per-field `Arc` object graphs, trading ~5.6 µs on a 64-row full-collection scan for 29x faster snapshots; (2) `femu_sha256_compress_block` intentionally executes the single portable PAL-verified C11 64-round loop rather than unverified inline asm.)*

Differential testing (`make diff-test`) cross-checks **36,481** all-pairs Protobuf `Value` decode + ordering combinations, **18** malformed/overwritten/control-character/depth wire edge cases, **536** UTF-8 / `DocumentId` / `FieldName` / `DocumentPath` cases, **331** JSON parse / surrogate / number cases, **410** `SHA-256` / `CRC32C` / `Base64` / `Base64url` / `HMAC-SHA256` cases, **447** RFC 3339 + stateful `VirtualClock` (`INV-TIME-001` & `PeakDrift`) operations, **52** wire cases (`HostGuard` against `fireemu_core_session::host_guard::admits`, plus REST `:customMethod`/`%2F` and `grpc-message` against reference oracle functions in `tools/diff-oracle`), **35** RE2 Thompson/PikeVM regex compile / `is_full_match` / `replace_all` cases against `fireemu_core_rules::regex`, and **19** CEL Security Rules static-lint + Kleene 4-valued / UTF-16 / `map.diff()` / namespace evaluation cases against `fireemu_core_rules`, plus **3,000** stateful CoW B+Tree mutations / snapshots / bidirectional range scans against a Rust `BTreeMap` reference oracle, with **0 divergences**.

## Layered Formal Verification

See [VERIFICATION.md](VERIFICATION.md) and [AGENTS.override.md](AGENTS.override.md) for the full verification matrix and explicit TCB boundaries:

1. **F\* & Pulse + KaRaMeL (`proof/fstar/`)**: Pure order-isomorphism, B+Tree prefix/map, and Proleptic Gregorian / `VirtualClock` / FIFO timer lemmas (`FemuOrderSpec.fst`, `FemuBTreeSpec.fst`, `FemuClockSpec.fst`) and 6 unpatched extracted C11 bundles (`FemuPbWire`, `FemuJsonEscape`, `FemuCrypto`, `FemuWireSpec`, `FemuRe2Spec`, `FemuCelSpec`).
2. **C with PAL (`native/`, `--portable -DC2PULSE`)**: 48 production C11 kernels verified with separation logic and zero assumes.
3. **CBMC (`verification/cbmc/`)**: 14 bounded model-checking proof entry points across 7 files (`verify_arena.c`, `verify_utf8_path.c`, `verify_order_key.c`, `verify_cow_btree.c`, `verify_json_crypto.c`, `verify_clock_wire.c`, `verify_re2_cel.c`) with `--malloc-may-fail`.
4. **Z3 SMT-LIB2 (`verification/smt/`, `QF_BV`)**: Exhaustive equivalence & roundtrip proofs across SIMD 16-byte lane scanners, the 80-bit Firestore Number key, B+Tree 8-byte prefixes, Base64 quanta, SHA-256 boolean algebra, ARMv8 `CRC32CX`, 128-bit `LogicalInstant` signed arithmetic, 9-byte HTTP/2 frame roundtrips, 256-bit RE2 ASCII class & `(?i)` bitsets, Thompson NFA state-set step idempotence, Kleene 4-valued De Morgan/commutativity/associativity/HardErr laws, and 64-bit CEL signed division/modulo/negation (`INT64_MIN / -1`) overflow guards (`24/24 unsat`).
5. **TLA+ / TLC (`verification/tla/`)**: Bounded exhaustive state-invariant model checking of `ArenaCheckpointWorld` (`80,029` states), `CowSnapshotStore` (`405,944` states), `VirtualClockTimers` (`28,303` states), `H2StreamMux` (`82,740` states), and `CelRulesLifecycle` (`10,080` states).
6. **PICT, Differential Oracle & Targeted Mutation Testing**: 536 PICT combinatorial rows across 11 models (`pict-check` verified), Rust `fireemu` differential oracle, `targeted-mutation-fstar`, and `targeted-mutation-c` (`tmtc`).

## Repository Layout

- `native/runtime/` — `pal.h`, minimal KaRaMeL runtime (`femu_krml_runtime.h`), and SIMD scanners (`femu_simd_scan.h`).
- `native/base/` — Bump/checkpoint arena (`femu_arena.{h,c}`) and UTF-8 / Firestore path primitives (`femu_slice.h`, `femu_utf8.c`).
- `native/codec/` — Pulse-extracted wire scanner (`generated/FemuPbWire.{c,h}`), Firestore `Value` Protobuf decoder, and memcomparable key encoder (`femu_order_key.{h,c}`).
- `native/store/` — Persistent refcounted Copy-on-Write B+Tree store and session snapshot manager (`femu_cow_btree.{h,c}`).
- `native/json/` — Pulse-extracted escape/surrogate kernel (`generated/FemuJsonEscape.{c,h}`) and zero-copy SIMD tape JSON codec (`femu_json.{h,c}`).
- `native/crypto/` — Pulse-extracted constant-time & Base64 sextet kernels (`generated/FemuCrypto.{c,h}`), PAL memory-safe `SHA-256` block compression, plus composite `SHA-256`, `HMAC-SHA256`, `CRC32C`, Base64/Base64url, and JWT (`femu_crypto.{h,c}`).
- `native/io/` — 128-bit `LogicalInstant`, RFC 3339, `VirtualClock`, FIFO virtual timer heap (`femu_clock.{h,c}`), non-blocking `kqueue`/`epoll`/`poll` reactor & atomic `ready.json` publisher (`femu_event_loop.{h,c}`), and live loopback `TestWorld` Control + multiplexed Firestore server (`femu_server.{h,c}`).
- `native/wire/` — Pulse-extracted HTTP/2 9-byte, gRPC 5-byte, HPACK prefix-int, & `grpc-message` kernels (`generated/FemuWireSpec.{c,h}`), plus DNS-rebinding `Host` guard, HTTP/1.1 parser/formatter, REST `:customMethod`/`%2F` path decoder, HPACK static/dynamic/Huffman codec, and unary gRPC framing (`femu_wire.{h,c}`).
- `native/re2/` — Pulse-extracted Thompson/PikeVM sparse-set deduplication & ASCII class helpers (`generated/FemuRe2Spec.{c,h}`) and non-backtracking regex compiler & executor (`femu_re2.{h,c}`, $O(|S| \cdot |N|)$ linear-time `is_full_match` + anchored-offset PikeVM `replace_all`/`split`).
- `native/cel/` — Pulse-extracted 4-valued Kleene algebra, method-mask, & UTF-16 slice kernels (`generated/FemuCelSpec.{c,h}`), Firebase Security Rules parser, Tarjan cycle-free static linter, and flat non-recursive bytecode VM (`femu_cel.{h,c}`).
- `native/services/` — CoW B+Tree-backed Firestore (REST v1 CRUD + `:commit` + `:batchGet` + `:runQuery` `StructuredQuery`, plus unary `h2c` gRPC `GetDocument`/`CreateDocument`/`UpdateDocument`/`DeleteDocument`), Auth (Identity Toolkit + per-session CSPRNG HS256 JWT), and Storage (`/v0/b/{bucket}/o` + privileged GCS `/b/{bucket}/o` + cross-service `firestore.get()`) services (`femu_services.{h,c}`).
- `proof/fstar/` — F\* specifications and Pulse implementations (`FemuOrderSpec.fst`, `FemuPbWire.fst`, `FemuBTreeSpec.fst`, `FemuJsonEscape.fst`, `FemuCrypto.fst`, `FemuClockSpec.fst`, `FemuWireSpec.fst`, `FemuRe2Spec.fst`, `FemuCelSpec.fst`).
- `verification/` — `cbmc/`, `smt/`, `tla/`, and `pict/` models and harnesses.
- `test/` — Unit, live loopback E2E, and PICT table-driven test suites (`test_main.c`).
- `tools/` — CLI daemon & benchmark runner (`femu_cli.c`) and Rust `fireemu` differential oracle (`diff-oracle/`).

## Quick Start

```sh
make build           # Build test suite and CLI daemon (`femu_cli`)
make test            # Run unit, live loopback E2E, + 536 PICT combinatorial test cases
make verify-all      # Run PICT, TLA+, Z3 SMT, F*/Pulse+KaRaMeL, C-with-PAL, CBMC, unit tests, and Rust diff-test
make verify-mutation # Run targeted-mutation-fstar and targeted-mutation-c
make bench           # Run head-to-head benchmarks against Rust fireemu
```

## Roadmap

1. **Milestone 1 (Complete)**: Verification harness, `femu-base` (`femu_arena`, `femu_slice`, `femu_utf8`, resource paths), and `femu-codec` (`FemuPbWire`, `femu_order_key`, Firestore `Value` wire decoder).
2. **Milestone 2 (Complete)**: Copy-on-Write persistent ordered B+Tree store (`femu_cow_btree`) + zero-copy SIMD tape JSON codec (`femu_json`) + self-contained verified `femu-crypto` (`ct_memeq`, `Base64`/`Base64url`, `SHA-256`, `HMAC-SHA256`, `CRC32C`, `HS256`/`"none"` JWT).
3. **Milestone 3 (Complete)**: Non-blocking event loop (`kqueue` / `epoll` / `poll`), atomic `ready.json` supervision, 128-bit `VirtualClock` & FIFO timers (`femu-io`) + multiplexed `h2c` / gRPC / HTTP/1.1 wire & `TestWorld` loopback server (`femu-wire`).
4. **Milestone 4 (Complete)**: Security Rules (CEL) bytecode compiler & bounded VM with F\*/Pulse + PAL verified Kleene/budget/arithmetic kernels (`femu-cel`) + non-backtracking Thompson/PikeVM NFA regex with F\*/Pulse + PAL verified sparse-set/bitset kernels (`femu-re2`) + end-to-end Firestore / Auth / Storage services (`femu-services`).

## License

[Apache-2.0](LICENSE)
