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

## Reference Benchmarks vs. Rust `fireemu` (Milestones 1 & 2)

Reference single-run measurements on Apple Silicon (`darwin-arm64`, `-O3` vs. Rust `--release` with LTO, 200,000–300,000 iterations on identical inputs):

| Workload | `fireemu-fstar` (ns/op) | Rust `fireemu` (ns/op) | Speedup |
| --- | ---: | ---: | ---: |
| 1,000-doc `TestWorld` snapshot + 4 mutations + restore (`femu_cow_btree` vs. `BTreeMap::clone`) | **950.55** | 27,780.41 | **29.23x** |
| Pre-encoded index key `memcmp` vs. `Value::canonical_cmp` AST walk | **3.02** | 15.13 | **5.01x** |
| UTF-8 + Firestore `DocumentPath` parse & storage-size charge | **134.10** | 314.11 | **2.34x** |
| Composite `Value` pair Protobuf decode + canonical order comparison | **1,180.12** | 2,298.82 | **1.95x** |
| Auth ID-token JSON parse + `"sub"` lookup (`femu_json` zero-copy vs. `fireemu_core_types::json`) | **357.50** | 522.79 | **1.46x** |
| 1 KiB Storage `CRC32C` + portable PAL-verified `SHA-256` + `Base64url` | 4,962.10 | 2,922.78 | 0.59x (see note) |

*(Note: `femu_sha256_compress_block` intentionally executes the single portable PAL-verified C11 64-round loop compiled with default `cc` rather than unverified inline asm; adding Z3-verified ARMv8 `SHA256H` intrinsics is an optional future optimization.)*

Differential testing (`make diff-test`) cross-checks **36,481** all-pairs Protobuf `Value` decode + ordering combinations, **18** malformed/overwritten/control-character/depth wire edge cases, **536** UTF-8 / `DocumentId` / `FieldName` / `DocumentPath` cases, **331** JSON parse / surrogate / number cases, and **410** `SHA-256` / `CRC32C` / `Base64` / `Base64url` / `HMAC-SHA256` cases against the Rust `fireemu` crates (`HMAC-SHA256` reference composed over `fireemu`'s `Sha256`), plus **3,000** stateful CoW B+Tree mutations / snapshots / bidirectional range scans against a Rust `BTreeMap` reference oracle, with **0 divergences**.

## Layered Formal Verification

See [VERIFICATION.md](VERIFICATION.md) and [AGENTS.override.md](AGENTS.override.md) for the full verification matrix and explicit TCB boundaries:

1. **F\* & Pulse + KaRaMeL (`proof/fstar/`)**: Pure order-isomorphism & B+Tree prefix/map lemmas (`FemuOrderSpec.fst`, `FemuBTreeSpec.fst`) and 3 unpatched extracted C11 bundles (`FemuPbWire`, `FemuJsonEscape`, `FemuCrypto`).
2. **C with PAL (`native/`, `--portable -DC2PULSE`)**: 26 production C11 kernels verified with separation logic and zero assumes.
3. **CBMC (`verification/cbmc/`)**: 9 bounded model-checking proof entry points across 5 files (`verify_arena.c`, `verify_utf8_path.c`, `verify_order_key.c`, `verify_cow_btree.c`, `verify_json_crypto.c`) with `--malloc-may-fail`.
4. **Z3 SMT-LIB2 (`verification/smt/`, `QF_BV`)**: Exhaustive equivalence & roundtrip proofs across SIMD 16-byte lane scanners, the 80-bit Firestore Number key, B+Tree 8-byte prefixes, Base64 quanta, SHA-256 boolean algebra, and ARMv8 `CRC32CX` (`15/15 unsat`).
5. **TLA+ / TLC (`verification/tla/`)**: Bounded exhaustive model checking of `ArenaCheckpointWorld` (`80,029` distinct states) and `CowSnapshotStore` (`405,944` distinct states across transitions including `commit_version` capture/restore, verifying `TypeOK`, `RefcountsExact`, & `SnapshotsImmutableAcrossMutations`).
6. **PICT, Differential Oracle & Targeted Mutation Testing**: 335 PICT combinatorial rows across 6 models (`pict-check` verified), Rust `fireemu` differential oracle, `targeted-mutation-fstar`, and `targeted-mutation-c` (`tmtc`).

## Repository Layout

- `native/runtime/` — `pal.h`, minimal KaRaMeL runtime (`femu_krml_runtime.h`), and SIMD scanners (`femu_simd_scan.h`).
- `native/base/` — Bump/checkpoint arena (`femu_arena.{h,c}`) and UTF-8 / Firestore path primitives (`femu_slice.h`, `femu_utf8.c`).
- `native/codec/` — Pulse-extracted wire scanner (`generated/FemuPbWire.{c,h}`), Firestore `Value` Protobuf decoder, and memcomparable key encoder (`femu_order_key.{h,c}`).
- `native/store/` — Persistent refcounted Copy-on-Write B+Tree store and session snapshot manager (`femu_cow_btree.{h,c}`).
- `native/json/` — Pulse-extracted escape/surrogate kernel (`generated/FemuJsonEscape.{c,h}`) and zero-copy SIMD tape JSON codec (`femu_json.{h,c}`).
- `native/crypto/` — Pulse-extracted constant-time & Base64 sextet kernels (`generated/FemuCrypto.{c,h}`), PAL memory-safe `SHA-256` block compression, plus composite `SHA-256`, `HMAC-SHA256`, `CRC32C`, Base64/Base64url, and JWT (`femu_crypto.{h,c}`).
- `proof/fstar/` — F\* specifications and Pulse implementations (`FemuOrderSpec.fst`, `FemuPbWire.fst`, `FemuBTreeSpec.fst`, `FemuJsonEscape.fst`, `FemuCrypto.fst`).
- `verification/` — `cbmc/`, `smt/`, `tla/`, and `pict/` models and harnesses.
- `test/` — Unit and PICT table-driven test suites (`test_main.c`).
- `tools/` — CLI runner (`femu_cli.c`) and Rust `fireemu` differential oracle (`diff-oracle/`).

## Quick Start

```sh
make build           # Build test suite and CLI
make test            # Run unit + 335 PICT combinatorial test cases
make verify-all      # Run PICT, TLA+, Z3 SMT, F*/Pulse+KaRaMeL, C-with-PAL, CBMC, unit tests, and Rust diff-test
make verify-mutation # Run targeted-mutation-fstar and targeted-mutation-c
make bench           # Run head-to-head benchmarks against Rust fireemu
```

## Roadmap

1. **Milestone 1 (Complete)**: Verification harness, `femu-base` (`femu_arena`, `femu_slice`, `femu_utf8`, resource paths), and `femu-codec` (`FemuPbWire`, `femu_order_key`, Firestore `Value` wire decoder).
2. **Milestone 2 (Complete)**: Copy-on-Write persistent ordered B+Tree store (`femu_cow_btree`) + zero-copy SIMD tape JSON codec (`femu_json`) + self-contained verified `femu-crypto` (`ct_memeq`, `Base64`/`Base64url`, `SHA-256`, `HMAC-SHA256`, `CRC32C`, `HS256`/`"none"` JWT).
3. **Milestone 3**: Non-blocking event loop (`kqueue` / `io_uring`) with native Virtual Clock + specialized local `h2c` / gRPC / HTTP/1.1 framing (`femu-io`, `femu-wire`).
4. **Milestone 4**: Verified Security Rules (CEL) bytecode compiler & bounded VM (`femu-cel`) + linear-time Thompson NFA regex (`femu-re2`) + end-to-end Firestore / Auth / Storage services.

## License

[Apache-2.0](LICENSE)
