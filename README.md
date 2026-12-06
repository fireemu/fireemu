# fireemu-fstar

High-performance **F\*, Pulse, and C with PAL** edition of [Fireemu](https://github.com/fireemu/fireemu), built around zero-copy protocol codecs, bump/snapshot arenas, memcomparable Firestore index keys, and a layered formal verification stack modeled after `pulsec` (with explicit trust boundaries in [VERIFICATION.md](VERIFICATION.md)).

## Why F\*, Pulse & C with PAL?

A Firebase emulator operates under a **closed-world specification**: RPC endpoints, Protobuf wire tags, canonical value ordering, path limits, and Security Rules semantics are fixed in advance. Instead of routing every request through general-purpose heap-allocating layers (`hyper` -> `tonic` -> `prost` -> recursive `Value` AST -> `BTreeMap` -> `prost`), `fireemu-fstar` exploits the fixed specification directly:

- **Per-request bump arenas & cursor-rewind checkpoints (`femu_arena`)**: Zero per-object `free` overhead during request execution, rewinding allocation cursors across retained chunks without `free()` syscalls (`O(chunks + checkpoint_slots)` scan of the chunk list and checkpoint table; note that arena checkpoints rewind allocation cursors rather than copy-on-write contents of pre-checkpoint bytes — persistent document state snapshots belong to Milestone 2's CoW tree). State transitions (`checkpoint`, `restore`, `rebaseline`, `resetState`) are model-checked in TLA+/TLC.
- **Unpatched F\*/Pulse Proto3 wire scanner (`FemuPbWire`)**: Proved memory-safe, terminating, overflow-free, and functionally equivalent to its pure specification for Proto3 non-group wire types (`{0, 1, 2, 5}`; deprecated Protobuf2 `group` wire types `3`/`4` are intentionally rejected), then extracted to dependency-free C11 via KaRaMeL.
- **Order-isomorphic Memcomparable Keys (`femu_order_key`)**: Encodes all 12 Firestore `Value` types — including unified 80-bit cross-numeric `int64_t` / `double` keys (`-0.0 == +0.0 == 0`, `±2^53 ± 1`, `INT64_MIN == -2^63`, `INT64_MAX < 2^63`), `'/'`-segmented References (`"a/b" < "a!"`), dimension-first Vectors, and UTF-8 Maps — into flat byte slices ordered by `memcmp`. The byte-format specification across all 12 recursive `Value` variants (parameterized over pre-normalized fixed-width scalar byte tuples) is proved order-isomorphic in F\* (`FemuOrderSpec.fst`), the 80-bit `Number` encoding is proved across all $2^{128}$ pairs in Z3 (`QF_BV`), low-level IEEE-754 bit-order / big-endian / bounds helpers are proved in C with PAL, and the composite C encoder/decoder is cross-checked against Rust `fireemu`.
- **Z3-verified SIMD 16-byte lane scanners (`femu_simd_scan.h`, `femu_utf8`)**: Little-endian ARM64 NEON and x86-64 SSE2 16-byte lane scanners (with automatic portable scalar fallback on other targets, including big-endian AArch64) proved bit-exact (`QF_BV`) against scalar specs for ASCII fast paths in RFC 3629 UTF-8 validation, UTF-16 code-unit counting, zero-byte escaping, and `'/'`-segmented Reference key encoding (while `DocumentPath` resource-name parsing uses scalar segment splitting after SIMD-accelerated UTF-8 validation).

## Milestone 1 Reference Benchmarks vs. Rust `fireemu`

Reference single-run measurements on Apple Silicon (`darwin-arm64`, `-O3` vs. Rust `--release` with LTO, 300,000 iterations on identical inputs):

| Workload | `fireemu-fstar` (ns/op) | Rust `fireemu` (ns/op) | Speedup |
| --- | ---: | ---: | ---: |
| Composite `Value` pair Protobuf decode + canonical order comparison | **1,117.43** | 2,032.64 | **1.82x** |
| Pre-encoded index key `memcmp` vs. `Value::canonical_cmp` AST walk | **3.02** | 14.10 | **4.67x** |
| UTF-8 + Firestore `DocumentPath` parse & storage-size charge | **136.69** | 295.25 | **2.16x** |

Differential testing (`make diff-test`) cross-checks **36,481** all-pairs Protobuf `Value` decode + ordering combinations (including repeated `oneof` and `MapEntry.value` submessage merging), **18** malformed/overwritten/control-character/depth wire edge cases against `prost` + `FieldPath`, and **536** UTF-8 / `DocumentId` / `FieldName` / `DocumentPath` boundary & fuzz cases directly against the Rust `fireemu` crates with **0 divergences**.

## Layered Formal Verification

See [VERIFICATION.md](VERIFICATION.md) and [AGENTS.override.md](AGENTS.override.md) for the full verification matrix and explicit TCB boundaries:

1. **F\* & Pulse + KaRaMeL (`proof/fstar/`)**: Pure order-isomorphism lemmas (`FemuOrderSpec.fst`) and unpatched Protobuf wire scanner (`FemuPbWire.fst` -> `native/codec/generated/FemuPbWire.{c,h}`).
2. **C with PAL (`native/`, `--portable -DC2PULSE`)**: 15 production C11 kernels verified with separation logic and zero assumes.
3. **CBMC (`verification/cbmc/`)**: Bounded model checking of 3-step multi-chunk arena lifecycles with OOM/post-rollback reuse (`--malloc-may-fail`), RFC 3629 UTF-8 + UTF-16 equivalence (`0..6` bytes), and `FemuPbWire` / number-key bounds.
4. **Z3 SMT-LIB2 (`verification/smt/`, `QF_BV`)**: Exhaustive $2^{128}$ equivalence proofs for NEON/SSE2/scalar SIMD kernels and the 80-bit `int64_t` / IEEE-754 `double` canonical number key (`10/10 unsat`).
5. **TLA+ / TLC (`verification/tla/`)**: Exhaustive model checking (`80,029` distinct states, deadlock-checked) of `ArenaCheckpointWorld`.
6. **PICT, Differential Oracle & Targeted Mutation Testing**: 219 PICT combinatorial rows (`pict-check` verified), Rust `fireemu` differential oracle, `targeted-mutation-fstar`, and `targeted-mutation-c` (`tmtc`).

## Repository Layout

- `native/runtime/` — `pal.h`, minimal KaRaMeL runtime (`femu_krml_runtime.h`), and SIMD scanners (`femu_simd_scan.h`).
- `native/base/` — Bump/checkpoint arena (`femu_arena.{h,c}`) and UTF-8 / Firestore path primitives (`femu_slice.h`, `femu_utf8.c`).
- `native/codec/` — Pulse-extracted wire scanner (`generated/FemuPbWire.{c,h}`), Firestore `Value` Protobuf decoder, and memcomparable key encoder (`femu_order_key.{h,c}`).
- `proof/fstar/` — F\* specifications and Pulse implementations (`FemuOrderSpec.fst`, `FemuPbWire.fst`).
- `verification/` — `cbmc/`, `smt/`, `tla/`, and `pict/` models and harnesses.
- `test/` — Unit and PICT table-driven test suites (`test_main.c`).
- `tools/` — CLI runner (`femu_cli.c`) and Rust `fireemu` differential oracle (`diff-oracle/`).

## Quick Start

```sh
make build           # Build test suite and CLI
make test            # Run unit + 219 PICT combinatorial test cases
make verify-all      # Run PICT, TLA+, Z3 SMT, F*/Pulse+KaRaMeL, C-with-PAL, CBMC, unit tests, and Rust diff-test
make verify-mutation # Run targeted-mutation-fstar and targeted-mutation-c
make bench           # Run head-to-head benchmarks against Rust fireemu
```

## Roadmap

1. **Milestone 1 (Complete)**: Verification harness, `femu-base` (`femu_arena`, `femu_slice`, `femu_utf8`, resource paths), and `femu-codec` (`FemuPbWire`, `femu_order_key`, Firestore `Value` wire decoder).
2. **Milestone 2**: Copy-on-Write persistent ordered index tree (`femu_cow_btree` / ART) + SIMD tape JSON codec (`femu_json`) + HACL\*-backed `femu-crypto` primitives.
3. **Milestone 3**: Non-blocking event loop (`kqueue` / `io_uring`) with native Virtual Clock + specialized local `h2c` / gRPC / HTTP/1.1 framing (`femu-io`, `femu-wire`).
4. **Milestone 4**: Verified Security Rules (CEL) bytecode compiler & bounded VM (`femu-cel`) + linear-time Thompson NFA regex (`femu-re2`) + end-to-end Firestore / Auth / Storage services.

## License

[Apache-2.0](LICENSE)
