# Engineering & Formal Verification Mandate (`fireemu-fstar`)

This repository builds the high-performance, formally verified **F\*, Pulse, and C with PAL** edition of [Fireemu](https://github.com/fireemu/fireemu), modeled after the layered verification architecture of `pulsec`. Every contributor and coding agent MUST follow the rules below without exception.

## 1. Language & Open-Source Hygiene

- **English-only repository artifacts**: All source code, comments, F\*/Pulse/TLA+/SMT specifications, commit messages, test names, and committed documentation MUST be written in clear, natural English.
- **No artificial line wrapping**: Do not hard-wrap prose at 80 columns.
- **Local-only working files**: Coverage ledgers, working logs, and cross-model review notes belong under `docs.local/` (which is `.gitignore`d and MUST NOT be committed).
- **Commit hygiene**: Commit frequently in logical units. Keep GPG signing enabled (never pass `--no-gpg-sign` or `-c commit.gpgsign=false`). Never include `Co-Authored-By`, `Generated with`, or similar attribution trailers.

## 2. Zero Unverified Handwritten C — Mandatory Formal Verification Stack

Ad-hoc, unverified handwritten C is **strictly forbidden**. Every module in this repository MUST be backed by machine-checked proofs across the appropriate layers below, and `VERIFICATION.md` MUST state exact guarantees and Trusted Computing Base (TCB) boundaries without overclaiming:

1. **F\* & Pulse (`proof/fstar/`) + Unpatched KaRaMeL Extraction**:
   - Verify all `.fst` modules with `fstar.exe --report_assumes error` (`admit()`, `assume()`, and `magic()` are forbidden).
   - Extract executable Pulse modules via `krml -minimal -drop Prims -ftail-calls -add-early-include '"femu_krml_runtime.h"'`.
   - Extracted headers MUST NOT require runtime global initialization (`custard_init_globals` is forbidden) and MUST match checked-in `generated/*.{c,h}` byte-for-byte via `diff -u`.
2. **C with PAL (`native/`, `pal.h`)**:
   - Production C11 kernels (arena math, slice/cursor bounds, UTF-8/path validators, key encoders, wire scanners, container invariants) MUST carry `pal.h` separation-logic and arithmetic contracts (`_requires`, `_ensures`, `_invariant`, `_array`, `_arrayptr`, `_out`, `_nullable`, `_allocated`).
   - Verify with `pal -q --portable -DC2PULSE -DFEMU_SCALAR_SCANS` followed by `fstar.exe --report_assumes error`.
   - Remember `--portable` rules: `size_t` is abstract pointer-width (`>= 16` bits, `< Target.addr_limit`); use fixed-width `uint64_t` / `uint32_t` for width-dependent arithmetic, mark array pointers with `_array`, use integer literals in specs, and guard SIMD/SWAR blocks with `#ifndef C2PULSE` (while proving SIMD equivalence in Z3 below).
3. **CBMC Bounded Model Checking (`verification/cbmc/`)**:
   - Harnesses MUST `#include` production `.h` / `.c` files directly (never duplicate code into harnesses).
   - Run `cbmc` with `--bounds-check --pointer-check --signed-overflow-check --div-by-zero-check --unwinding-assertions --malloc-may-fail --malloc-fail-null` to verify OOM resilience, pointer/bounds safety, and functional roundtrips/equivalence on bounded symbolic inputs.
4. **Z3 Bit-Vector Equivalence (`verification/smt/`, `QF_BV`)**:
   - Every SIMD kernel (`NEON` / `SSE2` in `native/runtime/femu_simd_scan.h`) and every bit-level order-preserving encoding (such as IEEE-754 / `int64_t` canonical number keys) MUST have an SMT-LIB2 `QF_BV` proof verifying exact equivalence (`unsat`, zero `sat`/`unknown`) against its scalar or mathematical specification.
5. **TLA+ / TLC Protocol Verification (`verification/tla/`)**:
   - Stateful protocols — including arena checkpoint/restore lifecycles (`TestWorld` snapshots), MVCC concurrency, virtual clock scheduling, and HTTP/2/gRPC stream state machines — MUST be modeled in TLA+ and verified with `tla2tools` for safety invariants and deadlock freedom.

## 3. Coverage Ledger, PICT, TDD & Differential Testing

1. **Coverage Ledger First**:
   - Before writing tests, create/update `docs.local/coverage-ledger/<branch>.md` listing `## Target Files`, specifications, invariants, partition axes, coverage obligations, `## PICT`, and `## TLA+`.
2. **Combinatorial Coverage (PICT)**:
   - Whenever behavior has 3 or more partition axes, model it in `verification/pict/<name>.pict` with mandatory critical/boundary rows in `<name>.seed.tsv` (`/e:`), verify seed inclusion with `pict-check`, and drive tests from the generated `.tsv`.
3. **Vertical-Slice TDD**:
   - Develop via Red -> Green -> Refactor vertical slices through public interfaces (`Makefile` targets MUST keep `CC ?= cc` so compiler wrappers work transparently).
4. **Differential Testing Against Reference `fireemu` (`~/work/firebase-emulator`)**:
   - Differential testing is a first-class verification gate from Milestone 1 onward. Every validator, comparator, codec, and execution engine MUST be cross-checked against the Rust `fireemu` reference implementation (`tools/diff-oracle/`) across PICT tables, tricky boundary corpus cases, and randomized inputs.

## 4. Targeted Mutation Testing (TMT) & Tool Feedback Loop

- **F\* / Pulse (`targeted-mutation-fstar`)**:
  - Run `targeted-mutation-fstar` against `proof/fstar/` (`--fail-on-gaps`) to catch `SPEC GAP`s where weakened implementations still typecheck.
  - Record any bugs, false positives, CLI friction, or feature requests encountered while using `targeted-mutation-fstar` as Markdown issues under `/Users/tk/work/targeted-mutation-pulse/docs.local/issues/open/YYYY-MM-DD-<slug>.md` and notify the user.
- **C11 (`targeted-mutation-c` / `tmtc`)**:
  - Run `tmtc` (`CC=tmt-cc` instrumentation) against `native/` to catch `INPUT GAP`s and `ASSERTION GAP`s.
  - Record any bugs, false positives, CLI friction, or feature requests encountered while using `targeted-mutation-c` as Markdown issues under `/Users/tk/work/targeted-mutation-c/docs.local/issues/open/YYYY-MM-DD-<slug>.md` and notify the user.

## 5. Performance Mandate & Cross-Model Reviews

- **Performance**: Exploit Fireemu's closed-world protocol and limit specifications. Prefer zero-copy byte slices, per-request bump arenas, O(1) checkpoint/restore snapshots, memcomparable index keys (`memcmp` order == Firestore canonical order), and Z3-verified SIMD scans so every subsystem beats the Rust `fireemu` baseline in both microbenchmarks and real workloads.
- **Cross-Model Reviews**: At major milestones, run parallel read-only reviews across independent models (`delegate-codex` + `delegate-claude` / `delegate-agy`, up to 4 rounds), validate every claim against source code and formal models, and re-run `make verify-all` before finalizing.
