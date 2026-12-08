# Fuzzing

fireemu reads bytes it did not write: request bodies, rules sources, regular expressions, tokens,
WebSocket frames and the files of an import directory. The hand-written readers of those bytes
have coverage-guided fuzz targets in `fuzz/`, run by libFuzzer through
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) with AddressSanitizer on.

Property tests (proptest) stay the first tool for stating what a reader must do. The fuzz targets
answer a narrower question, for inputs nobody thought to generate: does any input make a reader
panic, overflow the stack, run without bound or, in the one module that calls C, misuse memory?

## Targets

| Target | Input | Reader |
|---|---|---|
| `rules_parse` | Firestore / Storage rules source | `fireemu_core_rules::parse::parse_ruleset` |
| `rules_regex` | a rules regular expression and a subject | `fireemu_core_rules::regex::Regex` |
| `rtdb_rules` | a Realtime Database rules file | `fireemu_adapter_database::rules_file::compile` |
| `rtdb_json` | a Realtime Database request body | `body_text::decode_as_official`, `json_parse::*`, `json_text::parse` |
| `firestore_rest_json` | a Firestore REST request body | `fireemu_adapter_grpc::rest::json_syntax::*` |
| `core_json` | JSON text | `fireemu_core_types::json::parse` |
| `export_archives` | a file of an import directory | `fireemu_core_export::{leveldb, firestore, managed}` |
| `rtdb_websocket` | client bytes on the database WebSocket | `fireemu_adapter_database::websocket::decode` |
| `logging_wire` | the logging WebSocket handshake and frames | `fireemu_adapter_logging::wire` |
| `auth_tokens` | an ID token, a TOTP secret | `fireemu_core_auth::{jwt, base32}` |
| `fd_acl` | file content and mode (macOS) | the ACL calls of `fireemu-fd-acl`, the workspace's only `unsafe` module ([ADR-007](adr/ADR-007-no-unsafe-in-project-source.md)) |

## Running

```bash
cargo install cargo-fuzz --version 0.13.2 --locked   # once
tools/ci/fuzz-run.sh                    # every target, 60 seconds each
tools/ci/fuzz-run.sh 600 rtdb_json      # one target, ten minutes
```

`fuzz/` is a workspace of its own and pins a nightly compiler in `fuzz/rust-toolchain.toml`
(cargo-fuzz needs `-Zsanitizer`); rustup installs it on first use. Nothing in `fuzz/` is built by
`cargo build --workspace` or shipped.

The `fuzz` workflow runs every target each night on Linux, and `fd_acl` on macOS, starting from
the committed seeds in `fuzz/seeds/`. It can also be dispatched on a branch with a chosen time per
target.

## When a target reports a finding

libFuzzer writes the input to `fuzz/artifacts/<target>/` and prints the command that replays it
(`cargo fuzz run <target> <file>`). Then:

1. Minimise it: `cargo fuzz tmin <target> <file>`.
2. Add the minimised input as a named regression test next to the reader's other tests, and watch
   it fail.
3. Fix the reader. Where the same answer is measured against production or the official emulator,
   the fix keeps that answer; a crash is never the compatible behaviour.
4. Add the input to `fuzz/seeds/<target>/` when it reaches code the other seeds do not.

## Adding a target

A new hand-written reader of client or import bytes gets a target in the same change: a file in
`fuzz/fuzz_targets/`, a `[[bin]]` entry in `fuzz/Cargo.toml`, one or two seeds, and a row in the
table above. Keep a target to one kind of input, call the public entry points the adapters call,
and assert only what must hold for every input.

## What is not used, and why

- **ThreadSanitizer.** Project source forbids `unsafe`, so the data races it finds cannot be
  written here; interleavings of the concurrent protocols are explored exhaustively with Loom and
  modelled in Quint.
- **UndefinedBehaviorSanitizer, CompCert, Vale, Alive2.** These check C, hand-written assembly or
  compiler passes. The shipped workspace has none: it contains no C or assembly sources and its
  build compiles none.
- **Miri.** The only `unsafe` module is a set of calls into the macOS C library, which Miri cannot
  execute; the `fd_acl` target runs those calls under AddressSanitizer instead.
- **AFL++.** It would exercise the same targets as libFuzzer; one coverage-guided engine is enough
  until a target stops finding new coverage.
