# Verification evidence

## C11 engine

See the [engine verification inventory](../engine/VERIFICATION.md) for proof scope and trust boundaries. When recording verification evidence for a requirement, note the commit revision, suite or proof name, stated assumptions, and outcome. Runtime evidence lives in the suite groups under `engine/test/suites/`, and regression inputs live under `engine/test/fuzz/corpus/`:

```sh
make -C engine
sh engine/scripts/run-suites.sh ./build/test_main
sh engine/scripts/verify-pal.sh
sh engine/scripts/verify-smt.sh
sh engine/scripts/verify-tla.sh
make -C engine fuzz-replay
```

For full formal checks, also run `sh engine/scripts/verify-fstar.sh` (F* and Pulse proofs) and `sh engine/scripts/verify-cbmc.sh` (bounded C model checking). Because a passing model covers only its stated assumptions, link the corresponding implementation tests alongside it.

## Archived 0.x ledger

The reference below describes the requirement ledger and gates from `legacy/rust-v0`; those historical proofs apply only to the Rust 0.x implementation.

`verification/requirements/requirements.json` is the traceability ledger: it lists the
requirements the project claims to hold and, for each one, the artifacts that prove it.
`tools/traceability-check` is the gate. It reads the ledger together with
`verification/mutants/catalog.json` and `verification/loom/scenarios.json` (ADR-033) and fails
CI when the ledger and the repository disagree.

The rule the gate enforces is simple: **a requirement that claims to be built names artifacts
that exist**. A name that resolves to nothing is a false green, not evidence (ADR-010).

### Requirement fields

| Field | Meaning |
| --- | --- |
| `id` | Upper-case, digits and `-` only; unique. |
| `statement` | What the requirement claims. Never empty. |
| `criticality` | `critical`, `important` or `normal`. |
| `status` | `planned`, `partial` or `implemented`. |
| `owner` | The crate or team that answers for it. Never empty. |
| `note` | Optional prose; the place to explain what is still missing. |
| `artifacts` | The evidence, per category (below). |

### Artifact categories and how each one resolves

| Category | Shape | Resolves against |
| --- | --- | --- |
| `quint` | `Model.qnt::Property` | The model and property must be registered in `verification/quint/src/model.rs`, the spec must exist under `verification/quint/specs`, and its evidence must validate. |
| `loom` | list of snake_case names | Defined in `verification/loom/scenarios.json` **and** present as `fn <name>(` under `verification/loom/src`. |
| `kani` | snake_case function name | A `#[kani::proof]` function of that name under `verification/kani`. An attribute such as `#[kani::unwind(4)]` may sit between the proof attribute and the function; a name that appears only in a comment does not resolve. |
| `property` | snake_case function name | A named property test in the archived test inventory. |
| `fuzz` | snake_case target name | A registered fuzz target in the corresponding release. |
| `mutation` | list of mutant IDs | `verification/mutants/catalog.json`. |
| `conformance` | repository-relative path | The file or directory must exist. |
| `integration` | list of repository-relative paths | Each must be an existing file. |

### Status decides how strictly artifacts are resolved

- `implemented` and `partial`: every artifact must resolve, or be explicitly marked pending.
- `planned`: the requirement describes work that does not exist yet, so its artifacts are not
  resolved. `integration` paths are the exception; they are always checked, because a stale test
  path is a mistake at any status.

### Pending artifacts

An artifact that is decided but not written yet is marked with the `pending:` prefix, keeping
the intended name visible:

```json
"kani": "pending:example_future_proof"
```

A pending artifact:

- is never resolved against the repository;
- is **never evidence**: it cannot satisfy the gate below, whatever the requirement's status;
- is printed by `traceability-check` on every run (`pending: <requirement>: <category> <name>`),
  so that it stays visible instead of quietly ageing;
- must still carry a name; `"pending:"` on its own is a malformed reference.

Use it on `partial` requirements to say precisely which half is missing, and record the reason
in `note`.

### The gate for critical requirements

A requirement with `criticality: critical` and `status: implemented` must have all three of:

1. a **dynamic** test: a resolved `integration` file or a resolved `property` test;
2. a **formal or systematic** artifact: a resolved `quint`, `kani`, `loom`, `property` or `fuzz`
   artifact;
3. a **mutation or negative** test: a `mutation` ID or a resolved `conformance` artifact.

Only resolved artifacts count. Every critical mutant in the catalog must also be referenced by
at least one requirement.

The Kani CI gate runs the pinned supported verifier through `verification/kani/run.py` and requires actual successful execution of the exact proof inventory. Missing tools, source inventory drift, empty selections, incomplete output, timeouts and failed proofs fail the gate. Merely compiling the ordinary empty-under-`cfg(kani)` verification crate does not execute a proof.

`totp_window_boundary` checks the actual production selector with arbitrary 64-bit current/replay steps and windows up to two, including saturating endpoints and arbitrary candidate match patterns. Full-window properties and real HOTP/RFC regressions cover the wrapper integration; the theorem does not prove HMAC-SHA1 security or exclude numeric code collisions.

`production_index_never_false_accepts` verifies the shared production composite-support predicate, instantiated with borrowed scalar identities, against an independent scalar contract. Within the following domain, the predicate and contract agree on both acceptance and rejection.

| Input | Checked domain |
| --- | --- |
| Field identity | IDs 0..=3, with 3 representing the document name; repeated identities are allowed |
| Index fields | Length 0..=5 |
| Equality fields | Length 0..=2 |
| Ordered fields | Length 0..=3 |
| Contains field | Absent or any identity in the domain |
| Scope | Independent collection-match, query-group and index-scope factors |
| Index field mode | Ascending, Descending, Contains or Vector with dimension 3 |
| Order direction | Ascending or Descending |

The proof uses fixed-capacity stack arrays with borrowed prefixes and unwind bound 6, the least bound under which every unwinding assertion holds (the five-slot field array needs five iterations plus the exit test). It retains unwinding assertions and the default safety and automatic assertion-reachability checks. Twelve explicit covers exercise collection/scope refusal, equality-prefix membership and mode refusal, contains and suffix refusal, explicit/implicit-name refusal, and successful explicit-name, implicit-name, empty/default-name and contains cases.

Runtime FieldPath/string identity adaptation, query normalization, automatic-index selection and merge coverage remain outside this formal claim. The 128-case native bridge checks normalization and full public outcomes separately; those checks do not establish a formal proof of these layers. INV-INDEX-001 therefore remains partial.

`LimitRejection.qnt::LimitRejectionAtomicity` connects oversized-document and excessive-transform rejection to actual Firestore and Functions publication state, including a valid first write before a later oversized document fails. Unique-index enforcement and general product quota state remain outside its modeled scope; INV-LIMIT-001 remains partial.

The LimitRejection index observation preserves a nonempty configured catalog and unfiltered query-visible documents. It does not establish preservation of materialized composite-index entries.
