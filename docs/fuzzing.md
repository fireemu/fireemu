# Fuzzing the C11 engine

The harnesses in `engine/test/fuzz/fuzz_targets.c` exercise parsers and dispatch paths. Each target has its own seed directory under `engine/test/fuzz/corpus/`.

## Replay committed inputs

Run `make -C engine fuzz-replay` from the repository root. Replay uses Clang with AddressSanitizer and UndefinedBehaviorSanitizer and requires no libFuzzer runtime.

## Explore new inputs

Use a Clang installation with libFuzzer. On macOS, set `FEMU_FUZZ_CC` to the LLVM Clang executable if the default compiler lacks the runtime.

```sh
make -C engine fuzz FUZZ_SECONDS=300
sh engine/scripts/run-fuzz.sh fuzz 60 json
```

The first command budgets five minutes per target. The second explores only the JSON parser for one minute. Generated corpora and crash artifacts go under `engine/build/fuzz/corpus/` and `engine/build/fuzz/artifacts/`, grouped by target.

## Preserve a regression

Minimize the input and confirm that it reproduces the failure. Remove sensitive data before copying the reproducer into the target's committed seed directory. Replay it before and after the fix and retain the sanitizer report with the compiler version and target name. Add a focused suite assertion when the failure also exposes an incorrect response.
