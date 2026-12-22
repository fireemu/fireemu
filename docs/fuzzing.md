# Fuzzing the C11 engine

The harnesses in `engine/test/fuzz/fuzz_targets.c` exercise the engine's parsers and dispatch paths, with one committed seed directory per target under `engine/test/fuzz/corpus/`.

## Replaying committed seeds

Run `make -C engine fuzz-replay` from the repository root. Replay compiles with Clang under AddressSanitizer and UndefinedBehaviorSanitizer and does not need a libFuzzer runtime.

## Fuzzing for new inputs

Fuzzing requires a Clang build with libFuzzer. On macOS, point `FEMU_FUZZ_CC` at an LLVM Clang binary if the default toolchain lacks the libFuzzer runtime:

```sh
make -C engine fuzz FUZZ_SECONDS=300        # five minutes per target
sh engine/scripts/run-fuzz.sh fuzz 60 json   # JSON parser only, one minute
```

Generated corpora and crash artifacts are written per target under `engine/build/fuzz/corpus/` and `engine/build/fuzz/artifacts/`.

## Recording a regression

1. Minimize the crashing input and verify that it still reproduces the failure.
2. Strip any sensitive data, then copy the reproducer into the target's directory under `engine/test/fuzz/corpus/`.
3. Replay the seed before and after the fix, keeping the sanitizer report alongside the compiler version and target name.
4. If the input also exposed a wrong response, add a targeted assertion to the test suite.
