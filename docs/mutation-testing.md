# Local mutation testing

## C11 engine

Put `tmtc` (from `targeted-mutation-c`) on your `PATH`, or point `TMTC_EXE` at its absolute path, and run from the repository root:

```sh
make -C engine
sh engine/scripts/run-suites.sh ./build/test_main
sh engine/scripts/run-mutation.sh --help
make -C engine verify-mutation
```

For a focused campaign, pass `tmtc analyze` options through `sh engine/scripts/run-mutation.sh`. The wrapper uses `engine/tmt.toml`, checks the suite groups in `engine/test/suites/`, and prepares object files for replay; avoid concurrent builds in `engine/build/` while instrumentation or replay is running.

Treat surviving and unreached mutants separately: for a survivor, add an assertion for an observable result that should have changed; for an unreached edit, check the suite selection and inputs first. Rerun both the ordinary suite and the same mutation selection to confirm the gap is closed.

## UI: targeted-mutation

Run `pnpm -C ui mutation:sanity` before trusting a UI mutation campaign. It runs `targeted-mutation` against the scope-transition guard selected by an exact source anchor in `src/lib/unsaved.tsx`, and requires a clean evaluated run where every selected mutant is killed. A missing or ambiguous anchor, empty selection, survivor, unreached edit, timeout, extraction diagnostic, or runner error fails the command. Results are written to `ui/test-results/mutation-sanity.json`; the exit status is checked against the current in-memory report, not an old file.

The sanity command deliberately exercises a small known behavior-changing slice. It does not claim mutation coverage for the whole UI. Run `pnpm -C ui mutation` for the configured `src/lib` and core `src/api` selection, or pass arguments through for a focused campaign, for example:

```sh
pnpm -C ui mutation -- src/lib/firestoreJson.ts --test src/lib/firestoreJson.test.ts --suggest-assertions
pnpm -C ui mutation -- --since "$(git merge-base origin/main HEAD)" --undo-changes
pnpm -C ui mutation -- src/lib/rtdbTree.ts --test src/lib/rtdbTree.test.ts --mutators full
```

The UI pins `targeted-mutation` 0.12.0 in `ui/package.json` and `ui/pnpm-lock.yaml`. Rerun `pnpm -C ui mutation:sanity` after Vitest or dependency upgrades.

For targeted Playwright analysis, supply a Playwright config with a managed `webServer` that serves the UI from TMT's temporary source copy. The ordinary Playwright config uses the daemon's prebuilt UI assets. For mutation runs, serve the copied sources through Vite, forward `/ui/api` to the local daemon, and provide the runtime bootstrap that the daemon normally injects. Select the relevant spec with `--test` and pass `--runner playwright --mutators targeted` to `pnpm -C ui mutation`.

Check `operatorExecution` and `reachedTests` in the JSON report to confirm that the session reached the selected edits. If the report marks `sourceApplication` as `unconfirmed` or says every edit was unreached, verify that the browser receives the copied sources before acting on mutation verdicts. See the [upstream Playwright guide](https://github.com/t-k/targeted-mutation-ts/blob/v0.11.3/docs/analysis.md) for the daemon proxy configuration.

## Test World SDKs: Go, Python and Swift

The Test World helpers under `sdks/` use the targeted-mutation implementation of their own language. Each command runs from the SDK's directory, copies the sources to a temporary directory and leaves the checkout untouched. Exit code 0 means no unresolved gap; 2 means a survivor to read.

| SDK | Tool | Command |
| --- | --- | --- |
| `sdks/go/fireemu` | `targeted-mutation-go` 0.9.9 (`go install github.com/t-k/targeted-mutation-go/cmd/targeted-mutation-go@v0.9.9`) | `targeted-mutation-go analyze ./...` |
| `sdks/python/fireemu_testing` | `targeted-mutation` 0.11.0 from PyPI, in a virtual environment that also holds `pytest` and the SDK (`pip install 'targeted-mutation==0.11.0' 'pytest>=8,<10' -e .`) | `tmtpy analyze .` |
| `sdks/swift` | `targeted-mutation-swift` 0.9.7 (release archive of `t-k/targeted-mutation-swift`) | `targeted-mutation-swift analyze . --timeout-as-killed` |

The Swift run passes `--timeout-as-killed` because a mutant that never accepts the ready file makes the lifecycle tests wait for the startup timeout. A survivor that no test can tell apart (for example the exact instant of a deadline) carries a `tmt:ignore` comment with its reason on the line above; do not add one for a survivor a test could kill.

## Android smoke policies (Kotlin)

With JDK 21 and curl, run the following command from the repository root in a credential-free environment.

```sh
./tools/sdk-smoke-android/mutation.sh
```

The script downloads [targeted-mutation-kotlin 0.3.7](https://github.com/t-k/targeted-mutation-kotlin/releases/tag/v0.3.7) and verifies its SHA-256. To reuse a downloaded release, set `TMT_KOTLIN_JAR` to the path of `targeted-mutation-kotlin-0.3.7-all.jar`. The same checksum applies. The Gradle wrapper and Maven dependencies also need network access on a cold cache.

Two independent campaigns exercise the endpoint host selection, port bounds and capture groups in `EndpointGuard`, then the key and status checks in `CaseReport`. Each campaign requires a nonempty selection and test reachability. Investigate surviving edits or timeouts before accepting a change. The temporary JVM project uses the Android tool's dependency verification metadata. It includes only the two policies and their JUnit tests, so it needs no Android SDK, emulator or Firebase connection.
