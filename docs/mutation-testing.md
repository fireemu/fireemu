# Local mutation testing

## Rust: targeted-mutation

Install the version used by the workspace campaign runner:

```bash
cargo install targeted-mutation --version '=0.27.1' --locked
```

Run mutation tests from an independent, credential-free checkout in a loopback-only sandbox. On a Fireemu development machine, use the local mutation sandbox and run its guard before executing mutants. Give direct invocations their own work directory. TMT sets both Cargo output directories inside it. Keep the paths outside the source checkout so reports and caches stay out of later scans.

| Scope | Command or option | When to use it |
| --- | --- | --- |
| Line, range or file | `cargo tmt -p <package> --lines src/file.rs:20-35` | Investigate a boundary or a reported survivor. Repeat `--lines` to include several locations. Use just the path for a whole file. Paths are relative to the package. |
| Change | `python3 tools/ci/targeted-mutation.py --package <package> --since <base> --output-dir <new-directory>` | Check a reviewed diff against its merge base. TMT uses standard Git diff prefixes even if the checkout configures a different prefix. Untracked sources can also enter the selection. |
| Package | `cargo tmt -p <package>` | Review all supported sites in a package. Use `--also-test <package>` for relevant adapter or property tests in another member. Check the fixture requirements before using the transitive `--dependents` option. |
| Several packages | `python3 tools/ci/targeted-mutation.py --package <package> --package <package> --output-dir <new-directory>` | Repeat a campaign over a group. Add `--since <base>` to apply a shared diff. |
| Workspace | `python3 tools/ci/targeted-mutation.py --workspace --output-dir <new-directory>` | Inventory every Cargo workspace member with its default features on the current platform. Add `--since <base>` for a workspace-wide diff. |

For example, in the sandboxed checkout:

```bash
export PROPTEST_RNG_SEED=0
cargo tmt --locked --work-dir "$MUTATION_OUTPUT/limits" -p fireemu-core-limits --lines src/evaluate.rs --json
python3 tools/ci/targeted-mutation.py --workspace --since "$(git merge-base origin/main HEAD)" --output-dir "$MUTATION_OUTPUT/change"
```

The campaign runner processes packages sequentially and reuses its own build directory. It keeps `<package>.json` and `<package>.log` for every attempt and writes `summary.json` at the end. A completed campaign exits `1` if any analysis fails, `2` if it reports findings or unstable predictions, `3` if a package reports no executed mutants for a nonempty analysis, and `0` otherwise. When several outcomes occur, `1` takes precedence over `2`, then `3`. Each parsed report contributes its site and mutant counts to the summary. A `no-sites` diff skips the build and baseline. Setup errors go to stderr and command-line usage errors emit no report. Inspect the reports for unreached, skipped, unevaluated and unbuilt mutants before drawing coverage conclusions. The batch run skips propagation tracing and selects ordinary tests for each package. It attempts every requested package even when an incompatible test prevents a report. Rerun a focused selection without `--no-effects` for that diagnosis. Reproduce changes against the ordinary test suite and add assertions for observable behavior before rerunning the selection.

The campaign runner passes `--no-config` so local `tmt.toml` files cannot change its test selection or build options. Direct invocations of `cargo tmt` discover these files unless you pass `--no-config`.

For a slow instrumented test, set `--baseline-timeout <seconds>` on the direct invocation. It limits each baseline test independently of the mutant trial timeout. If a baseline times out, read `baseline-timeout.json` in the work directory for the test name and the arguments to rerun or exclude it.

Tracing and mutant replay need the same test inputs. The campaign uses `PROPTEST_RNG_SEED=0` by default and records the effective seed. Rerun with a different explicit seed to sample more inputs. For a direct run, set the seed in the sandbox before calling `cargo tmt`. Use `--audit` on a focused selection to check for trace drift.

Since version 0.4.0, targeted-mutation can build selected test targets directly when Cargo can express the selection. Check `analysis.test_selection.build_scope` in the JSON report. It is `selected_targets` when Cargo received the narrow selection and `package_wide` when Cargo needed the package-wide build. Use `--include-test` for exact test names, `--include-ignored` for explicitly selected ignored tests, and `--test-wrapper tools/ci/nextest-private-tmpdir.sh` to give each selected test a private temporary directory.

For CLI tests that clear the child environment, use `--source-only` on a small source scope. Source rebuilds preserve the test's environment behavior. For example:

```bash
cargo tmt --locked --work-dir "$MUTATION_OUTPUT/cli" -p fireemu --lines src/plan.rs:318 \
  --test-target plan --include-test an_unknown_allowed_name_is_a_usage_error --source-only --json
```

Use `--git-index` for tests that read the Git index and `--copy-fixture conformance/node_modules` after installing the pinned SDK dependencies. TMT's index snapshot supports tracked-file queries. Tests that require version history, nextest scheduling or process-leak detection, or verification of checked-in source digests still use their standard verification routes. For a focused package, add `--doc` for its doctests or `--rebuild` for mutants that need individual compilation. Use separate runs for feature sets and supported operating systems.

| Test suite | Mutation and verification route |
| --- | --- |
| Default unit and integration tests with tracked fixtures | Package or workspace targeted-mutation. Use explicit cross-package tests when the assertions live in a dependent crate. |
| Selected Git- or SDK-dependent tests | Focused targeted-mutation run with `--git-index`, explicitly copied fixtures and an isolated test selection. Use the existing Git and SDK setup in cargo-mutants/nextest for the full suite. |
| Platform-specific or feature-specific Rust tests | Run on the corresponding platform or with the corresponding Cargo features. |
| Loom, Kani and Quint | Use their dedicated configurations and workflows. |
| UI, Python runner and external SDK conformance | Use the existing targeted-mutation UI commands, targeted-mutation for Python (`tools/runner-python/README.md`) and language-specific CI and conformance commands. |

Since 0.9.0 the JSON report's counts reconcile (`mutants_run = mutants_killed + mutants_survived`, with a `survivor_breakdown`), and `evaluation` is `partial` when some mutants were not evaluated, for example source-only mutants without `--rebuild`. The wrapper reports that as `no-gaps-partial` with the counts under `not_evaluated` in `summary.json`; it is not the same claim as `no-gaps`, so state the counts in a checklist. A report whose counts do not add up is an error.

## Rust: bounded campaigns

The repository enables `gitignore = true` in `.cargo/mutants.toml` so mutation sandboxes do not copy ignored worktrees, dependencies, or local evidence. Keep `--gitignore true` explicit when using `--no-config` or an alternate configuration. Do not use `--in-place` in a shared checkout.

With cargo-mutants 27.1.0, `--re` and `--exclude-re` do not filter struct-literal field deletions from expressions using `..Default::default()`. Use a reviewed `--in-diff` selection, which filters every mutation genre after discovery. A file or function regex alone does not bound a focused campaign.

Create the selection from the intended change (replace `<base>` and `<crate>` with the reviewed revision and package):

```bash
mkdir -p docs.local/mutation
git diff --no-ext-diff --unified=0 <base> -- crates/ > docs.local/mutation/selection.diff
cargo mutants --gitignore true --in-diff docs.local/mutation/selection.diff -p <crate> --list --json > docs.local/mutation/selected.json
```

Inspect `selected.json` before execution: require a nonempty list, confirm every file, source span and mutation genre, and check that the chosen tests cover every listed obligation. A zero-mutant run is not evidence. If selecting unchanged validation branches, create a separate virtual diff and label it **selection artifact, not a production patch**; review its added-line positions against the current source.

Then run the same selection and package with the intended tests:

```bash
cargo mutants --gitignore true --in-diff docs.local/mutation/selection.diff -p <crate> --output docs.local/mutation -- --profile pr
```

Retain the tool version, source commit, selection diff, reviewed list, test arguments and results together. Re-list after changing source, selection or tool versions. Missed unrelated mutants from a regex-only run do not establish that their full relevant test suites are inadequate.

## Rust: scheduled runs on GitHub

`heavy-verification.yml` runs targeted mutation testing (`cargo tmt` 0.27.1 via `tools/ci/tmt-ci-run.py`) on a schedule, on the default branch only. All three runs reuse the `mutants` package-matrix job and `tools/ci/tmt-summary.py` merge; they only choose which packages and scopes to analyse.

| Run | When | What is analysed | A new finding |
| --- | --- | --- | --- |
| nightly | every day, 03:23 UTC | packages with Rust changes since the head of the last successful scheduled nightly (capped at 7 days, falling back to 24 hours ago), `--since` | fails the run on a new critical finding (outside `tools/ci/tmt-baseline.txt`) or unstable prediction |
| weekly | Saturdays, 04:41 UTC | one line of `tools/ci/mutation-weekly.txt`: line `ISO week mod number of lines`, mapped to `--lines` / `--exclude-file` | is reported only (the run passes) |
| critical | Monday, Wednesday and Friday, 05:17 UTC | the files and scoped functions of `tools/ci/mutation-critical.txt` across its packages in parallel | fails the run on a new critical finding (outside `tools/ci/tmt-baseline.txt`) or unstable prediction |

- A nightly whose diff holds no changed Rust package skips mutation and passes. A failed nightly keeps its base (up to the 7-day lookback cap), so its findings stay in the diff until they are resolved or baselined; cancelled and skipped runs also leave the base unchanged.
- `tools/ci/tmt-baseline.txt` records known `cargo tmt` finding keys (`<package>|<finding.id>`). New critical findings outside this file fail `nightly` and `critical` runs with exit code 2.
- Results are in the run's step summary (the `mutants-summary` job) and in the `mutants-summary` artifact (`summary/summary.md` and `summary/summary.json`), plus per-package `mutants-shard-<package>` artifacts. The run title says `heavy-verification scheduled nightly`, `weekly` or `critical`.
- Try these modes by hand from a pushed branch: `gh workflow run heavy-verification.yml --ref <branch> -f job=nightly -f ref=<branch>` (or `-f job=critical -f ref=<branch>`, or `-f job=weekly -f package=<package>`). A dispatch never runs from the default branch.
- Safety: only `schedule` and `workflow_dispatch` start the workflow (never `pull_request` or `pull_request_target`), the token is `contents: read`, there are no secrets, no job saves a cache, and one scheduled run goes at a time. `scripts/heavy-verification-contract.rb` pins all of this.
- GitHub starts a schedule only from the default branch, so nothing runs until the workflow is merged there. GitHub also disables scheduled workflows of a repository without activity for 60 days; a push or a manual run re-enables them.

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
