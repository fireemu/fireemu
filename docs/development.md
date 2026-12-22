# Development

## Build and test the C11 engine

Run these commands from the repository root. The build produces `engine/build/femu_cli` and `engine/build/test_main`. The suite runner changes into `engine` before resolving the executable path.

```sh
make -C engine
sh engine/scripts/run-suites.sh ./build/test_main
sh engine/scripts/verify-pal.sh
sh engine/scripts/verify-smt.sh
sh engine/scripts/verify-tla.sh
make -C engine fuzz-replay
```

Use `FEMU_SUITES_JOBS=2` before the suite command to cap concurrency. Run `make -C engine test` for the additional build and source checks and `make -C engine test-asan` for sanitizer coverage. Keep each worktree's build directory private to one build at a time.

See the [verification guide](../engine/VERIFICATION.md) for tool prerequisites and proof scope, [fuzzing](fuzzing.md) for corpus updates and [mutation testing](mutation-testing.md) for checking whether the tests detect behavioral changes.

## Workflow action versions

The workflows name each action by tag (`actions/checkout@v4.4.0`), and `.github/workflows/actions.lock` records the commit each reference runs at, for the workflows' own steps and for the actions those actions use. GitHub runs the locked commit even if the tag moves. The lockfile is written by the `gh actions-lock` extension and is never edited by hand.

To change an action's version, or to add an action or a workflow:

```sh
gh extension install github/gh-actions-lock --pin v0.4.1   # once
# edit the `uses:` line, then
gh actions-lock            # rewrites .github/workflows/actions.lock
gh actions-lock --verify   # what the ci.yml lint job runs
```

Review the lockfile diff as a code change: a changed `commit` is new code in CI, and a changed `owner_id` or `repo_id` means the name now points at another repository or owner. The contract scripts read the lockfile without the network (`scripts/actions-lock-contract.rb`): every workflow must be in it, every external step must have a commit in it, and `heavy-verification.yml` and `kani.yml` must run the commits their contracts name, so a version change there also updates the commit in `scripts/heavy-verification-contract.rb` or `scripts/kani-ci-contract.rb`. `release.yml` must use one version of each action throughout. Dependabot (`.github/dependabot.yml`) checks weekly for new action versions and keeps at most five update pull requests open. Check that each one changes the lockfile entry along with the tag (`gh actions-lock --verify` in the lint job fails if it does not; run `gh actions-lock` on the branch then), and where the contracts name a commit, add that update to the branch. A reusable workflow call is outside the lockfile and needs a full commit SHA. `.github/workflows/quint.yml` is an input of the Quint evidence, so a change to it regenerates `verification/quint/evidence/`.

## Inspecting a running daemon

`fireemu doctor` stays offline. `fireemu doctor --connect http://127.0.0.1:<control port>` adds what the running daemon retains for the default session, read from `GET /v1/sessions/default/resources`: every gauge with its measure (`logical`, `estimate` or `process`), current value, limit and reclaimable part, the refused admissions, and the outstanding retention roots. Only a loopback control URL is accepted. The same report drives the Runtime page of the UI and the `resources:assertQuiescent` assertion tests use.

## Emulator UI size report

`pnpm -C ui build` writes Vite's build manifest to `ui/dist/.vite/manifest.json`. The size report reads it to separate the initial bundle (the entry and its static imports) from route chunks loaded on demand and chunks several routes share, counts every emitted file once, and compresses with fixed gzip and Brotli settings:

```sh
pnpm -C ui build
pnpm -C ui size --out .runs/size-report.json
pnpm -C ui size --out .runs/size-report.json --baseline .runs/previous.json
```

The report records the commit (with a `-dirty` suffix when `ui/` has uncommitted changes), the Node and Vite versions and the host platform, and never an absolute path or environment variable. Record a release binary next to the bundle with `--binary <path> --target <triple> --profile <name> [--features a,b]`; a comparison refuses reports whose compression settings, binary target, profile or features differ, so a number measured on another platform is never shown as a trend. `ui/.runs/` is ignored by git; keep baselines you want to compare against under `docs.local/`.


## Paired benchmark against the official emulator

`.github/workflows/benchmark.yml` measures fireemu against the official Firestore emulator on one Linux runner, sequentially, with startup-to-SDK-usable time, cgroup memory (PSS/RSS/USS), CPU and per-workload throughput recorded as paired ratios with confidence intervals. It runs only on demand from the Actions tab (`workflow_dispatch`); it is deliberately not scheduled and not part of the pull-request gate. Start with the `smoke` tier, which checks the wiring rather than statistical significance, then `standard` or `extended`.

The harness lives in `tools/bench/`. `bench.py` drives both emulators under `systemd-run` scopes (or plain process groups with `--supervisor process`), `client.mjs` runs the workloads through the SDKs installed under `conformance/`, and `report.py` renders `summary.md`, `summary.json` and `summary.csv` plus the Actions job summary. The report renders on failed or incomplete series too; a missing measurement invalidates a pair instead of counting as zero.

Measurement is Linux only, but the self-tests run anywhere with Python 3.10+ and Node:

```sh
python3 -m unittest discover -s tools/bench -p 'test_*.py'
node --test tools/bench/client.test.mjs
```

Both emulators are started with `--project demo-bench-NN` and loopback endpoints only; the harness refuses anything else, and no cloud credentials are involved.
