# fireemu Python runner

`runner.py` is the process the daemon starts for a Python Functions codebase, with the interpreter of
the codebase's `venv`. It speaks the same length-prefixed JSON frames on stdin and stdout as the Node
runner (`tools/runner-node`), serves `onRequest` and `onCall` functions on a loopback HTTP server, and
turns the daemon's Firestore, Pub/Sub, Storage, Eventarc and Realtime Database events into the CloudEvents the Python SDK expects. The package is `fireemu_runner/`;
the design memo is the reference for why (one process per codebase, protobuf for Firestore events).

## Tests

The tests use the real `firebase-functions` SDK, hash-locked in the fixture codebase
`tools/sdk-smoke-functions-python` (its `README.md` shows how to create the virtual environment).

```sh
tools/sdk-smoke-functions-python/venv/bin/python -m pytest -p no:cacheprovider engine/tools/runner-python/tests
```

Some tests start the runner as a process (`harness.py`); the rest call the router, the dispatcher and the
serve loop in process, so that mutation testing sees them.

## Mutation testing

[targeted-mutation](https://pypi.org/project/targeted-mutation/) (TMT Python) 0.11.0 is pinned with hashes in
`requirements-mutation.txt`, which is the SDK lock of the fixture plus the tool:

```sh
python3 -m venv /tmp/runner-mutation
/tmp/runner-mutation/bin/pip install --require-hashes -r engine/tools/runner-python/requirements-mutation.txt
cd engine/tools/runner-python
FIREEMU_REPOSITORY_ROOT="$(git rev-parse --show-toplevel)" /tmp/runner-mutation/bin/tmtpy analyze -j 6 --output /tmp/runner-mutation/report.txt
```

`tmt.toml` (`[python]`) names the package, turns on subprocess tracing and counts a hang as a kill.
The tool runs the tests clean first, then one mutant at a time in a temporary copy of `engine/tools/runner-python`.
Two things in the tests exist for it:

- The tests find the repository (the fixture codebase and the recorded corpora) above their own directory;
  the copy has no repository above it, so `FIREEMU_REPOSITORY_ROOT` names it.
- The tests start the runner as a subprocess with an environment of their own. During a mutation run the
  harness passes `PYTHONPATH` and the tool's `TMT_*` variables on, so a mutant inside the runner process
  is observed; outside a mutation run nothing is passed.

Add `--since <rev>` to mutate only changed lines, a path (`fireemu_runner/framing.py`) for one module, and
`--mutators full` for the complete operator set (about 3,000 mutants instead of about 100; hours).

The last run (TMT Python 0.9.2, Python 3.12, default operators, 105 mutants of `fireemu_runner/`): 98
killed, 7 survived, none left undecided. The survivors are equivalent:

- `framing.py`: `str.find` answers -1 or an index of at least 1 at these call sites, so `>= 0`, `> 0` and
  `>= 1` (and `< 0`, `<= 0`, `< 1`) decide alike; a scan that runs to the end of the text reaches the same
  `IndexError` with `<` and `<=` (6 mutants).
- `events.py`: cutting a six-digit fraction to six digits changes nothing (`> 6` against `>= 6`).

### Auth blocking tokens

When `FIREEMU_AUTH_BLOCKING_JWKS` contains the daemon's public JWKS, the runner replaces the Functions SDK's token verifier and its local Auth utility view so that the SDK performs production verification using those keys without a network request. The variable is removed before user code loads. When it is present and verification cannot be installed, the runner exits with status 1 instead of serving unverified. Without it, verification retains the SDK's emulator behavior. For SDK version 0.6.0, the runner prints a diagnostic when a blocking function uses that default behavior.
