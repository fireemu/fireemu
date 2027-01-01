# Contributing to Fireemu

A small failing test can be the most useful contribution. Choose the tier that fits the change. Please report suspected vulnerabilities [privately](SECURITY.md).

## Tier 1 · No C or F* required

First contributions are welcome. You can help by reducing an SDK failure to one test, adding a [standalone starter](examples/README.md), improving the [UI](ui/) or clarifying a guide. The six Test World SDKs also need examples and tests for [JavaScript and TypeScript](npm/fireemu/), [Python](sdks/python/), [Go](sdks/go/), [JVM](sdks/jvm/), [Swift](sdks/swift/) and [Dart](sdks/dart/).

For a behavior report, include the Fireemu and SDK versions, OS, compatibility profile, smallest configuration, exact command, expected result and actual result. Say where you observed the expected behavior. Use a synthetic demo project and remove unrelated data.

```sh
npx fireemu exec --dump-on-failure fireemu-diag.json -- npm test
```

Use this command when the suite connects to the emulator started by the CLI. On failure, review the bundle locally and share only sanitized excerpts. Remove tokens, personal data, private paths and application payloads.

For an examples or documentation change, run these checks from the repository root and include the relevant starter's test result in the pull request.

```sh
python3 -B scripts/check-examples.py
python3 -B scripts/check-contract-docs.py
```

## Tier 2 · C11 engine and formal methods

Start with the [development guide](docs/development.md) and [engine verification guide](engine/VERIFICATION.md). Describe the invariant and add a reproducer before changing the engine. Follow the applicable verification path for the change, including PAL contracts, TLA+ models for state transitions, CBMC harnesses and targeted mutation testing (TMT). Include the verification commands, results and any remaining gaps in the pull request.
