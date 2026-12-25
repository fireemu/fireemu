# Fireemu Go Test World SDK

See the [Go module README](fireemu/README.md) for installation and usage.

## Running the SDK integration tests

From the repository root, point `FIREEMU_TEST_BINARY` at an executable Fireemu binary. Use an absolute path because Go runs tests from the package directory.

```sh
cd sdks/go/fireemu
FIREEMU_TEST_BINARY=/absolute/path/to/fireemu go test -count=1 ./...
```

Without the override, the integration tests look for `target/debug/fireemu` at the repository root and skip if it is missing. Unit tests still run.
