# Fireemu Go Test World SDK

See the [Go module README](fireemu/README.md) for installation and usage.

## Running the SDK integration tests

From the repository root, point `FIREEMU_TEST_BINARY` at an executable Fireemu binary. Use an absolute path because Go runs tests from the package directory.

```sh
cd sdks/go/fireemu
FIREEMU_TEST_BINARY=/absolute/path/to/fireemu go test -count=1 ./...
```

Without the override, the integration tests look for `target/debug/fireemu` at the repository root and skip if it is missing. Unit tests still run.

## Clone a seeded world

After seeding a parent created with `fireemu.Start(t, opts)`, create a clone in each parallel subtest. Register cleanup on the subtest so the parent outlives its clones.

```go
t.Run("isolated", func(t *testing.T) {
    t.Parallel()
    ctx := context.Background()
    child, err := world.Clone(ctx)
    if err != nil {
        t.Fatal(err)
    }
    t.Cleanup(func() {
        if err := child.Close(); err != nil {
            t.Error(err)
        }
    })
    t.Log(child.Endpoints()["firestore"].URL)
    if err := child.ResetState(ctx); err != nil {
        t.Fatal(err)
    }
})
```

Reset restores the state at clone time. If the parent runs Functions, pass `fireemu.CloneOptions{Functions: "none"}` or `fireemu.CloneOptions{Functions: "isolate"}` as the second argument to omit the worker or start a separate one.
