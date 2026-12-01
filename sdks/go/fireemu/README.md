# Fireemu Go Test World SDK

Lightweight, zero-dependency Go `testing.TB` wrapper for [Fireemu](https://fireemu.github.io/fireemu/) Test Worlds.

## Prerequisites

Install the standalone `fireemu` binary (via Homebrew, Shell installer, Nix, or npm) and ensure `fireemu` is on `PATH` (or set `FIREEMU_BINARY_PATH`).

## Install

```sh
go get github.com/fireemu/fireemu/sdks/go/fireemu
```

## Usage

```go
func TestFirestoreFlow(t *testing.T) {
    world := fireemu.Start(t, fireemu.Options{
        ProjectID:  "demo-app",
        Services:   []string{"auth", "firestore"},
        ClockStart: "2026-01-31T23:59:00Z",
    })
    world.SetEnv(t)

    // Use Firebase Admin Go SDK or cloud.google.com/go/firestore here.
    if _, err := world.ClockAdvance(time.Minute); err != nil {
        t.Fatal(err)
    }
    if err := world.ResetState(); err != nil {
        t.Fatal(err)
    }
}
```
