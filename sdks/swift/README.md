# Fireemu Swift Test World SDK

Lightweight, zero-dependency Swift Package (`Foundation` only) for launching isolated [Fireemu](https://fireemu.github.io/fireemu/) Test Worlds in macOS tests (including iOS Simulator test hosts) and server-side Swift.

## Prerequisites

Install the standalone `fireemu` binary (via Homebrew, Shell installer, or Nix) and ensure `fireemu` is on `PATH` (or set `FIREEMU_BINARY_PATH`).

## Usage

```swift
import FireemuTesting

try await withTestWorld(
    options: TestWorldOptions(
        projectId: "demo-app",
        services: ["auth", "firestore"],
        clockStart: "2026-01-31T23:59:00Z"
    )
) { world in
    let firestore = world.endpoints["firestore"]!
    _ = try await world.clockAdvance(milliseconds: 60_000)
    try await world.resetState()
}
```
