# Fireemu Swift Test World SDK

Lightweight, zero-dependency Swift Package (`Foundation` only) for launching isolated [Fireemu](https://fireemu.github.io/) Test Worlds in macOS tests (including iOS Simulator test hosts) and server-side Swift (macOS & Linux).

## Installation (Swift Package Manager)

Add Fireemu to your `Package.swift` dependencies:

```swift
dependencies: [
    .package(url: "https://github.com/fireemu/fireemu", from: "1.0.5"),
],
targets: [
    .testTarget(
        name: "MyAppTests",
        dependencies: [
            .product(name: "FireemuTesting", package: "fireemu"),
        ]
    ),
]
```

## Prerequisites

Install the standalone `fireemu` binary (via npm, Homebrew, Shell installer, or GitHub Releases) and ensure `fireemu` is on `PATH` (or set `FIREEMU_BINARY_PATH`).

## Usage

```swift
import FireemuTesting

try await withTestWorld(
    options: TestWorldOptions(
        projectId: "demo-app",
        services: ["auth", "firestore"],
        profile: "strict",
        clockStart: "2026-01-31T23:59:00Z"
    )
) { world in
    let firestore = world.endpoints["firestore"]!
    _ = try await world.clockAdvance(milliseconds: 60_000)

    // Fork an isolated copy-on-write clone (Sendable, safe from Swift 6 TaskGroups)
    let clone = try await world.clone()
    defer { Task { try? await clone.dispose() } }
    let cloneFirestore = clone.endpoints["firestore"]!

    try await world.resetState()
}
```
