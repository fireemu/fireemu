# Fireemu Swift Test World SDK

Lightweight, zero-dependency Swift Package (`Foundation` only) for launching isolated [Fireemu](https://fireemu.github.io/) Test Worlds in macOS tests (including iOS Simulator test hosts) and server-side Swift (macOS & Linux).

## Installation (Swift Package Manager)

Add Fireemu to your `Package.swift` dependencies:

```swift
dependencies: [
    .package(url: "https://github.com/fireemu/fireemu", from: "1.1.5"),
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
        clockStart: "2026-01-31T23:59:00Z",
        profile: "strict"
    )
) { world in
    let firestore = world.endpoints["firestore"]!
    _ = try await world.clockAdvance(milliseconds: 60_000)

    // Fork an isolated copy-on-write clone (Sendable, safe from Swift 6 TaskGroups)
    let clone = try await world.clone()
    let cloneFirestore = clone.endpoints["firestore"]!
    try await clone.dispose()

    try await world.resetState()
}
```

## Swift 6 and MainActor

The package requires Swift 5.9 or later. Version 1.1.5 includes the raw JSON API introduced in 1.1.2. With the actor isolation support in this checkout, you can also use dictionary responses directly in a main-actor test.

```swift
import FireemuTesting
import Foundation
import XCTest

final class ClockTests: XCTestCase {
    @MainActor
    func testClock() async throws {
        try await withTestWorld(options: TestWorldOptions(
            clockStart: "2026-01-31T23:59:00Z"
        )) { world in
            _ = try await world.clockAdvance(milliseconds: 60_000)
            _ = try await world.awaitIdle()
            let data = try await world.controlData(method: "GET", path: "/health/ready")
            XCTAssertTrue(try JSONSerialization.jsonObject(with: data) is [String: Any])
        }
    }
}
```

Both the world and its clones accept an optional JSON `Data` body in `controlData` and return the response bytes for decoding on your actor.

## Verifying the SDK

Run these commands from `sdks/swift`. The full `swift test` suite launches mock servers with `/usr/bin/python3`. To run the three tests that need neither Python nor a Fireemu binary, use Swift 6:

```sh
swift test -Xswiftc -swift-version -Xswiftc 6 --filter 'test(AwaitIdleRequestTimeoutCoversTheWait|EndpointParsingAndOptionsDefaults|InvalidBinaryEnvironment)$'
```

For a Python-free live check, compile a small client and point it at an absolute executable path. The mock tests supply their own binary paths, so setting `FIREEMU_BINARY_PATH` alone does not turn them into live tests.

```sh
(
  set -e
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cat > "$tmp/Check.swift" <<'SWIFT'
@main struct Check {
    static func main() async throws {
        try await withTestWorld { world in
            let child = try await world.clone()
            print(child.id)
            try await child.dispose()
        }
    }
}
SWIFT
  swiftc -swift-version 6 Sources/FireemuTesting/TestWorld.swift "$tmp/Check.swift" -o "$tmp/check"
  FIREEMU_BINARY_PATH=/path/to/fireemu "$tmp/check"
)
```
