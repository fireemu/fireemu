// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "FireemuTesting",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "FireemuTesting",
            targets: ["FireemuTesting"]
        ),
    ],
    targets: [
        .target(
            name: "FireemuTesting",
            path: "sdks/swift/Sources/FireemuTesting"
        ),
        .testTarget(
            name: "FireemuTestingTests",
            dependencies: ["FireemuTesting"],
            path: "sdks/swift/Tests/FireemuTestingTests"
        ),
    ]
)
