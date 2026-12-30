// swift-tools-version: 6.4
import PackageDescription

// The rest of approachable concurrency is already part of the Swift 6 language mode.
let settings: [SwiftSetting] = [
    .swiftLanguageMode(.v6),
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
    .enableUpcomingFeature("InferIsolatedConformances"),
]

let package = Package(
    name: "SealwaxKit",
    platforms: [.macOS(.v27), .iOS(.v27)],
    products: [.library(name: "SealwaxKit", targets: ["SealwaxKit"])],
    targets: [
        .target(name: "SealwaxKit", swiftSettings: settings),
        .testTarget(name: "SealwaxKitTests", dependencies: ["SealwaxKit"], swiftSettings: settings),
    ]
)
