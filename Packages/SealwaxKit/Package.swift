// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "SealwaxKit",
    platforms: [.macOS(.v26), .iOS(.v26)],
    products: [.library(name: "SealwaxKit", targets: ["SealwaxKit"])],
    targets: [
        .target(name: "SealwaxKit"),
        .testTarget(name: "SealwaxKitTests", dependencies: ["SealwaxKit"]),
    ]
)
