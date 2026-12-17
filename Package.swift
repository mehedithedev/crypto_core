// swift-tools-version:5.10
// VaultCore: all encryption for the vault. Apple frameworks only, no dependencies.
import PackageDescription

let package = Package(
    name: "VaultCore",
    platforms: [.iOS("18.0"), .macOS(.v14)],
    products: [
        .library(name: "VaultCore", targets: ["VaultCore"]),
    ],
    targets: [
        .target(name: "VaultCore"),
        .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore"]),
    ]
)
