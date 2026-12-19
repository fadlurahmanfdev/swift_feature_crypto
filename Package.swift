// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "CryptoVault",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(name: "CryptoVault", targets: ["CryptoVault"]),
    ],
    targets: [
        .target(
            name: "CryptoVault",
            path: "CryptoVault"
        ),
        .testTarget(
            name: "CryptoVaultTests",
            dependencies: ["CryptoVault"],
            path: "Tests/CryptoVaultTests"
        ),
    ]
)
