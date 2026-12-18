// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "CredentialVault",
    platforms: [.macOS(.v14)],
    dependencies: [
        // Terminal view for the in-app vault shell. MIT licence.
        .package(url: "https://github.com/migueldeicaza/SwiftTerm", from: "1.2.0"),
    ],
    targets: [
        .executableTarget(
            name: "CredentialVault",
            dependencies: [.product(name: "SwiftTerm", package: "SwiftTerm")],
            path: "Sources/CredentialVault"
        ),
        .testTarget(
            name: "CredentialVaultTests",
            dependencies: ["CredentialVault"],
            path: "Tests/CredentialVaultTests"
        ),
    ]
)
