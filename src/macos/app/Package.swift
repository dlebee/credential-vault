// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "CredentialVault",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "CredentialVault", path: "Sources/CredentialVault")
    ]
)
