// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Paqetiyoos",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(name: "Paqetiyoos", path: "Sources/Paqetiyoos")
    ]
)
