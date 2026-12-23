// swift-tools-version: 6.2.3
import PackageDescription

let package = Package(
    name: "FiresharkMCPTests",
    platforms: [.macOS(.v26)],
    dependencies: [
        .package(url: "https://github.com/modelcontextprotocol/swift-sdk.git", exact: "1.0.0"),
    ],
    targets: [
        .testTarget(
            name: "InteropTests",
            dependencies: [
                .product(name: "MCP", package: "swift-sdk"),
            ]
        )
    ]
)
