// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FiresharkViewer",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "FiresharkViewer"),
        .testTarget(name: "ViewerTests", dependencies: ["FiresharkViewer"])
    ]
)
