// swift-tools-version: 6.2.3
import PackageDescription

let package = Package(
    name: "FiresharkViewer",
    platforms: [.macOS(.v26)],
    targets: [
        .executableTarget(name: "FiresharkViewer"),
        .testTarget(name: "ViewerTests", dependencies: ["FiresharkViewer"])
    ]
)
