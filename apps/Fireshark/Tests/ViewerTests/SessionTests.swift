import Foundation
import Testing
@testable import FiresharkViewer

private let root = URL(filePath: #filePath).deletingLastPathComponent()
    .appending(path: "../../../..").standardizedFileURL
private let sample = root.appending(path: "fixtures/smoke/apple-history.pcapng")
private let contents = root.appending(path: "target/Fireshark.app/Contents")

private func packagedHelpers() throws -> ViewerHelpers {
    let plist = try PropertyListSerialization.propertyList(
        from: Data(contentsOf: contents.appending(path: "Info.plist")), format: nil)
    let version = try #require((plist as? [String: Any])?["FiresharkReleaseVersion"] as? String)
    return ViewerHelpers(directory: contents.appending(path: "Helpers"), version: version)
}

@Test func packagedClientNegotiatesBeforeOpeningACapture() async throws {
    let helpers = try packagedHelpers()
    let session = try await CaptureSession.open(sample, using: helpers)
    #expect(session.packetCount == 9)
    #expect(session.skippedFrames == 0)
    let first = try await session.packets(offset: 0, limit: 1)
    #expect(first.first?.process == "Resolver")
    #expect(first.first?.index == 0)
    #expect(first.first?.number == 1)
    await session.close()
    await session.close()
    await #expect(throws: SessionFailure.expired) {
        try await session.packets(offset: 0, limit: 1)
    }
}

@Test func rejectsMissingOrMismatchedHelpers() async throws {
    let helpers = try packagedHelpers()
    let wrong = ViewerHelpers(directory: helpers.directory, version: "0.0.0")
    // This regular file is an invalid capture. The version check must fail before open_capture.
    await #expect(throws: SessionFailure.incompatible) {
        try await CaptureSession.open(root.appending(path: "README.md"), using: wrong)
    }
    await #expect(throws: SessionFailure.unavailable) {
        try await CaptureSession.open(sample, using: ViewerHelpers(directory: root, version: helpers.version))
    }
    await #expect(throws: Capture.Failure.invalidFile) {
        try await CaptureSession.open(root, using: helpers)
    }
    await #expect(throws: Capture.Failure.unreadable) {
        try await CaptureSession.open(root.appending(path: "README.md"), using: helpers)
    }
}
