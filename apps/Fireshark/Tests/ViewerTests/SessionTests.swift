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

@Test func reportsSkippedCaptureFrames() async throws {
    let source = root.appending(path: "fixtures/smoke/mixed-interfaces.pcapng")
    let session = try await CaptureSession.open(source, using: packagedHelpers())
    let packets = try await session.packets(offset: 0, limit: 10)
    #expect(session.skippedFrames == 1)
    #expect(packets.map(\.index) == [0, 1, 2, 3])
    #expect(packets.map(\.number) == [1, 2, 4, 5])
    await session.close()
}

private func checkPages(_ session: CaptureSession, against cli: Capture, size: Int) async throws {
    #expect(!cli.truncated)
    #expect(session.packetCount == cli.packets.count)
    var packets: [Packet] = []
    for offset in stride(from: 0, to: cli.packets.count, by: size) {
        let page = try await session.page(offset: offset, size: size, query: "")
        packets += page.packets
        #expect(page.hasNext == (packets.count < cli.packets.count))
    }
    #expect(packets.count == cli.packets.count)
    for (row, reference) in zip(packets, cli.packets) {
        #expect(row.frame == reference.frame)
        #expect(row.timestamp == reference.timestamp)
        #expect(row.protocol == reference.protocol)
        #expect(row.source == reference.source)
        #expect(row.destination == reference.destination)
        #expect(row.length == reference.length)
    }
}

@Test func packagedSummariesMatchCLIOnSmokeCaptures() async throws {
    let helpers = try packagedHelpers()
    let sources = try FileManager.default.contentsOfDirectory(
        at: root.appending(path: "fixtures/smoke"), includingPropertiesForKeys: nil
    ).filter { ["pcap", "pcapng"].contains($0.pathExtension) }
    #expect(!sources.isEmpty)
    // Keep only one helper running for this sweep, including malformed and mixed-link fixtures.
    for source in sources {
        let cli = try await Capture.read(source, using: helpers.cli)
        let session = try await CaptureSession.open(source, using: helpers)
        try await checkPages(session, against: cli, size: 250)
        if let row = try await session.page(offset: 0, size: 1, query: "").packets.first {
            let detail = try await session.details(for: row)
            #expect(detail.frame == cli.packets.first?.frame)
        }
        await session.close()
    }
}

@Test func pagedSnapshotMatchesCLIWhenSourceChanges() async throws {
    let helpers = try packagedHelpers()
    let cli = try await Capture.read(sample, using: helpers.cli)
    let url = FileManager.default.temporaryDirectory.appending(path: "offline \(UUID()).pcapng")
    try FileManager.default.copyItem(at: sample, to: url)
    defer { try? FileManager.default.removeItem(at: url) }
    let session = try await CaptureSession.open(url, using: helpers)
    try Data("file replaced".utf8).write(to: url, options: .atomic)

    try await checkPages(session, against: cli, size: 2)
    let first = try await session.page(offset: 0, size: 1, query: "reSOLver")
    let next = try await session.page(offset: 1, size: 1, query: "reSOLver")
    #expect(first.hasNext && !next.hasNext)
    #expect(first.packets.map(\.number) == [1])
    #expect(next.packets.map(\.number) == [2])
    let row = try #require(next.packets.first)
    let detail = try await session.details(for: row)
    #expect(detail.frame == cli.packets[1].frame)
    #expect(detail.layers.contains { $0.type.lowercased() == "dns" })
    await #expect(throws: SessionFailure.invalidResponse) {
        try await session.page(offset: 0, size: 1_000, query: "DNS")
    }
    await session.close()
}

@Test @MainActor func navigationCancellationAndExplicitReopen() async throws {
    let model = ViewerModel(helpers: try packagedHelpers(), pageSize: 2)
    defer { model.close() }
    model.open(sample)
    #expect(model.loading)
    await model.operation?.value
    let original = try #require(model.session)
    model.move(forward: true)
    await model.operation?.value
    #expect(model.page?.rangeDescription == "3–4")
    model.selection = model.page?.packets.first?.id
    await model.inspection?.value
    #expect(model.detail?.frame.frameNumber == 3)
    model.move(forward: false)
    await model.operation?.value
    #expect(model.page?.offset == 0)
    #expect(model.detail == nil)
    model.setSearch("no match")
    model.setSearch("Resolver")
    await model.operation?.value
    #expect(model.page?.packets.map(\.number) == [1, 2])
    #expect(model.page?.hasNext == false)
    #expect(model.session === original)
    model.setSearch("TCP")
    let pending = model.operation
    model.cancel()
    await pending?.value
    #expect(model.search == "Resolver")
    #expect(model.page?.query == "Resolver")
    #expect(!model.loading)

    await original.close()
    model.setSearch("")
    await model.operation?.value
    #expect(model.needsReopen)
    #expect(model.error == SessionFailure.expired.localizedDescription)
    #expect(model.page?.query == "Resolver")
    model.reopen()
    await model.operation?.value
    let restarted = try #require(model.session)
    #expect(restarted !== original)
    #expect(!model.needsReopen && model.error == nil)
    restarted.interrupt()
    model.move(forward: true)
    await model.operation?.value
    #expect(model.needsReopen)
    #expect(model.error == SessionFailure.disconnected.localizedDescription)
    #expect(model.page?.offset == 0)
    model.reopen()
    await model.operation?.value
    #expect(model.packetCount == 9)
    #expect(!model.needsReopen && model.error == nil)

    model.open(sample)
    let opening = model.operation
    model.cancel()
    await opening?.value
    #expect(model.page == nil && model.session == nil)
    #expect(!model.loading && model.filename.isEmpty)
}

private func repeatedCapture(frames: Int) throws -> URL {
    let fixture = try Data(contentsOf: root.appending(path: "fixtures/smoke/minimal.pcap"))
    var data = Data(fixture.prefix(24)) // pcap global header followed by one complete record
    let record = fixture.dropFirst(24)
    for _ in 0..<frames { data.append(record) }
    let url = FileManager.default.temporaryDirectory.appending(path: "\(UUID()).pcap")
    try data.write(to: url)
    return url
}

@Test func sessionCanReachBeyondTheLegacyPreview() async throws {
    let url = try repeatedCapture(frames: 10_251)
    defer { try? FileManager.default.removeItem(at: url) }
    let session = try await CaptureSession.open(url, using: packagedHelpers())
    let page = try await session.page(offset: 10_000, size: 250, query: "")
    #expect(page.packets.first?.number == 10_001)
    #expect(page.packets.last?.number == 10_250)
    #expect(page.hasNext)
    let last = try await session.page(offset: 10_250, size: 250, query: "TCP")
    #expect(last.packets.map(\.number) == [10_251])
    #expect(!last.hasNext)
    let row = try #require(last.packets.first)
    let detail = try await session.details(for: row)
    #expect(detail.frame.recordOffset == 24 + 10_250 * 70)
    await session.close()
}

@Test @MainActor func oversizedCaptureUsesBoundedPreview() async throws {
    let url = try repeatedCapture(frames: 100_001)
    defer { try? FileManager.default.removeItem(at: url) }
    let model = ViewerModel(helpers: try packagedHelpers())
    defer { model.close() }
    model.open(url)
    await model.operation?.value
    #expect(model.error == nil)
    #expect(model.isPreview && model.session == nil)
    #expect(model.packetCount == 10_000)
    #expect(model.page?.rangeDescription == "1–250")
    model.move(forward: true)
    await model.operation?.value
    #expect(model.page?.packets.first?.number == 251)
}

@Test func cancellingPreviewInterruptsASilentHelper() async throws {
    let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    let helper = directory.appending(path: "silent-preview")
    let ready = directory.appending(path: "silent-preview.ready")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    // Simulate a decoder that has started but hasn't emitted a single summary.
    let script = """
        #!/bin/sh
        : > "$0.ready"
        exec /bin/sleep 10
        """
    try Data(script.utf8).write(to: helper)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)
    let read = Task { try await Capture.read(sample, using: helper) }
    defer { read.cancel() }
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while !FileManager.default.fileExists(atPath: ready.path), ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(10))
    }
    try #require(FileManager.default.fileExists(atPath: ready.path))
    read.cancel()
    await #expect(throws: CancellationError.self) { try await read.value }
    #expect(ContinuousClock.now < deadline)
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
