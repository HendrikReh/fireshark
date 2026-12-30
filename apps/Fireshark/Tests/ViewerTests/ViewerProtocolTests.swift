import Foundation
import Testing
@testable import FiresharkViewer

private func scriptedHelper(_ body: String) throws -> URL {
    let script = FileManager.default.temporaryDirectory.appending(path: "fireshark-\(UUID()).sh")
    try ("#!/bin/sh\nset -eu\nread -r offer\n" + body + "\n")
        .write(to: script, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
    return script
}

private let sample = fixtures.appending(path: "apple-history.pcapng")

@Test(arguments: [
    #"{"protocol_version":2,"capability":"browse","result_version":1}"#,
    #"{"protocol_version":1,"capability":"changes","result_version":1}"#,
    #"{"protocol_version":1,"capability":"browse","result_version":2}"#,
    #"{"overview":{}}"#
])
func incompatibleHelpersCannotOpenACapture(selection: String) async throws {
    let script = try scriptedHelper("echo '\(selection)'")
    defer { try? FileManager.default.removeItem(at: script) }
    await #expect(throws: CaptureSession.Failure.incompatible) {
        try await CaptureSession.open(sample, using: script)
    }
}

@Test func comparisonChecksItsOwnCapability() async throws {
    let script = try scriptedHelper(#"echo '{"protocol_version":1,"capability":"browse","result_version":1}'"#)
    defer { try? FileManager.default.removeItem(at: script) }
    await #expect(throws: CaptureSession.Failure.incompatible) {
        try await Comparison.read(sample, fixtures.appending(path: "minimal.pcap"), using: script)
    }
}

@Test func switchedResultVersionIsRejectedAfterNegotiation() async throws {
    let script = try scriptedHelper("""
        echo '{"protocol_version":1,"capability":"browse","result_version":1}'
        echo '{"result_version":2,"result":{"progress":{"packets":1,"bytes":42,"total_bytes":100}}}'
        """)
    defer { try? FileManager.default.removeItem(at: script) }
    await #expect(throws: CaptureSession.Failure.incompatible) {
        try await CaptureSession.open(sample, using: script) { _ in Issue.record("unexpected progress") }
    }
}

@Test @MainActor func cancellationDuringNegotiationStopsTheChild() async throws {
    let pidFile = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    let script = try scriptedHelper("echo $$ > '\(pidFile.path)'\nexec sleep 60")
    defer {
        try? FileManager.default.removeItem(at: script)
        try? FileManager.default.removeItem(at: pidFile)
    }
    let task = Task { try await CaptureSession.open(sample, using: script) }
    defer { task.cancel() }
    func readPID() -> Int32? {
        guard let text = try? String(contentsOf: pidFile, encoding: .utf8) else { return nil }
        return Int32(text.trimmingCharacters(in: .newlines))
    }
    try await eventually { readPID() != nil }
    let pid = try #require(readPID())
    task.cancel()
    await #expect(throws: CancellationError.self) { try await task.value }
    try await eventually { kill(pid, 0) != 0 }
}

@Test func replacedPathInvalidatesAnOpenPacketList() async throws {
    let copy = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: copy) }
    let bytes = try Data(contentsOf: sample)
    try bytes.write(to: copy)
    let session = try await CaptureSession.open(copy, using: cli)
    _ = try await session.find(Query())
    try bytes.write(to: copy, options: .atomic)
    let changed = CaptureSession.Failure.refused("the capture file has changed since it was opened")
    await #expect(throws: changed) { try await session.rows(0..<1) }
    await #expect(throws: changed) { try await session.detail(1) }
}

@Test func translatedAndReorderedFieldsPreserveCollapsedSummaries() async throws {
    let session = try await CaptureSession.open(sample, using: cli)
    let detail = try await session.detail(5)
    for layer in detail.layers {
        let translated = layer.fields.reversed().map {
            PacketDetail.Field(id: $0.id, name: "Übersetzung", values: $0.values)
        }
        let copy = PacketDetail.Layer(name: "Schicht", offset: nil, length: nil, fields: translated)
        #expect(!layer.summary.isEmpty)
        #expect(copy.summary == layer.summary)
    }
    let fallback = PacketDetail.Layer(name: "Custom", offset: nil, length: nil, fields: [
        .init(id: "viewer.primary", name: "Source", values: ["first"]),
        .init(id: "viewer.secondary", name: "Destination", values: ["second"])
    ])
    #expect(fallback.summary == "first · second")
}

@Test @MainActor func recoveryNegotiatesAgainAndKeepsTheLastGoodList() async throws {
    let script = try scriptedHelper(#"echo '{"protocol_version":1,"capability":"browse","result_version":42}'"#)
    defer { try? FileManager.default.removeItem(at: script) }
    let model = ViewerModel(cli: script, defaults: nil)
    let original = try await CaptureSession.open(sample, using: cli)
    try await model.show(original, from: sample)
    try await eventually { isReady(model, 1) }
    let total = model.total
    original.helper.stop()
    model.select(1)
    try await eventually { model.error != nil && model.opening == nil }
    #expect(model.error?.text == CaptureSession.Failure.incompatible.localizedDescription)
    #expect(model.session === original && model.stopped && model.total == total)
}
