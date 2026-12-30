import Foundation
import Testing
@testable import FiresharkViewer

private let before = fixtures.appending(path: "changes-before.pcapng")
private let after = fixtures.appending(path: "changes-after.pcapng")

/// The later recording is open and compared with the earlier one.
@MainActor private func compared(_ earlier: URL = before, _ later: URL = after, using helper: URL = cli) async throws -> ViewerModel {
    let model = ViewerModel(cli: helper, defaults: nil)
    try await model.show(CaptureSession.open(later, using: cli), from: later)
    model.compare(with: earlier)
    #expect(model.view == .changes && model.comparing == earlier.lastPathComponent)
    try await eventually { model.comparing == nil }
    return model
}

private func copy(_ file: URL, as name: String = "copy.pcapng") throws -> URL {
    let folder = FileManager.default.temporaryDirectory.appending(path: "fireshark-viewer-test-\(UUID())")
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    let copy = folder.appending(path: name)
    try FileManager.default.copyItem(at: file, to: copy)
    return copy
}

@Test @MainActor func changesAreThoseOfTheCommand() async throws {
    struct Listed: Decodable {
        struct Change: Decodable, Equatable { let kind, summary: String; let app, server: String? }
        let limits: [String]
        let changes: [Change]
    }
    let process = Process(), pipe = Pipe()
    process.executableURL = cli
    process.arguments = ["changes", "--json", before.path, after.path]
    process.standardOutput = pipe
    try process.run()
    let expected = try JSONDecoder().decode(Listed.self, from: #require(try pipe.fileHandleForReading.readToEnd()))

    let model = try await compared()
    let list = try #require(model.comparison?.list)
    #expect(list.changes.map { .init(kind: $0.kind.rawValue, summary: $0.summary, app: $0.app, server: $0.server) }
        == expected.changes)
    #expect(list.totalChanges == 10 && list.changes.count == 10 && Set(list.changes.map(\.kind)).count == 4)
    #expect(Array(list.notes.prefix(3)) == expected.limits && list.notes.suffix(2) == [
        "Only in the first recording: Notes Sync (1 connection), Old Tool (1 connection).",
        "Only in the second recording: Local Server (1 connection), Newcomer (1 connection)."
    ])
    let sections = list.sections(matching: "")
    #expect(sections.map(\.app) == ["Chatter", "Notes Sync", "Photo Sync", "Weather", "macOS"])
    #expect(sections.map(\.changes) == [[0, 1, 2, 3, 4], [5], [6], [7], [8, 9]])
    #expect(sections.map(\.updated) == [true, false, false, false, false])
}

@Test @MainActor func mixedAttemptsLeadToTheRefusal() async throws {
    let mixed = fixtures.appending(path: "changes-mixed.pcapng")
    let model = try await compared(before, mixed)
    let change = try #require(model.comparison?.list.changes.first)
    #expect(change.summary == "Of 4 attempts by Chatter to reach log.chatter.example, 1 failed (connection refused) and 3 remain unresolved")
    #expect(change.label == "Chatter, Failed and unresolved, log.chatter.example")
    #expect(change.matches("unresolved") && !change.matches("no longer works"))
    #expect(change.after.facts == "4 connections · 1 failed · 3 unresolved")
    #expect(change.after.evidence.map(\.firstFrame) == [4, 1, 2])
    let refusal = try #require(change.after.evidence.first)
    #expect(refusal.problem == "Connection refused")
    model.showPackets(of: [refusal], .after, label: refusal.label)
    try await eventually { model.view == .packets && !model.isSearching }
    #expect(model.url == mixed && model.total == 2 && model.selection?.id == 4)
}

@Test @MainActor func everyChangeLeadsToItsPacketsInTheRightRecording() async throws {
    let model = try await compared()
    let comparison = try #require(model.comparison)
    for (at, change) in comparison.list.changes.enumerated() {
        #expect(!change.after.evidence.isEmpty, "\(change.summary)")
        for period in [ChangeList.Period.before, .after] where !change[period].evidence.isEmpty {
            model.view = .changes
            model.selectedChange = at
            model.showPackets(of: change, period)
            try await eventually { model.opening == nil && model.view == .packets && !model.isSearching }
            let evidence = change[period].evidence
            #expect(model.url == comparison[period].url && model.error == nil)
            #expect(model.total == evidence.reduce(0) { $0 + $1.packets }, "\(change.summary)")
            #expect(model.selection?.id == evidence.map(\.firstFrame).min() && model.selectedRow == 0)
            #expect(model.query.scope?.label == change.summary)
            // The changes are still there on the way back.
            #expect(model.comparison?.before.url == before && model.shownChange?.summary == change.summary)
        }
    }
    // One connection alone, while the earlier recording is open.
    let refused = try #require(comparison.list.changes.first { $0.kind == .serverFails })
    model.showPackets(of: refused, .before)
    try await eventually { model.opening == nil && model.url == before && !model.isSearching }
    model.showPackets(of: [refused.after.evidence[1]], .after, label: refused.after.evidence[1].label)
    try await eventually { model.opening == nil && model.url == after && !model.isSearching }
    #expect(model.total == 2 && model.selection?.id == 71)
    #expect(model.query.scope?.label == "Connection 192.0.2.10:50008 ↔ 198.51.100.11:443")
}

@Test @MainActor func aComparisonStaysOnlyWithItsRecordings() async throws {
    let model = try await compared()
    // Another earlier recording is compared with the same later one.
    model.open(before)
    try await eventually { model.opening == nil && model.url == before }
    let copy = try copy(before)
    defer { try? FileManager.default.removeItem(at: copy.deletingLastPathComponent()) }
    model.selectedChange = 3
    model.compare(with: copy)
    try await eventually { model.comparing == nil }
    #expect(model.comparison?.before.url == copy && model.comparison?.after.url == after && model.selectedChange == nil)

    model.swapRecordings()
    try await eventually { model.comparing == nil }
    #expect(model.comparison?.before.url == after && model.comparison?.after.url == copy)
    #expect(model.comparison?.list.limits.contains { $0.contains("Check the order of the files.") } == true)

    model.open(fixtures.appending(path: "minimal.pcap"))
    try await eventually { model.opening == nil && model.total == 1 }
    #expect(model.comparison == nil && model.view == .packets)
}

@Test @MainActor func theSearchFindsAppsKindsAndServers() async throws {
    let model = try await compared()
    let list = try #require(model.comparison?.list)
    for (text, changes) in [
        ("chatter", [0, 1, 2, 3, 4]), ("CHATTER metrics", [1]), ("in50005", [1]), ("longer works", [3, 5, 7, 9]),
        ("nsurlsessiond", [8]), ("unencrypted ping", [4]), ("missing", [])
    ] {
        #expect(list.sections(matching: text).flatMap(\.changes) == changes, "\(text)")
    }
    model.selectedChange = 6
    #expect(model.shownChange?.app == "Photo Sync")
    model.query.text = "weather"
    #expect(model.shownChange == nil, "a hidden change must not stay selected")
    model.clearFilters()
    #expect(model.shownChange?.app == "Photo Sync")
}

@Test @MainActor func changesAreDescribedInWords() async throws {
    let changes = try #require(try await compared().comparison?.list.changes)
    #expect(changes[1].label == "Chatter, New server, metrics.co.uk")
    #expect(changes[3].label == "Chatter, No longer works, log.chatter.example")
    #expect(changes[6].label == "Photo Sync, Sends much more")
    #expect(changes[1].notes == [
        "Names: in50004.metrics.co.uk, in50005.metrics.co.uk", "The app was updated between the recordings."
    ])
    #expect(changes[8].notes == ["Names: updates.vendor.example", "Processes: nsurlsessiond"])
    #expect(changes[3].after.facts == "3 connections · 3 failed" && changes[3].before.facts.hasPrefix("1 connection · "))
    #expect(changes[6].after.facts == "1 connection · \(shortSize(5_400_084)) sent · \(shortSize(32_400_504)) per hour")
    #expect(changes[3].after.evidence[0].description == "198.51.100.11:443 · TCP · 2 packets · 108 bytes")
    #expect(changes[3].after.evidence[0].problem == "Connection refused")
    #expect(changes[5].after.evidence[0].description == "DNS lookup sync.notes.example (A) · 2 packets · 156 bytes")
    // Each kind has its own shape and words.
    #expect(Set(Change.Kind.allCases.map(\.symbol)).count == 4 && Set(Change.Kind.allCases.map(\.title)).count == 4)
}

@Test @MainActor func recordingsWithoutChangesOrAppsSaySo() async throws {
    let copy = try copy(after, as: after.lastPathComponent)
    defer { try? FileManager.default.removeItem(at: copy.deletingLastPathComponent()) }
    let same = try #require(try await compared(copy).comparison)
    #expect(same.list.changes.isEmpty && same.list.totalChanges == 0 && same.list.sections(matching: "").isEmpty)
    #expect(same.name(.after) == "smoke/changes-after.pcapng", "files with one name need their folders")
    #expect(same.name(.before) == copy.deletingLastPathComponent().lastPathComponent + "/changes-after.pcapng")

    let list = try #require(try await compared(before, fixtures.appending(path: "services.pcap")).comparison?.list)
    #expect(list.notes.contains {
        $0 == "The second recording does not name apps, so all traffic is compared together, including visited websites."
    })
    #expect(list.before.hasApps && !list.after.hasApps)
    let sections = list.sections(matching: "")
    #expect(sections.count == 1 && sections[0].app == nil && list.changes[0].label.hasPrefix("New server, "))
}

@Test @MainActor func recordingsThatCannotBeComparedAreExplained() async throws {
    let wrong = fixtures.appending(path: "PROVENANCE.md")
    for (earlier, text) in [
        (wrong, "Fireshark cannot read the earlier recording “PROVENANCE.md”.\n\n"
            + "Decoder message: unsupported capture file format"),
        (after, "“changes-after.pcapng” cannot be compared with itself. Choose another recording.")
    ] {
        let model = try await compared(earlier)
        #expect(model.error?.title == "Unable to compare the recordings" && model.error?.text == text)
        #expect(model.comparison == nil && model.view == .changes && model.total == 241)
    }
    let missing = try await compared(fixtures.appending(path: "missing.pcapng"))
    #expect(missing.error?.text.contains("missing.pcapng") == true)

    // A failure or Cancel loses nothing.
    let model = try await compared()
    model.compare(with: wrong)
    try await eventually { model.comparing == nil }
    #expect(model.error != nil && model.comparison?.before.url == before)
    model.error = nil
    model.compare(with: before)
    model.cancelComparison()
    try await Task.sleep(for: .milliseconds(300))
    #expect(model.comparing == nil && model.error == nil && model.comparison?.list.changes.count == 10)
}

@Test @MainActor func packetsOfAChangedRecordingAreNotShown() async throws {
    let copy = try copy(before)
    defer { try? FileManager.default.removeItem(at: copy.deletingLastPathComponent()) }
    let model = try await compared(copy)
    let change = try #require(model.comparison?.list.changes[3])
    let file = try FileHandle(forWritingTo: copy)
    try file.seekToEnd()
    try file.write(contentsOf: Data(contentsOf: before))
    try file.close()
    model.showPackets(of: change, .before)
    try await eventually { model.opening == nil }
    #expect(model.error?.text.hasPrefix("“copy.pcapng” has changed") == true)
    #expect(model.url == after && model.view == .changes && model.shownChange == nil && model.comparison != nil)
}

@Test(.timeLimit(.minutes(1))) @MainActor func manyWarningsDoNotStopAComparison() async throws {
    // One warning for each of many frames that cannot be decoded fills the pipe.
    let script = FileManager.default.temporaryDirectory.appending(path: "fireshark-viewer-test-\(UUID()).sh")
    defer { try? FileManager.default.removeItem(at: script) }
    try """
        #!/bin/sh
        yes 'warning: packet 1: decode error' | head -n 20000 >&2
        exec '\(cli.path)' "$@"
        """.write(to: script, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
    #expect(try await compared(using: script).comparison?.list.changes.count == 10)
    let wrong = try await compared(fixtures.appending(path: "PROVENANCE.md"), using: script)
    #expect(wrong.error?.text.hasSuffix("Decoder message: unsupported capture file format") == true)
}
