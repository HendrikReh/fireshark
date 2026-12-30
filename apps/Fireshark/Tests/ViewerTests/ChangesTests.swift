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
    let sections = list.firstPage.sections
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
    model.query.text = "unresolved"
    try await eventually { model.changePage?.totalMatches == 1 }
    model.query.text = "no longer works"
    try await eventually { model.changePage?.totalMatches == 0 }
    model.clearFilters()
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
    for (text, changes) in [
        ("chatter", [0, 1, 2, 3, 4]), ("CHATTER metrics", [1]), ("in50005", [1]), ("longer works", [3, 5, 7, 9]),
        ("nsurlsessiond", [8]), ("unencrypted ping", [4]), ("missing", [])
    ] {
        model.query.text = text
        try await eventually { !model.isSearching }
        #expect(model.changePage?.positions == changes, "\(text)")
    }
    model.clearFilters()
    model.selectedChange = 6
    #expect(model.shownChange?.app == "Photo Sync")
    model.query.text = "weather"
    #expect(model.shownChange == nil, "a hidden change must not stay selected")
    try await eventually { model.changePage?.text == "weather" }
    #expect(model.shownChange == nil)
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
    #expect(same.list.changes.isEmpty && same.list.totalChanges == 0 && same.list.firstPage.sections.isEmpty)
    #expect(same.name(.after) == "smoke/changes-after.pcapng", "files with one name need their folders")
    #expect(same.name(.before) == copy.deletingLastPathComponent().lastPathComponent + "/changes-after.pcapng")

    let list = try #require(try await compared(before, fixtures.appending(path: "services.pcap")).comparison?.list)
    #expect(list.notes.contains {
        $0 == "The second recording does not name apps, so all traffic is compared together, including visited websites."
    })
    #expect(list.before.hasApps && !list.after.hasApps)
    let sections = list.firstPage.sections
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
    #expect(model.url == after && model.view == .changes && model.shownChange == nil && model.comparison == nil)
}

@Test @MainActor func aSearchChecksBothRecordingsEvenWhenTheFirstPageWasCached() async throws {
    for changed in [before, after] {
        let replacement = try copy(changed)
        defer { try? FileManager.default.removeItem(at: replacement.deletingLastPathComponent()) }
        let model = try await compared(changed == before ? replacement : before, changed == after ? replacement : after)
        model.selectedChange = 1
        model.query.text = "metrics"
        try Data(contentsOf: changed).write(to: replacement, options: .atomic)
        try await eventually { !model.isSearching }
        #expect(model.error?.text.contains("has changed") == true)
        #expect(model.changePage == nil && model.comparison == nil && model.shownChange == nil)
    }
}

@Test @MainActor func replacingAnIdleRecordingRetiresTheDisplayedComparison() async throws {
    let earlier = try copy(before)
    defer { try? FileManager.default.removeItem(at: earlier.deletingLastPathComponent()) }
    let model = try await compared(earlier)
    model.selectedChange = 1
    #expect(model.shownChange != nil)
    try Data(contentsOf: after).write(to: earlier, options: .atomic)
    try await eventually { model.comparison == nil }
    #expect(model.changePage == nil && model.shownChange == nil)
    #expect(model.error?.text.contains("has changed") == true)
}

@Test @MainActor func cancellingOrReplacingASearchCannotPublishStaleRows() async throws {
    let model = try await compared()
    model.query.text = "missing"
    #expect(model.changePage == nil)
    model.query.text = "metrics"
    try await eventually { !model.isSearching }
    #expect(model.changePage?.positions == [1])
    model.query.text = "weather"
    model.cancelComparison()
    try await Task.sleep(for: .milliseconds(250))
    #expect(model.changePage?.positions == Array(0..<10) && model.query.text.isEmpty)
    #expect(model.error == nil)
}

@Test @MainActor func lateAndIncompleteRepliesCannotReportNoMatches() async throws {
    let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    let script = folder.appending(path: "helper.sh")
    let received = folder.appending(path: "received")
    let release = folder.appending(path: "release")
    // Hold a real in-flight request until the test has cancelled it. The
    // second reply advertises a match but omits the corresponding row.
    try """
        #!/bin/sh
        set -eu
        read -r offer
        echo '{"protocol_version":1,"capability":"changes","result_version":1}'
        printf '{"result_version":1,"result":%s}\\n' "$('\(cli.path)' changes --json -- '\(before.path)' '\(after.path)')"
        read -r request
        touch '\(received.path)'
        tries=0
        while [ ! -f '\(release.path)' ]; do
            tries=$((tries+1))
            [ "$tries" -lt 500 ] || exit 1
            sleep 0.02
        done
        echo '{"result_version":1,"result":{"total_matches":0,"positions":[],"changes":[]}}'
        read -r request
        echo '{"result_version":1,"result":{"total_matches":1,"positions":[],"changes":[]}}'
        """.write(to: script, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
    let model = try await compared(using: script)
    model.query.text = "missing"
    try await eventually { FileManager.default.fileExists(atPath: received.path) }
    model.cancelComparison()
    try Data().write(to: release)
    #expect(model.changePage?.totalMatches == 10)
    model.query.text = "metrics"
    try await eventually { !model.isSearching }
    #expect(model.changePage == nil && model.error != nil)
}

@Test(.timeLimit(.minutes(1))) @MainActor func searchReachesBeyondTheFirstThousandChanges() async throws {
    let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    // Each pcapng section uses a different seven-byte process name. Each
    // contributes five changes, with the same server names in every section.
    func expanded(_ url: URL) throws -> URL {
        let original = try Data(contentsOf: url)
        let file = folder.appending(path: url.lastPathComponent)
        var capture = Data()
        for index in 0..<204 {
            var section = original
            while let range = section.range(of: Data("Chatter".utf8)) {
                section.replaceSubrange(range, with: String(format: "App%04d", index).utf8)
            }
            capture.append(section)
        }
        try capture.write(to: file)
        return file
    }
    let model = try await compared(expanded(before), expanded(after))
    let first = try #require(model.changePage)
    #expect(first.totalMatches > 1000 && first.hasNext && first.changes.count == Comparison.pageSize)
    #expect(first.changes.allSatisfy { $0.app != "App0203" })
    model.showChangePage(at: 1000)
    try await eventually { !model.isSearching }
    let last = try #require(model.changePage)
    #expect(last.offset == 1000 && last.end == first.totalMatches && last.isPartial && !last.hasNext)
    let index = try #require(last.changes.firstIndex { $0.app == "App0203" && $0.server == "metrics.co.uk" })
    model.selectedChange = last.positions[index]
    model.query.text = "app0203 METRICS"
    #expect(model.changePage == nil && model.shownChange == nil)
    try await eventually { !model.isSearching }
    let found = try #require(model.changePage)
    #expect(found.positions == [last.positions[index]] && found.totalMatches == 1 && !found.isPartial)
    #expect(model.shownChange?.summary == last.changes[index].summary)
    model.query.text = "missing-app"
    try await eventually { !model.isSearching }
    #expect(model.changePage?.totalMatches == 0 && model.shownChange == nil)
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
