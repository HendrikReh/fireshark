import Foundation
import SwiftUI
import Testing
@testable import FiresharkViewer

@Test func appearanceChoices() {
    #expect(Appearance.system.scheme == nil)
    #expect(Appearance.light.scheme == .light)
    #expect(Appearance.dark.scheme == .dark)
    for value in Appearance.allCases {
        #expect(Appearance(rawValue: value.rawValue) == value)
    }
}

@Test @MainActor func iconSwitchUsesEffectiveSchemeAndPersistsTheChoice() throws {
    let suite = "fireshark-viewer-test-\(UUID())"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    func preference() -> AppStorage<Appearance> {
        AppStorage(wrappedValue: .system, Appearance.key, store: defaults)
    }
    let choice = preference()
    #expect(choice.wrappedValue == .system)
    #expect(choice.wrappedValue.toggled(in: .dark) == .light)
    choice.wrappedValue = choice.wrappedValue.toggled(in: .light)
    #expect(preference().wrappedValue == .dark)
    choice.wrappedValue = choice.wrappedValue.toggled(in: .light)
    #expect(preference().wrappedValue == .light)
    #expect(choice.wrappedValue.toggled(in: .dark) == .dark)
}

private let root = URL(filePath: #filePath).deletingLastPathComponent()
    .appending(path: "../../../..").standardizedFileURL
private let cli = root.appending(path: "target/release/fireshark")
private let fixtures = root.appending(path: "fixtures/smoke")

@Test func nativeSummariesAndSearch() async throws {
    let capture = try await Capture.read(fixtures.appending(path: "apple-history.pcapng"), using: cli)
    #expect(capture.packets.count == 9)
    #expect(!capture.truncated && capture.diagnostics.warningCount == 0)
    let packet = try #require(capture.packets.first)
    #expect(packet.index == 1 && packet.process == "Resolver")
    #expect(packet.matches("resolver") && packet.matches("DNS") && packet.matches("192.0.2.10"))
    #expect(!packet.matches("missing-process"))
    #expect(packet.matches("dns 192.0.2.10") && !packet.matches("dns 443"))
    // An unclear process record is explained, but never searched or shown as a name.
    let conflicting = capture.packets[7]
    #expect(conflicting.process == nil && conflicting.frame?.process?.label == "Conflicting records")
    let pcap = try await Capture.read(fixtures.appending(path: "minimal.pcap"), using: cli)
    #expect(pcap.packets.first?.protocol == "TCP")
}

@Test func overflowAndDiagnosticsAreVisible() async throws {
    let preview = try await Capture.read(fixtures.appending(path: "apple-history.pcapng"), using: cli, limit: 3)
    #expect(preview.truncated && preview.packets.count == 3)
    #expect(preview.diagnostics.warningCount == 0)
    let mixed = try await Capture.read(fixtures.appending(path: "mixed-interfaces.pcapng"), using: cli)
    #expect(mixed.diagnostics.warningCount > 0 && !mixed.packets.isEmpty)
    #expect(mixed.diagnostics.warnings.allSatisfy { $0.hasPrefix("packet ") })
    await #expect(throws: Capture.Failure.unreadable("unsupported capture file format")) {
        try await Capture.read(fixtures.appending(path: "PROVENANCE.md"), using: cli)
    }
    await #expect(throws: Capture.Failure.invalidFile) {
        try await Capture.read(fixtures, using: cli)
    }
}

@Test func diagnosticsStayBounded() {
    var found = Diagnostics()
    for index in 0..<250 { found.add("warning: packet \(index): bad") }
    found.add("error: stopped")
    #expect(found.warningCount == 250 && found.warnings.count == Diagnostics.limit)
    #expect(found.failure == "stopped")
}

@Test func packetDetailCarriesLayersAndBytes() async throws {
    let file = fixtures.appending(path: "apple-history.pcapng")
    let detail = try await Capture.detail(5, of: file, using: cli)
    #expect(detail.layers.map(\.name) == ["Ethernet", "IPv4", "TCP", "TLS"])
    #expect(detail.data.count == detail.length && detail.data.prefix(2) == [0x00, 0x11])
    #expect(detail.layers[1].range == 14..<34)
    #expect(detail.layers[1].summary == "192.0.2.10 → 198.51.100.20")
    #expect(detail.layers[2].summary == "49152 → 443  ACK, PSH")
    #expect(detail.text.contains("Server name (SNI): example.com"))
    await #expect(throws: Capture.Failure.self) {
        try await Capture.detail(99, of: file, using: cli)
    }
}

@Test func wifiFramesListAddressesAndExplainThemselves() async throws {
    let file = fixtures.appending(path: "wifi-ppp.pcapng")
    let capture = try await Capture.read(file, using: cli)
    #expect(capture.packets.count == 13 && capture.diagnostics.warningCount == 1)
    let beacon = capture.packets[0]
    #expect(beacon.protocol == "802.11" && beacon.involves("02:00:00:00:00:01"))
    #expect(!beacon.involves("02:00:00:00:00:02"))
    #expect(capture.packets[4].source.isEmpty && capture.packets[4].destination == "02:00:00:00:00:02")
    let detail = try await Capture.detail(4, of: file, using: cli)
    #expect(detail.layers.map(\.name) == ["802.11"])
    #expect(detail.layers[0].summary == "02:00:00:00:00:02 → 02:00:00:00:00:03  To DS")
    #expect(detail.text.contains("Encrypted"))
}

@Test func hexLinesAlignAndHighlight() {
    let data = Array("ABCDEFGHIJKLMNOPQR".utf8)
    let full = String(HexView.line(0, data: data, highlight: nil).characters)
    let short = String(HexView.line(1, data: data, highlight: 16..<18).characters)
    #expect(full == "0000  41 42 43 44 45 46 47 48  49 4a 4b 4c 4d 4e 4f 50  ABCDEFGHIJKLMNOP")
    #expect(short.hasPrefix("0010  51 52 ") && short.hasSuffix(" QR"))
    #expect(short.distance(from: short.startIndex, to: short.firstIndex(of: "Q")!) == full.count - 16)
    let marked = HexView.line(1, data: data, highlight: 16..<18).runs.filter { $0.backgroundColor != nil }
    #expect(!marked.isEmpty)
}

@Test func elapsedTimeReadsNaturally() {
    #expect(elapsed(1.6908) == "1.691 s")
    #expect(elapsed(304) == "5 min 4 s")
    #expect(elapsed(3725) == "1 h 2 min 5 s")
}

@MainActor private func model(_ fixture: String = "apple-history.pcapng") async throws -> ViewerModel {
    let model = ViewerModel(cli: cli, defaults: nil)
    let file = fixtures.appending(path: fixture)
    model.show(try await Capture.read(file, using: cli), from: file)
    return model
}

@MainActor private func eventually(_ done: () -> Bool) async throws {
    for _ in 0..<500 where !done() { try await Task.sleep(for: .milliseconds(10)) }
    #expect(done())
}

@Test @MainActor func openingSelectsAndDecodesTheFirstPacket() async throws {
    let model = try await model()
    #expect(model.overview == "9 packets · 6 conversations · 5 min 4 s")
    #expect(model.protocols.first == ProtocolCount(name: "TCP", count: 5))
    #expect(model.protocols.map(\.name) == ["TCP", "DNS", "QUIC", "TLS"])
    #expect(model.selection == 1)
    try await eventually { if case .ready(let detail) = model.detail { detail.index == 1 } else { false } }
    // Stepping quickly must settle on the last packet, not on a slower earlier one.
    for index in 2...6 { model.selection = index }
    try await eventually { if case .ready(let detail) = model.detail { detail.index == 6 } else { false } }
}

@Test @MainActor func filtersCombineSortAndClear() async throws {
    let model = try await model()
    model.protocolName = "TCP"
    #expect(model.rows.map(\.index) == [3, 4, 6, 8, 9])
    #expect(model.selection == nil, "a hidden packet must not stay selected")
    model.search = "tracehelper"
    #expect(model.rows.map(\.index) == [3, 6] && model.isFiltered)
    model.clearFilters()
    #expect(model.rows.count == 9 && !model.isFiltered)
    model.order = [KeyPathComparator(\Packet.length, order: .reverse)]
    #expect(model.rows.first?.index == 5)
}

@Test @MainActor func addressFilterMatchesWholeAddresses() async throws {
    let model = try await model("fuzz-2006-06-26-2594.pcap")
    model.search = "192.168.1.1"
    #expect(model.rows.count == 346, "typed text also finds 192.168.1.112")
    model.search = ""
    model.address = "192.168.1.1"
    #expect(model.rows.count == 341 && model.isFiltered)
    model.protocolName = "ARP"
    #expect(!model.rows.isEmpty && model.rows.allSatisfy { $0.protocol == "ARP" })
    model.clearFilters()
    #expect(model.address == nil && model.rows.count == 691)
    // With a port, only that port matches.
    model.address = "192.168.1.2:2712"
    #expect(model.rows.map(\.index) == [6, 7, 8, 9])
    model.showConversation(of: try #require(model.rows.first))
    #expect(model.address == nil && model.rows.map(\.index) == [6])
}

@Test @MainActor func addressFilterHandlesIPv6() async throws {
    let model = try await model("ipv6-hop-tcp.pcap")
    let packet = try #require(model.rows.first)
    #expect(packet.source == "[2001:db8::1]:51514")
    #expect(packet.involves("[2001:db8::1]") && packet.involves("[2001:db8::1]:51514"))
    #expect(!packet.involves("[2001:db8::1]:5") && !packet.involves("[2001:db8::]"))
}

@Test @MainActor func conversationReplacesOtherFilters() async throws {
    let model = try await model()
    model.search = "tls"
    let packet = try #require(model.rows.first)
    model.showConversation(of: packet)
    #expect(model.search.isEmpty && model.rows.map(\.index) == [3, 5, 6])
    #expect(model.selection == packet.index)
    #expect(model.conversationLabel == "192.0.2.10:49152 ↔ 198.51.100.20:443")
}

@Test @MainActor func failedAndCancelledLoadsKeepTheCurrentCapture() async throws {
    let model = try await model()
    model.open(fixtures.appending(path: "PROVENANCE.md"))
    try await eventually { model.error != nil }
    #expect(model.opening == nil && model.capture?.packets.count == 9)
    model.error = nil
    model.open(fixtures.appending(path: "minimal.pcap"))
    model.cancelOpening()
    try await Task.sleep(for: .milliseconds(300))
    #expect(model.opening == nil && model.error == nil && model.capture?.packets.count == 9)
    // The last file opened wins.
    model.open(fixtures.appending(path: "ppa-synscan.pcapng"))
    model.open(fixtures.appending(path: "minimal.pcap"))
    try await eventually { model.opening == nil }
    #expect(model.url?.lastPathComponent == "minimal.pcap" && model.error == nil)
}

@Test @MainActor func issuesFilterShowsOnlyMarkedPackets() async throws {
    #expect(try await model().issueCount == 0)
    let model = try await model("udp-headers.pcapng")
    #expect(model.issueCount > 0 && model.issueCount < model.rows.count)
    model.issuesOnly = true
    #expect(model.rows.count == model.issueCount && model.rows.allSatisfy { $0.hasIssues == true })
    model.clearFilters()
    #expect(!model.issuesOnly)
}

@Test @MainActor func recentCapturesSurviveRelaunch() async throws {
    let suite = "fireshark-viewer-test-\(UUID())"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let first = ViewerModel(cli: cli, defaults: defaults)
    for name in ["minimal.pcap", "ppa-synscan.pcapng", "minimal.pcap", "PROVENANCE.md"] {
        first.open(fixtures.appending(path: name))
        try await eventually { first.opening == nil }
    }
    // Most recent first, without duplicates or files that failed to open.
    let names = ["minimal.pcap", "ppa-synscan.pcapng"]
    #expect(first.recents.map(\.lastPathComponent) == names)
    let second = ViewerModel(cli: cli, defaults: defaults)
    #expect(second.recents.map(\.lastPathComponent) == names)
    second.clearRecents()
    #expect(ViewerModel(cli: cli, defaults: defaults).recents.isEmpty)
}

@Test func aboutShowsTheRecordedBuild() async throws {
    let commit = String(repeating: "a1", count: 20)
    var info = BuildInfo(["FiresharkReleaseVersion": "1.0.0-rc.1", "FiresharkGitCommit": commit])
    #expect(info.commit == commit && !info.modified)
    #expect(info.details().contains { $0.name == "Commit" && $0.value == commit.prefix(12) })
    info.decoder = try await Capture.helperVersion(cli)
    #expect(info.report.hasPrefix("Fireshark\nVersion: 1.0.0-rc.1\nCommit: \(commit)\nDecoder: fireshark "))

    let modified = BuildInfo(["FiresharkGitCommit": commit + "-dirty"])
    #expect(modified.commit == commit && modified.report.contains("\(commit) with local changes"))
    #expect(BuildInfo([:]).report.contains("Commit: Not recorded"))
}

@Test func builtAppRecordsItsCommitAndMatchingVersion() async throws {
    let contents = root.appending(path: "target/Fireshark.app/Contents")
    let data = try Data(contentsOf: contents.appending(path: "Info.plist"))
    let plist = try #require(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    let info = BuildInfo(plist)
    #expect(info.commit?.count == 40 && info.copyright.contains("Hendrik Reh"))
    let decoder = try await Capture.helperVersion(contents.appending(path: "Helpers/fireshark"))
    #expect(decoder == "fireshark \(info.version)")
}
