import AppKit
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
let cli = root.appending(path: "target/release/fireshark")
let fixtures = root.appending(path: "fixtures/smoke")

private func open(_ fixture: String) async throws -> CaptureSession {
    try await CaptureSession.open(fixtures.appending(path: fixture), using: cli)
}

@Test func sessionsListAndSearchPackets() async throws {
    let session = try await open("apple-history.pcapng")
    #expect(session.capture.packets == 9)
    #expect(!session.capture.truncated && session.capture.skipped == 0 && session.capture.damage == nil)
    #expect(try await session.find(Query()).total == 9)
    let packets = try await session.rows(0..<100)
    #expect(packets.map(\.index) == Array(1...9))
    #expect(packets.first?.process == "Resolver")
    // An unclear process record is explained, but never searched or shown as a name.
    #expect(packets[7].process == nil && packets[7].frame?.process?.label == "Conflicting records")
    for (text, total) in [("resolver", 2), ("DNS", 2), ("dns 192.0.2.10", 2), ("dns 443", 0), ("missing", 0)] {
        #expect(try await session.find(Query(text: text)).total == total, "\(text)")
    }
}

@Test func skippedDamagedAndUnreadableFilesAreExplained() async throws {
    let mixed = try await open("mixed-interfaces.pcapng").capture
    #expect(mixed.skipped > 0 && mixed.packets > 0)
    #expect(mixed.warnings.count == mixed.skipped && mixed.warnings.allSatisfy { $0.hasPrefix("packet ") })
    await #expect(throws: CaptureSession.Failure.unreadable("unsupported capture file format")) {
        try await open("PROVENANCE.md")
    }
    await #expect(throws: CaptureSession.Failure.invalidFile) {
        try await CaptureSession.open(fixtures, using: cli)
    }
    let file = try temporaryFile()
    defer { try? FileManager.default.removeItem(at: file) }
    let whole = try Data(contentsOf: fixtures.appending(path: "fuzz-2006-06-26-2594.pcap"))
    try whole.prefix(60_000).write(to: file)
    let cut = try await CaptureSession.open(file, using: cli).capture
    #expect(cut.packets == 392 && cut.damage?.hasSuffix("unexpected end of file") == true)
}

private func temporaryFile() throws -> URL {
    FileManager.default.temporaryDirectory.appending(path: "fireshark-viewer-test-\(UUID()).pcap")
}

/// The 691 packets of a mixed sample over and over.
private func longCapture(_ times: Int) throws -> URL {
    let sample = try Data(contentsOf: fixtures.appending(path: "fuzz-2006-06-26-2594.pcap"))
    var data = sample.prefix(24)
    for _ in 0..<times { data.append(sample[24...]) }
    let file = try temporaryFile()
    try data.write(to: file)
    return file
}

@Test func packetDetailCarriesLayersAndBytes() async throws {
    let session = try await open("apple-history.pcapng")
    let detail = try await session.detail(5)
    #expect(detail.layers.map(\.name) == ["Ethernet", "IPv4", "TCP", "TLS"])
    #expect(detail.data.count == detail.length && detail.data.prefix(2) == [0x00, 0x11])
    #expect(detail.layers[1].range == 14..<34)
    #expect(detail.layers[1].summary == "192.0.2.10 → 198.51.100.20")
    #expect(detail.layers[2].summary == "49152 → 443  ACK, PSH")
    #expect(detail.text.contains("Server name (SNI): example.com"))
    // A request that cannot be answered does not end the session.
    await #expect(throws: CaptureSession.Failure.refused("packet 99 is not in this capture")) {
        try await session.detail(99)
    }
    #expect(try await session.detail(1).index == 1)
}

@Test func wifiFramesListAddressesAndExplainThemselves() async throws {
    let session = try await open("wifi-ppp.pcapng")
    #expect(session.capture.packets == 13 && session.capture.skipped == 1)
    #expect(try await session.find(Query(address: "02:00:00:00:00:01")).total > 0)
    let packets = try await session.rows(0..<1)
    #expect(packets.first?.index == 1 && packets.first?.protocol == "802.11")
    _ = try await session.find(Query())
    let acknowledgment = try await session.rows(4..<5)[0]
    #expect(acknowledgment.source.isEmpty && acknowledgment.destination == "02:00:00:00:00:02")
    let detail = try await session.detail(4)
    #expect(detail.layers.map(\.name) == ["802.11"])
    #expect(detail.layers[0].summary == "02:00:00:00:00:02 → 02:00:00:00:00:03  To DS")
    #expect(detail.text.contains("Encrypted"))
}

/// Rows that are completely visible below the heading.
@MainActor private func shown(_ table: NSTableView) -> ClosedRange<Int> {
    guard let clip = table.enclosingScrollView?.contentView else { return -1...(-1) }
    var area = clip.bounds
    area.origin.y += clip.contentInsets.top
    area.size.height -= clip.contentInsets.top
    let rows = (0..<table.numberOfRows).filter { area.contains(table.rect(ofRow: $0)) }
    return (rows.first ?? -1)...(rows.last ?? -1)
}

@Test @MainActor func theTableShowsThePacketsAroundTheSelectedOne() async throws {
    let model = try await model("fuzz-2006-06-26-2594.pcap")
    let size = NSRect(x: 0, y: 0, width: 900, height: 300)
    for row in [0, 300, 690] {
        if model.packet(at: row) == nil { try await eventually { model.packet(at: row) != nil } }
        model.select(row)
        // SwiftUI fills a new table before it has a size, on opening and after a restart.
        let controller = PacketTableController(model)
        let table = controller.table
        let scroll = NSScrollView(frame: .zero)
        scroll.documentView = table
        let window = NSWindow(contentRect: size, styleMask: [.titled], backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.contentView?.addSubview(scroll)
        controller.update()
        try await Task.sleep(for: .milliseconds(20))
        scroll.frame = size
        window.layoutIfNeeded()
        table.viewWillDraw()
        let around = max(row - 2, 0)...min(row + 2, 690)
        #expect(shown(table).contains(around.lowerBound) && shown(table).contains(around.upperBound), "\(row)")

        // The same after a jump in a list that is already on screen.
        table.scrollRowToVisible(row == 0 ? 690 : 0)
        model.query.sort.append(.init(column: .time))
        try await eventually { !model.isSearching }
        controller.update()
        #expect(shown(table).contains(around.lowerBound) && shown(table).contains(around.upperBound), "\(row)")
    }
}

@Test @MainActor func hexLinesAlignAndHighlight() {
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
    try await model.show(CaptureSession.open(file, using: cli), from: file)
    return model
}

/// Every packet in the list, once it matches the filters.
@MainActor private func rows(_ model: ViewerModel) async throws -> [Packet] {
    try await eventually { !model.isSearching }
    var packets: [Packet] = []
    for row in 0..<model.total {
        try await eventually { model.packet(at: row) != nil }
        packets.append(try #require(model.packet(at: row)))
    }
    return packets
}

@MainActor private func numbers(_ model: ViewerModel) async throws -> [Int] {
    try await rows(model).map(\.index)
}

@MainActor func isReady(_ model: ViewerModel, _ number: Int) -> Bool {
    if case .ready(let detail) = model.detail { detail.index == number } else { false }
}

@MainActor func eventually(_ done: () -> Bool) async throws {
    for _ in 0..<500 where !done() { try await Task.sleep(for: .milliseconds(10)) }
    #expect(done())
}

@Test @MainActor func openingSelectsAndDecodesTheFirstPacket() async throws {
    let model = try await model()
    #expect(model.capture?.summary == "9 packets · 6 conversations · 5 min 4 s")
    #expect(model.capture?.protocols.first == ProtocolCount(name: "TCP", count: 5))
    #expect(model.capture?.protocols.map(\.name) == ["TCP", "DNS", "QUIC", "TLS"])
    #expect(model.selection?.id == 1 && model.selectedRow == 0)
    try await eventually { isReady(model, 1) }
    // Stepping quickly must settle on the last packet, not on a slower earlier one.
    for row in 1...5 { model.select(row) }
    try await eventually { isReady(model, 6) }
}

@Test @MainActor func filtersCombineSortAndClear() async throws {
    let model = try await model()
    model.query.protocol = "TCP"
    #expect(try await numbers(model) == [3, 4, 6, 8, 9])
    #expect(model.selection == nil, "a hidden packet must not stay selected")
    model.query.text = "tracehelper"
    #expect(try await numbers(model) == [3, 6] && model.query.isFiltered)
    model.select(1)
    model.clearFilters()
    #expect(try await numbers(model) == Array(1...9) && !model.query.isFiltered)
    #expect(model.selection?.id == 6 && model.selectedRow == 5, "the selected packet moves with its row")
    model.query.sort = [.init(column: .bytes, descending: true)]
    #expect(try await numbers(model).first == 5)
    // Typing quickly must end with the list for the last text.
    for text in ["d", "dn", "dns", "dns x", "dns"] { model.query.text = text }
    #expect(try await numbers(model) == [1, 2])
}

@Test @MainActor func addressFilterMatchesWholeAddresses() async throws {
    let model = try await model("fuzz-2006-06-26-2594.pcap")
    model.query.text = "192.168.1.1"
    #expect(try await rows(model).count == 346, "typed text also finds 192.168.1.112")
    model.query.text = ""
    model.query.address = "192.168.1.1"
    #expect(try await rows(model).count == 341 && model.query.isFiltered)
    model.query.protocol = "ARP"
    let packets = try await rows(model)
    #expect(!packets.isEmpty && packets.allSatisfy { $0.protocol == "ARP" })
    model.clearFilters()
    #expect(try await rows(model).count == 691)
    // With a port, only that port matches.
    model.query.address = "192.168.1.2:2712"
    #expect(try await numbers(model) == [6, 7, 8, 9])
    model.showConversation(of: try #require(model.packet(at: 0)))
    #expect(try await numbers(model) == [6] && model.query.address == nil)
}

@Test @MainActor func addressFilterHandlesIPv6() async throws {
    let model = try await model("ipv6-hop-tcp.pcap")
    let total = model.total
    #expect(model.packet(at: 0)?.source == "[2001:db8::1]:51514")
    for (address, matches) in [
        ("[2001:db8::1]", true), ("[2001:db8::1]:51514", true), ("[2001:db8::1]:5", false), ("[2001:db8::]", false)
    ] {
        model.query.address = address
        #expect(try await rows(model).count == (matches ? total : 0), "\(address)")
    }
}

@Test @MainActor func conversationReplacesOtherFilters() async throws {
    let model = try await model()
    model.query.text = "tls"
    let packet = try #require(try await rows(model).first)
    model.showConversation(of: packet)
    #expect(try await numbers(model) == [3, 5, 6] && model.query.text.isEmpty)
    #expect(model.selection?.id == packet.id && model.selectedRow == 1)
    #expect(model.conversationLabel == "192.0.2.10:49152 ↔ 198.51.100.20:443")
}

@Test @MainActor func failedAndCancelledLoadsKeepTheCurrentCapture() async throws {
    let model = try await model()
    model.open(fixtures.appending(path: "PROVENANCE.md"))
    try await eventually { model.error != nil }
    #expect(model.opening == nil && model.total == 9 && !model.stopped)
    model.error = nil
    model.open(fixtures.appending(path: "minimal.pcap"))
    model.cancelOpening()
    try await Task.sleep(for: .milliseconds(300))
    #expect(model.opening == nil && model.error == nil && model.total == 9)
    // The last file opened wins.
    model.open(fixtures.appending(path: "ppa-synscan.pcapng"))
    model.open(fixtures.appending(path: "minimal.pcap"))
    try await eventually { model.opening == nil }
    #expect(model.url?.lastPathComponent == "minimal.pcap" && model.error == nil)
}

@Test @MainActor func issuesFilterShowsOnlyMarkedPackets() async throws {
    #expect(try await model().capture?.issues == 0)
    let model = try await model("udp-headers.pcapng")
    let issues = try #require(model.capture?.issues)
    #expect(issues > 0 && issues < model.total)
    model.query.issuesOnly = true
    let packets = try await rows(model)
    #expect(packets.count == issues && packets.allSatisfy { $0.hasIssues == true })
}

@Test @MainActor func longCapturesAreListedAndSearchedToTheEnd() async throws {
    let file = try longCapture(44)
    defer { try? FileManager.default.removeItem(at: file) }
    let model = ViewerModel(cli: cli, defaults: nil)
    model.open(file)
    try await eventually { model.opening == nil }
    #expect(model.error == nil && model.total == 30_404)
    // The table asks for a row far away and hears when it is there.
    var loaded: Range<Int>?
    model.rowsLoaded = { loaded = $0 }
    #expect(model.packet(at: 30_403) == nil)
    try await eventually { loaded != nil }
    #expect(loaded == 30_400..<30_404 && model.packet(at: 30_403)?.index == 30_404)
    #expect(model.packet(at: 30_404) == nil && model.packet(at: -1) == nil)
    // Selecting a row before it is loaded decodes it as soon as it arrives.
    model.select(20_000)
    try await eventually { isReady(model, 20_001) }
    // The app once listed and searched only the first 10,000 packets.
    model.query.address = "192.168.1.2:2712"
    let last = 43 * 691
    #expect(try await numbers(model).suffix(4) == [last + 6, last + 7, last + 8, last + 9])
    #expect(model.total == 4 * 44)
    model.select(4 * 44 - 1)
    model.clearFilters()
    try await eventually { !model.isSearching }
    #expect(model.selectedRow == last + 8 && model.packet(at: last + 8)?.index == last + 9)

    // A row that is on screen before it is loaded gets its text later.
    let controller = PacketTableController(model)
    let table = controller.table
    let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 900, height: 300))
    scroll.documentView = table
    controller.update()
    let number = table.column(withIdentifier: .init("number"))
    func text(_ row: Int) -> String? {
        (table.view(atColumn: number, row: row, makeIfNecessary: true) as? NSTableCellView)?.textField?.stringValue
    }
    table.scrollRowToVisible(10_001)
    #expect(text(10_000) == "")
    try await eventually { model.packet(at: 10_000) != nil }
    let cell = table.view(atColumn: number, row: 10_000, makeIfNecessary: false) as? NSTableCellView
    #expect(cell?.textField?.stringValue == "10001")

    // ARP packets belong to no conversation.
    try await eventually { model.packet(at: 3) != nil }
    let arp = try #require(model.packet(at: 3))
    #expect(arp.protocol == "ARP" && controller.items(for: arp).first?.isEnabled == false)
}

@Test @MainActor func aStoppedHelperIsStartedAgainOnce() async throws {
    let model = try await model()
    model.query.protocol = "TCP"
    _ = try await rows(model)
    model.select(2)
    try await eventually { isReady(model, 6) }

    let first = try #require(model.session)
    kill(first.helper.processIdentifier, SIGKILL)
    model.query.text = "tracehelper"
    try await eventually {
        if case .failed = model.detail { Issue.record("the restart is not an error for the user") }
        return model.session !== first && !model.isSearching && model.opening == nil
    }
    #expect(try await numbers(model) == [3, 6] && model.query.protocol == "TCP")
    #expect(model.selection?.id == 6 && !model.stopped && model.error == nil)
    model.select(0)
    try await eventually { isReady(model, 3) }

    // A second time may be the fault of the file, so the user decides.
    let second = try #require(model.session)
    kill(second.helper.processIdentifier, SIGKILL)
    model.select(1)
    try await eventually { if case .failed = model.detail { true } else { false } }
    #expect(model.stopped && model.session === second && model.total == 2)
    model.readAgain()
    try await eventually { !model.stopped && !model.isSearching && isReady(model, 6) }
    #expect(try await numbers(model) == [3, 6] && model.selection?.id == 6)
}

@Test @MainActor func aChangedFileStartsOverAndAMissingOneSaysSo() async throws {
    let file = try temporaryFile()
    defer { try? FileManager.default.removeItem(at: file) }
    try FileManager.default.copyItem(at: fixtures.appending(path: "fuzz-2006-06-26-2594.pcap"), to: file)
    let model = ViewerModel(cli: cli, defaults: nil)
    try await model.show(CaptureSession.open(file, using: cli), from: file)
    try await eventually { isReady(model, 1) }
    model.query.protocol = "DNS"
    _ = try await rows(model)

    // The bytes on disk are no longer those of the list.
    var data = try Data(contentsOf: file)
    for index in 24..<data.count { data[index] ^= 0xff }
    let handle = try FileHandle(forWritingTo: file)
    try handle.write(contentsOf: data)
    model.select(0)
    try await eventually { if case .failed = model.detail { true } else { false } }
    guard case .failed(let reason) = model.detail else { return }
    #expect(reason == "The capture file has changed since it was opened." && !model.stopped)

    try handle.truncate(atOffset: 0)
    try handle.seek(toOffset: 0)
    try handle.write(contentsOf: Data(contentsOf: fixtures.appending(path: "minimal.pcap")))
    try handle.close()
    model.readAgain()
    try await eventually { model.opening == nil && isReady(model, 1) }
    #expect(model.total == 1 && !model.query.isFiltered && !model.stopped)

    try FileManager.default.removeItem(at: file)
    #expect(model.session != nil)
    model.readAgain()
    try await eventually { model.error != nil }
    #expect(model.stopped && model.total == 1, "the list stays, with a way to try again")
    // Even if the packet was still on its way.
    let session = try #require(model.session)
    kill(session.helper.processIdentifier, SIGKILL)
    model.select(nil)
    model.select(0)
    try await eventually { if case .failed = model.detail { true } else { false } }
}

@Test @MainActor func aHelperThatCannotBeStartedAgainIsReported() async throws {
    let file = try temporaryFile()
    try FileManager.default.copyItem(at: fixtures.appending(path: "fuzz-2006-06-26-2594.pcap"), to: file)
    let model = ViewerModel(cli: cli, defaults: nil)
    try await model.show(CaptureSession.open(file, using: cli), from: file)
    try await eventually { isReady(model, 1) }
    try FileManager.default.removeItem(at: file)
    kill(try #require(model.session).helper.processIdentifier, SIGKILL)
    model.select(1)
    try await eventually { model.error != nil }
    #expect(model.stopped && model.opening == nil && model.total == 691)
    if case .failed = model.detail {} else { Issue.record("the packet will not come") }
}

@Test(arguments: [true, false])
@MainActor func cancellingALoadStartsAStoppedHelperAgain(selecting: Bool) async throws {
    // This helper never gets to the end of one of the files.
    let script = try temporaryFile()
    defer { try? FileManager.default.removeItem(at: script) }
    try """
        #!/bin/sh
        case "$4" in */minimal.pcap) exec sleep 60 ;; esac
        exec '\(cli.path)' "$@"
        """.write(to: script, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
    let model = ViewerModel(cli: script, defaults: nil)
    let file = fixtures.appending(path: "apple-history.pcapng")
    try await model.show(CaptureSession.open(file, using: script), from: file)
    try await eventually { isReady(model, 1) }

    let first = try #require(model.session)
    model.open(fixtures.appending(path: "minimal.pcap"))
    kill(first.helper.processIdentifier, SIGKILL)
    if selecting {
        model.select(4)
        try await eventually { if case .loading = model.detail { true } else { false } }
    } else {
        model.query.protocol = "TLS"
        try await eventually { !model.isSearching }
    }
    #expect(model.opening != nil && model.session === first)
    model.cancelOpening()
    try await eventually {
        model.session !== first && model.opening == nil && !model.isSearching && (!selecting || isReady(model, 5))
    }
    #expect(!model.stopped && model.total == (selecting ? 9 : 1))
}

@Test func theHelperEndsWithItsSession() async throws {
    var session: CaptureSession? = try await open("minimal.pcap")
    let helper = try #require(session?.helper.processIdentifier)
    #expect(kill(helper, 0) == 0)
    session = nil
    for _ in 0..<500 where kill(helper, 0) == 0 { try await Task.sleep(for: .milliseconds(10)) }
    #expect(kill(helper, 0) != 0)
}

@Test @MainActor func theTableFollowsTheModelAndTheUser() async throws {
    let model = try await model()
    let controller = PacketTableController(model)
    let table = controller.table
    func text(_ column: String, _ row: Int) -> String? {
        let index = table.column(withIdentifier: .init(column))
        return (table.view(atColumn: index, row: row, makeIfNecessary: true) as? NSTableCellView)?.textField?.stringValue
    }
    controller.update()
    #expect(table.numberOfRows == 9 && table.selectedRow == 0)
    #expect(text("number", 4) == "5" && text("protocol", 4) == "TLS" && text("process", 4) == "TraceHelper")
    #expect(text("time", 4) == "00:00:03.000" && text("process", 7) == "Conflicting records")

    // Clicks on a row and on a column heading reach the model.
    table.selectRowIndexes([4], byExtendingSelection: false)
    #expect(model.selection?.id == 5)
    table.sortDescriptors = [NSSortDescriptor(key: "bytes", ascending: false)]
    #expect(model.query.sort == [.init(column: .bytes, descending: true)])
    try await eventually { !model.isSearching }
    controller.update()
    #expect(text("number", 0) == "5" && table.selectedRow == 0, "the selection follows its packet")

    let packet = try #require(model.packet(at: 0))
    let items = controller.items(for: packet)
    #expect(items[0].isEnabled)
    #expect(items.map(\.title) == [
        "Show Conversation", "Show Only TLS", "", "Filter by 192.0.2.10:49152", "Filter by 198.51.100.20:443",
        "", "Copy Source", "Copy Destination"
    ])
    let filter = items[4]
    #expect(NSApplication.shared.sendAction(try #require(filter.action), to: filter.target, from: filter))
    #expect(model.query.address == "198.51.100.20:443")
    try await eventually { !model.isSearching }
    controller.update()
    #expect(table.numberOfRows == model.total && model.total < 9)

    // The arrow in the heading shows the order of the list.
    model.query.sort = [.init(column: .time, descending: true)]
    try await eventually { !model.isSearching }
    controller.update()
    #expect(table.sortDescriptors.map(\.key) == ["time"] && table.sortDescriptors.first?.ascending == false)
}

@Test @MainActor func recentCapturesStayInMemory() async throws {
    let suite = "fireshark-viewer-test-\(UUID())"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    defaults.set([fixtures.appending(path: "minimal.pcap").path], forKey: "recentCaptures")
    let first = ViewerModel(cli: cli, defaults: defaults)
    #expect(first.recents.isEmpty)
    #expect(defaults.object(forKey: "recentCaptures") == nil)
    for name in ["minimal.pcap", "ppa-synscan.pcapng", "minimal.pcap", "PROVENANCE.md"] {
        first.open(fixtures.appending(path: name))
        try await eventually { first.opening == nil }
    }
    // Most recent first, without duplicates or files that failed to open.
    let names = ["minimal.pcap", "ppa-synscan.pcapng"]
    #expect(first.recents.map(\.lastPathComponent) == names)
    let second = ViewerModel(cli: cli, defaults: defaults)
    #expect(second.recents.isEmpty)
    #expect(defaults.object(forKey: "recentCaptures") == nil)
    first.clearRecents()
    #expect(first.recents.isEmpty)
    #expect(ViewerModel(cli: cli, defaults: defaults).recents.isEmpty)
}

@Test func aboutShowsTheRecordedBuild() async throws {
    let commit = String(repeating: "a1", count: 20)
    var info = BuildInfo(["FiresharkReleaseVersion": "1.0.0-rc.1", "FiresharkGitCommit": commit])
    #expect(info.commit == commit && !info.modified)
    #expect(info.details().contains { $0.name == "Commit" && $0.value == commit.prefix(12) })
    info.decoder = try await CaptureSession.helperVersion(cli)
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
    let decoder = try await CaptureSession.helperVersion(contents.appending(path: "Helpers/fireshark"))
    #expect(decoder == "fireshark \(info.version)")
}
