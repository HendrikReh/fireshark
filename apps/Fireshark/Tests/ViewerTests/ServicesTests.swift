import AppKit
import Foundation
import Testing
@testable import FiresharkViewer

@MainActor private func model(_ fixture: String = "services.pcap") async throws -> ViewerModel {
    let model = ViewerModel(cli: cli, defaults: nil)
    let file = fixtures.appending(path: fixture)
    try await model.show(CaptureSession.open(file, using: cli), from: file)
    model.view = .services
    try await eventually { model.services != nil && !model.isSearching }
    return model
}

@MainActor private func groups(_ model: ViewerModel) async throws -> [ServiceGroup] {
    try await eventually { !model.isSearching }
    let services = try #require(model.services)
    return try (0..<services.groups.total).map { try #require(services.groups[$0]) }
}

@MainActor private func entries(_ model: ViewerModel, _ name: String) async throws -> [ServiceEntry] {
    let all = try await groups(model), services = try #require(model.services)
    let at = try #require(all.firstIndex { $0.name == name })
    let total = all[at].totalEntries
    try await eventually { services.entry(0, of: at, total: total) != nil }
    return try (0..<total).map { try #require(services.entry($0, of: at, total: total)) }
}

/// What the outline shows, one line after the other.
@MainActor private struct Lines {
    let controller: ServicesController
    var outline: NSOutlineView { controller.outline }

    init(_ model: ViewerModel) {
        controller = ServicesController(model)
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 1_200, height: 700))
        scroll.documentView = controller.outline
        controller.update()
    }

    func cell(_ column: String, _ row: Int) -> NSTableCellView? {
        let index = outline.column(withIdentifier: .init(column))
        return outline.view(atColumn: index, row: row, makeIfNecessary: true) as? NSTableCellView
    }

    /// The visible texts of a cell.
    func text(_ column: String, _ row: Int) -> String {
        func texts(_ view: NSView) -> [String] {
            if view.isHidden { return [] }
            if let label = view as? NSTextField { return [label.stringValue] }
            return view.subviews.flatMap(texts)
        }
        return cell(column, row).map(texts)?.filter { !$0.isEmpty }.joined(separator: " | ") ?? ""
    }

    var names: [String] { (0..<outline.numberOfRows).map { text("name", $0) } }

    func row(_ name: String) throws -> Int { try #require(names.firstIndex { $0.hasPrefix(name) }) }

    func expand(_ name: String) throws { try outline.expandItem(outline.item(atRow: row(name))) }

    func select(_ row: Int) { outline.selectRowIndexes([row], byExtendingSelection: false) }

    func press(_ key: String) throws {
        let event = NSEvent.keyEvent(
            with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0, windowNumber: 0, context: nil,
            characters: key, charactersIgnoringModifiers: key, isARepeat: false, keyCode: 36)
        try outline.keyDown(with: #require(event))
    }
}

@Test @MainActor func servicesAreThoseOfTheCommand() async throws {
    struct Listed: Decodable {
        struct Group: Decodable {
            let name: String
            let packets, wireBytes, failed, totalEntries: Int
        }
        let groups: [Group]
    }
    let process = Process(), pipe = Pipe()
    process.executableURL = cli
    process.arguments = ["services", "--json", "--sort", "bytes", fixtures.appending(path: "services.pcap").path]
    process.standardOutput = pipe
    try process.run()
    let data = try #require(try pipe.fileHandleForReading.readToEnd())
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    let expected = try decoder.decode(Listed.self, from: data).groups

    let model = try await model()
    model.serviceOptions.sort = .bytes
    let shown = try await groups(model)
    #expect(shown.map(\.name) == expected.map(\.name) && shown.count == 12)
    #expect(shown.map(\.packets) == expected.map(\.packets) && shown.map(\.wireBytes) == expected.map(\.wireBytes))
    #expect(shown.map(\.failed) == expected.map(\.failed) && shown.map(\.totalEntries) == expected.map(\.totalEntries))
    #expect(ServicesView.summary(try #require(model.services)).hasPrefix("12 services · "))
}

@Test @MainActor func theOutlineShowsServicesWithTheirConnections() async throws {
    let lines = Lines(try await model())
    #expect(lines.outline.numberOfRows == 12)
    let api = try lines.row("api.example"), quic = try lines.row("quic.example")
    #expect(lines.text("name", api) == "api.example" && lines.text("facts", api) == "3 connections, 3 DNS lookups")
    #expect(lines.text("duration", api) == "7.154 s" && lines.text("bytes", api) == "3 kB")
    // A guessed name differs in words and in its font, not only in color.
    #expect(lines.text("name", quic) == "quic.example | name from DNS")
    func isItalic(_ row: Int) -> Bool {
        lines.cell("name", row)?.textField?.font?.fontDescriptor.symbolicTraits.contains(.italic) == true
    }
    #expect(isItalic(quic) && !isItalic(api))
    #expect(try lines.text("name", lines.row("198.51.100.40")) == "198.51.100.40 | maybe one.example or two.example")
    #expect(try lines.text("facts", lines.row("www.example")) == "1 failed | · | 1 connection")
    #expect(try lines.text("facts", lines.row("Other traffic")) == "2 packets")
    #expect(try lines.text("duration", lines.row("198.51.100.110")) == "—", "one packet has no duration")
    let time = lines.outline.tableColumn(withIdentifier: .init("first"))?.title
    #expect(time?.hasPrefix("Time (UTC)  08:00:00.000 – 08:00:07.") == true, "\(time ?? "")")
    #expect(lines.cell("first", api)?.accessibilityValue() as? String == "Starts after 2.0 ms, lasts 7.154 s")

    try lines.expand("api.example")
    #expect(lines.outline.numberOfRows == 18)
    try await eventually { !lines.text("name", api + 1).isEmpty }
    #expect(lines.text("name", api + 1) == "DNS lookup | api.example (A)")
    #expect(lines.text("facts", api + 1) == "edge.example.net, 198.51.100.20")
    #expect(lines.text("name", api + 3) == "198.51.100.20:443 | from 192.0.2.10:50001")
    #expect(lines.text("facts", api + 3) == "TLS 1.3" && lines.text("facts", api + 4) == "TLS 1.3, ended by reset")
    try lines.expand("www.example")
    let www = try lines.row("www.example")
    try await eventually { !lines.text("name", www + 1).isEmpty }
    #expect(lines.text("facts", www + 1) == "HTTP 404, 503 | · | HTTP, 4 requests")
}

@Test @MainActor func aSelectedLineShowsItsFirstPacketAndOpensItsPackets() async throws {
    let model = try await model()
    let lines = Lines(model)
    let api = try lines.row("api.example")
    try lines.expand("api.example")
    try await eventually { !lines.text("name", api + 4).isEmpty }
    // The details belong to the view on screen.
    #expect(model.shownPacket == nil && model.selection?.id == 1)
    lines.select(api + 4)
    let first = try #require(model.selectedService?.packet)
    try await eventually { isReady(model, first) }
    #expect(first > 6 && model.shownPacket == first)

    try lines.press("\r")
    #expect(model.view == .packets && model.query.scope?.label == "Connection 192.0.2.10:50002 ↔ 198.51.100.21:8443")
    #expect(model.shownPacket == first && isReady(model, first), "the details must not jump to another packet")
    try await eventually { !model.isSearching }
    #expect(model.total == 6 && model.query.isFiltered && model.selection?.id == first && model.selectedRow == 0)

    // The services view keeps its lines, and the filter applies to it too.
    model.view = .services
    try await eventually { !model.isSearching }
    lines.controller.update()
    #expect(lines.names.count == 2 && lines.outline.selectedRow == 1 && model.services?.summary.connections == 1)
    model.query.scope = nil
    try await eventually { !model.isSearching }
    lines.controller.update()
    #expect(lines.outline.numberOfRows == 18 && lines.outline.selectedRow == api + 4)
    // The service stays in the list, but not the connection that is selected.
    try await eventually { !lines.text("name", api + 3).isEmpty }
    lines.select(api + 3)
    #expect(model.selectedService?.isGroup == false)
    model.query.text = "50002"
    try await eventually { !model.isSearching }
    lines.controller.update()
    #expect(lines.names.first == "api.example" && model.services?.summary.connections == 1)
    #expect(model.selectedService == nil && lines.outline.selectedRow == -1)
    model.query.text = ""
    try await eventually { !model.isSearching }

    // A whole service opens all its packets, even if a filter hid some of them.
    model.serviceOptions.failures = true
    try await eventually { !model.isSearching }
    lines.controller.update()
    #expect(model.selectedService == nil && lines.outline.selectedRow == -1, "a hidden line must not stay selected")
    model.serviceOptions.failures = false
    model.query.protocol = "HTTP"
    try await eventually { !model.isSearching }
    lines.controller.update()
    #expect(lines.names == ["www.example"])
    let service = try #require(model.services?.groups[0])
    let items = lines.controller.items(for: .group(service))
    #expect(items.map(\.title) == ["Show Packets", "", "Copy Name"])
    #expect(NSApplication.shared.sendAction(try #require(items[0].action), to: items[0].target, from: items[0]))
    try await eventually { !model.isSearching }
    #expect(model.total == 12 && model.query.protocol == nil && model.query.scope?.label == "Service www.example")
    // A filter that hides the packet at once leaves no details behind.
    model.view = .services
    try await eventually { !model.isSearching }
    model.selectService(.group(service))
    try await eventually { isReady(model, service.firstFrame) }
    model.showPackets(of: .group(service))
    model.query.text = "nothing has this text"
    try await eventually { !model.isSearching }
    #expect(model.total == 0 && model.shownPacket == nil)
    if case .none = model.detail {} else { Issue.record("details of a hidden packet") }
}

@Test @MainActor func servicesAreSortedAndFilteredWithoutClosingThem() async throws {
    let model = try await model()
    let lines = Lines(model)
    try lines.expand("www.example")
    lines.select(try lines.row("www.example"))
    let bytes = try #require(lines.outline.tableColumn(withIdentifier: .init("bytes"))?.sortDescriptorPrototype)
    #expect(!bytes.ascending)
    lines.outline.sortDescriptors = [bytes]
    #expect(model.serviceOptions.sort == .bytes && !model.serviceOptions.reversed)
    try await eventually { !model.isSearching }
    lines.controller.update()
    #expect(lines.names.first == "api.example" && lines.outline.numberOfRows == 13)
    #expect(lines.outline.selectedRow == (try lines.row("www.example")))
    lines.outline.sortDescriptors = [NSSortDescriptor(key: "name", ascending: false)]
    try await eventually { !model.isSearching }
    lines.controller.update()
    #expect(lines.names.first == "www.example" && model.serviceOptions.reversed)
    // The arrow in the heading shows the order of the list.
    #expect(lines.outline.sortDescriptors.first?.key == "name" && lines.outline.sortDescriptors.first?.ascending == false)

    model.serviceOptions.failures = true
    try await eventually { !model.isSearching }
    lines.controller.update()
    let failed = try await groups(model)
    #expect(failed.count == 6 && failed.allSatisfy { $0.failed == $0.totalEntries })
    #expect(try lines.outline.isItemExpanded(lines.outline.item(atRow: lines.row("www.example"))))
    try lines.outline.collapseItem(lines.outline.item(atRow: lines.row("www.example")))
    model.serviceOptions.failures = false
    try await eventually { !model.isSearching }
    lines.controller.update()
    #expect(lines.outline.numberOfRows == 12, "a closed service stays closed")

    model.query.text = "nothing has this text"
    try await eventually { !model.isSearching }
    lines.controller.update()
    #expect(lines.outline.numberOfRows == 0 && model.services?.groups.total == 0)
}

@Test @MainActor func appsAreOfferedIfTheCaptureNamesThem() async throws {
    #expect(try await model().services?.summary.hasApps == false)
    let model = try await model("apple-history.pcapng")
    #expect(model.services?.summary.hasApps == true)
    let service = try #require(try await groups(model).first)
    model.selectService(.group(service))
    model.openServices = [service.id]
    model.serviceOptions.by = .app
    #expect(model.openServices.isEmpty && model.selectedService == nil, "an app is not the service it replaces")
    let apps = try await groups(model)
    let app = try #require(apps.first { $0.kind == .app && $0.connections > 0 })
    let entry = try #require(try await entries(model, app.name).first { $0.kind == .connection })
    #expect(entry.app == app.name)
    model.showPackets(of: .group(app))
    try await eventually { !model.isSearching }
    #expect(model.total == app.packets && model.query.scope?.label == "App \(app.name)")
}

@Test @MainActor func aNewFileStartsWithItsPackets() async throws {
    let model = try await model()
    model.serviceOptions.failures = true
    model.selectService(.group(try await groups(model)[0]))
    model.open(fixtures.appending(path: "minimal.pcap"))
    try await eventually { model.opening == nil && model.total == 1 && !model.isSearching }
    #expect(model.view == .packets && model.serviceOptions == ServiceOptions() && model.selectedService == nil)
    #expect(model.services == nil && model.openServices.isEmpty)
    try await eventually { isReady(model, 1) }
}

@Test @MainActor func servicesSurviveAStoppedHelper() async throws {
    let model = try await model()
    let lines = Lines(model)
    try lines.expand("api.example")
    lines.select(try lines.row("api.example"))
    let first = try #require(model.session)
    kill(first.helper.processIdentifier, SIGKILL)
    model.serviceOptions.sort = .bytes
    try await eventually { model.session !== first && !model.isSearching && model.opening == nil }
    lines.controller.update()
    #expect(lines.names.first == "api.example" && lines.outline.numberOfRows == 18 && lines.outline.selectedRow == 0)
    #expect(model.view == .services && !model.stopped && model.error == nil)
    let packet = try #require(model.selectedService?.packet)
    try await eventually { isReady(model, packet) }
}

@Test @MainActor func pagesFarAwayAreForgotten() async throws {
    let size = Pages<Int>.size
    let pages = Pages<Int>(total: size * 100, rows: Array(0..<size)) { Array($0) }
    func load(_ numbers: Range<Int>) async throws {
        for page in numbers { try await eventually { pages[page * size] == page * size } }
    }
    try await load(0..<64)
    #expect(pages[0] == 0 && pages[size * 30] == size * 30)
    try await load(64..<65)
    #expect(pages[size * 50] == size * 50, "what is near stays")
    #expect(pages[0] == nil)
    // It comes back when the table asks for it.
    try await load(0..<1)
}

@Test func shortConnectionsStayVisible() {
    func places(_ bars: [[Double]], _ span: Double = 1_000) -> [ClosedRange<CGFloat>] {
        ServiceBarsCell.places(of: bars, span: span, width: 100)
    }
    #expect(places([[0, 1_000]]) == [0...100] && places([[250, 500]]) == [25...50])
    #expect(places([[500, 500]]) == [50...53], "a single packet has no duration")
    #expect(places([[1_000, 1_000]]) == [97...100], "the end of the time is still in the column")
    #expect(places([[0, 0]], 0) == [0...3] && places([]) == [])
}

@Test func timesOfServicesReadNaturally() {
    #expect(shortTime(0.01) == "< 0.1 ms" && shortTime(0) == "0.0 ms")
    #expect(shortTime(0.4) == "0.4 ms" && shortTime(12.3) == "12 ms" && shortTime(7_154) == "7.154 s")
    #expect(clock("2026-12-29T14:13:20.000Z", day: false) == "14:13:20.000")
    #expect(clock("2026-12-29T14:13:20.000Z", day: true) == "2026-12-29 14:13:20.000")
}
