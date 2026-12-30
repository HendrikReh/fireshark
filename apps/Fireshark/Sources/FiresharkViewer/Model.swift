import AppKit
import SwiftUI

@MainActor
final class ViewerModel: ObservableObject {
    enum Detail {
        case none, loading, ready(PacketDetail), failed(String)
    }

    enum ViewKind: String, CaseIterable { case packets, services, changes }

    struct Problem {
        let title: String
        let text: String
    }

    @Published private(set) var session: CaptureSession?
    @Published private(set) var url: URL?
    @Published private(set) var opening: String?
    @Published private(set) var progress: CaptureSession.Progress?
    /// Set only when a load takes long enough to notice, so small files do not flash.
    @Published private(set) var showsProgress = false
    /// The decoder stopped more than once. The list keeps what it has.
    @Published private(set) var stopped = false
    @Published private(set) var recents: [URL] = []
    @Published var choosing = false
    /// The file to choose is an earlier recording, not one to open.
    @Published private(set) var choosesEarlier = false
    @Published var searching = false
    @Published var error: Problem?

    @Published var view = ViewKind.packets {
        didSet {
            guard view != oldValue else { return }
            if view == .changes {
                resumeChanges()
            } else if oldValue == .changes {
                cancelPage()
            }
            refresh()
            loadDetail()
        }
    }
    @Published var query = Query() {
        didSet {
            guard query != oldValue else { return }
            if view == .changes {
                if query.text != oldValue.text { showChangePage(at: 0) }
            } else {
                refresh()
            }
        }
    }
    /// The packet list. Every new list is a new object.
    @Published private(set) var packets = Pages<Packet>(total: 0) { _ in nil }
    @Published private(set) var selectedRow: Int?
    @Published private(set) var selection: Packet? {
        didSet { if selection?.id != oldValue?.id, view == .packets { loadDetail() } }
    }
    @Published private(set) var conversationLabel: String?
    @Published private(set) var detail = Detail.none
    /// Layers the user expanded or collapsed, by name, so the choice holds
    /// while stepping through packets.
    @Published var layerChoices: [String: Bool] = [:]

    @Published var serviceOptions = ServiceOptions() {
        didSet {
            guard serviceOptions != oldValue else { return }
            if serviceOptions.by != oldValue.by {
                openServices = []
                selectedService = nil
            }
            refresh()
        }
    }
    /// The services of the packet list, while their view is open.
    @Published private(set) var services: ServiceTree?
    @Published private(set) var selectedService: ServiceSelection? {
        didSet { if selectedService?.packet != oldValue?.packet, view == .services { loadDetail() } }
    }
    /// The IDs of the groups that show their entries.
    var openServices: Set<Int> = []

    /// Stays while one of its recordings is open.
    @Published private(set) var comparison: Comparison? {
        didSet {
            oldValue?.stop()
            observations = []
            guard let comparison else { return }
            observations = [comparison.before, comparison.after].compactMap { recording in
                Comparison.Observation(recording.url) { [weak self] in
                    Task { @MainActor in _ = self?.validComparison() }
                }
            }
        }
    }
    @Published private(set) var changePage: ChangePage?
    /// The name of the recording that is being compared.
    @Published private(set) var comparing: String?
    /// The place of the chosen change in the comparison.
    @Published var selectedChange: Int?

    /// Tells the table that rows it asked for have arrived.
    var rowsLoaded: (Range<Int>) -> Void = { _ in }

    let cli: URL
    private static let recentKey = "recentCaptures"
    private let defaults: UserDefaults?
    private var openTask: Task<Void, Never>?
    private var progressTask: Task<Void, Never>?
    private var detailTask: Task<Void, Never>?
    private var listTask: Task<Void, Never>?
    private var compareTask: Task<Void, Never>?
    private var observations: [Comparison.Observation] = []
    private var pageTask: Task<Void, Never>?
    private var listIsOld = false
    /// The packet to select in the next list, if it is not the current one.
    private var wanted: Int?
    private var restarted = false
    /// The session whose helper no longer answers.
    private weak var broken: CaptureSession?

    init(
        cli: URL = Bundle.main.bundleURL.appending(path: "Contents/Helpers/fireshark"),
        defaults: UserDefaults? = .standard
    ) {
        self.cli = cli
        self.defaults = defaults
        recents = (defaults?.stringArray(forKey: Self.recentKey) ?? [])
            .filter { FileManager.default.fileExists(atPath: $0) }.map { URL(filePath: $0) }
    }

    var sample: URL? { Bundle.main.url(forResource: "apple-history", withExtension: "pcapng") }
    var capture: Capture? { session?.capture }
    var isSearching: Bool { listTask != nil || pageTask != nil }
    var total: Int { packets.total }
    /// The number of the packet in the details.
    var shownPacket: Int? {
        switch view {
        case .packets: wanted ?? selection?.id
        case .services: selectedService?.packet
        case .changes: nil
        }
    }
    /// The chosen change, unless a filter hides it.
    var shownChange: Change? {
        guard comparing == nil, let selectedChange else { return nil }
        return changePage?.change(at: selectedChange)
    }

    // MARK: Opening

    func chooseFile(earlier: Bool = false) {
        choosesEarlier = earlier
        choosing = true
    }

    func chosen(_ url: URL) {
        if choosesEarlier { compare(with: url) } else { open(url) }
    }

    /// Opening another file replaces a load in progress. The current capture
    /// stays until the new one is ready, so a failure or Cancel loses nothing.
    func open(_ url: URL) { read(url) { try await self.show($0, from: url) } }

    private func read(_ url: URL, then use: @escaping (CaptureSession) async throws -> Void) {
        openTask?.cancel()
        opening = url.lastPathComponent
        progress = nil
        progressTask?.cancel()
        progressTask = Task {
            try? await Task.sleep(for: .milliseconds(250))
            if !Task.isCancelled, opening != nil { showsProgress = true }
        }
        openTask = Task {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            do {
                let session = try await CaptureSession.open(url, using: cli) { progress in
                    if !Task.isCancelled { self.progress = progress }
                }
                try await use(session)
                try Task.checkCancellation()
                finishOpening()
                if url != sample { remember(url) }
            } catch {
                // A newer load or Cancel already owns the loading state.
                guard !Task.isCancelled else { return }
                finishOpening()
                self.error = Problem(title: "Unable to open capture", text: error.localizedDescription)
            }
        }
    }

    func cancelOpening() {
        openTask?.cancel()
        finishOpening()
    }

    private func finishOpening() {
        progressTask?.cancel()
        opening = nil
        showsProgress = false
        // The helper of the capture that stays has stopped during the load.
        if let session, session === broken, !stopped { failed(session) }
        if stopped, opening == nil, case .loading = detail { showDecoderStopped() }
    }

    func show(_ session: CaptureSession, from url: URL, query: Query = Query()) async throws {
        let list = try await Self.list(query, in: session)
        try Task.checkCancellation()
        // The new filters must not start a search of their own.
        self.session = nil
        view = .packets
        self.query = query
        serviceOptions = ServiceOptions()
        openServices = []
        selectedService = nil
        selection = nil
        cancelComparison()
        if let comparison, session.file != comparison.before.file, session.file != comparison.after.file {
            discardComparison()
        }
        self.session = session
        self.url = url
        restarted = false
        stopped = false
        show(list, of: session)
        select(total > 0 ? 0 : nil)
    }

    private func remember(_ url: URL) {
        // Follow the number of recent items chosen in System Settings.
        let limit = NSDocumentController.shared.maximumRecentDocumentCount
        recents = Array(([url] + recents.filter { $0.path != url.path }).prefix(limit))
        defaults?.set(recents.map(\.path), forKey: Self.recentKey)
    }

    func clearRecents() {
        defaults?.removeObject(forKey: Self.recentKey)
        recents = []
    }

    // MARK: Recovery

    /// The helper ended or sent something unreadable. Start it again once, and
    /// leave the next try to the user in case the file is the reason.
    private func failed(_ session: CaptureSession) {
        guard session === self.session else { return }
        broken = session
        // The file that is being opened may replace this session.
        guard opening == nil else { return }
        if restarted { stopped = true } else { readAgain() }
    }

    /// Filters and the selected packet stay if the file is still the same.
    func readAgain() {
        guard let url, let old = session else { return }
        restarted = true
        // Until the file has been read again, there is nothing to ask.
        stopped = true
        read(url) { session in
            guard session.file == old.file else { return try await self.show(session, from: url) }
            try Task.checkCancellation()
            self.session = session
            self.stopped = false
            self.refresh()
        }
    }

    // MARK: The list

    func clearFilters() { query = Query(sort: query.sort) }

    func showConversation(of packet: Packet) {
        guard let stream = packet.streamId else { return }
        selection = packet
        // Start from the whole conversation, not from what the old filters left.
        query = Query(conversation: stream, sort: query.sort)
    }

    /// Open the packet list with all packets of a connection, lookup or service.
    func showPackets(of service: ServiceSelection) {
        wanted = service.packet
        query = Query(scope: service.scope(by: serviceOptions.by), sort: query.sort)
        view = .packets
    }

    // MARK: Changes

    /// Compare the open recording with an earlier one.
    func compare(with earlier: URL) {
        guard let url else { return }
        // The earlier recording may be open, to show its packets.
        compare(earlier, comparison?.after.url ?? url)
    }

    func swapRecordings() {
        if let comparison { compare(comparison.after.url, comparison.before.url) }
    }

    /// The last comparison stays until the new one is ready.
    private func compare(_ before: URL, _ after: URL) {
        compareTask?.cancel()
        cancelPage()
        comparing = before.lastPathComponent
        view = .changes
        compareTask = Task {
            do {
                let comparison = try await Comparison.read(before, after, using: cli)
                try Task.checkCancellation()
                for recording in [comparison.before, comparison.after] where recording.url == url {
                    guard recording.file == session?.file else {
                        throw Comparison.Failure.changed(recording.url.lastPathComponent)
                    }
                }
                selectedChange = nil
                self.comparison = comparison
                changePage = comparison.list.firstPage
                comparing = nil
                resumeChanges()
            } catch {
                guard !Task.isCancelled else { return }
                comparing = nil
                resumeChanges()
                self.error = Problem(title: "Unable to compare the recordings", text: error.localizedDescription)
            }
        }
    }

    func cancelComparison() {
        compareTask?.cancel()
        comparing = nil
        if pageTask != nil {
            cancelPage()
            query.text = ""
        }
        resumeChanges()
    }

    private func cancelPage() {
        pageTask?.cancel()
        pageTask = nil
    }

    private func discardComparison() {
        cancelPage()
        selectedChange = nil
        changePage = nil
        comparison = nil
    }

    private func resumeChanges() {
        guard view == .changes, comparing == nil, validComparison() else { return }
        if changePage?.text != query.text { showChangePage(at: 0) }
    }

    private func validComparison() -> Bool {
        guard let comparison else { return false }
        do {
            try comparison.validateSources()
            return true
        } catch {
            discardComparison()
            self.error = Problem(title: "Comparison unavailable", text: error.localizedDescription)
            return false
        }
    }

    func showChangePage(at offset: Int) {
        guard view == .changes, comparing == nil, let comparison else { return }
        cancelPage()
        let text = query.text
        if text.isEmpty && offset == 0 {
            if validComparison() { changePage = comparison.list.firstPage }
            return
        }
        // Hide old rows and their packet actions before the next reply.
        changePage = nil
        pageTask = Task {
            do {
                if offset == 0 && !text.isEmpty { try await Task.sleep(for: .milliseconds(120)) }
                let page = try await comparison.page(text: text, offset: offset)
                try Task.checkCancellation()
                changePage = page
                pageTask = nil
            } catch {
                guard !Task.isCancelled else { return }
                discardComparison()
                self.error = Problem(title: "Comparison unavailable", text: error.localizedDescription)
            }
        }
    }

    /// Open the packet list with the packets that show a change. They can be in
    /// the recording that is not open.
    func showPackets(of entries: [ServiceEntry], _ period: ChangeList.Period, label: String) {
        guard let recording = comparison?[period], !entries.isEmpty, validComparison() else { return }
        let scope = Scope(packets: entries.map(\.firstFrame), by: nil, label: label)
        guard session?.file != recording.file else {
            wanted = scope.packets.min()
            query = Query(scope: scope, sort: query.sort)
            return view = .packets
        }
        read(recording.url) { session in
            guard session.file == recording.file else {
                self.discardComparison()
                throw Comparison.Failure.changed(recording.url.lastPathComponent)
            }
            try await self.show(session, from: recording.url, query: Query(scope: scope))
        }
    }

    func showPackets(of change: Change, _ period: ChangeList.Period = .after) {
        showPackets(of: change[period].evidence, period, label: change.summary)
    }

    // MARK: Requests

    private struct List {
        struct Services {
            let options: ServiceOptions
            let summary: ServiceSummary
            let open: [ServiceSummary.Place]
            let selected: ServiceSummary.Place?
            /// The page of the selected group, or the first one.
            let groups: [ServiceGroup]
        }
        let found: CaptureSession.Found
        let rows: [Packet]
        var services: Services?
    }

    /// Read the first visible rows too, so that the table never flashes empty.
    private static func list(_ query: Query, in session: CaptureSession) async throws -> List {
        let found = try await session.find(query)
        let rows = try await session.rows(Pages<Packet>.range(around: found.position ?? 0))
        return List(found: found, rows: rows)
    }

    private static func services(
        _ options: ServiceOptions, open: [Int], selected: Int?, in session: CaptureSession
    ) async throws -> List.Services {
        let summary = try await session.services(options, locate: open + [selected].compactMap { $0 })
        let place = selected == nil ? nil : summary.places.last ?? nil
        let groups = try await session.groups(Pages<ServiceGroup>.range(around: place?.group ?? 0))
        return List.Services(
            options: options, summary: summary, open: summary.places.prefix(open.count).compactMap { $0 },
            selected: place, groups: groups)
    }

    /// One request at a time. While it runs, only the latest filters wait.
    private func refresh() {
        guard session != nil, view != .changes else { return }
        listIsOld = true
        guard listTask == nil else { return }
        listTask = Task {
            defer { listTask = nil }
            while listIsOld, let session {
                listIsOld = false
                var query = query
                query.selected = wanted ?? selection?.id
                let open = openServices.sorted(), selected = selectedService?.id
                do {
                    var list = try await Self.list(query, in: session)
                    if view == .services {
                        list.services = try await Self.services(
                            serviceOptions, open: open, selected: selected, in: session)
                    }
                    guard session === self.session, !listIsOld else { continue }
                    // The user chose something else in the old list.
                    guard query.selected == wanted ?? selection?.id, selected == selectedService?.id,
                        view == .packets || open == openServices.sorted()
                    else {
                        listIsOld = true
                        continue
                    }
                    show(list, of: session)
                } catch {
                    failed(session)
                }
            }
        }
    }

    private func show(_ list: List, of session: CaptureSession) {
        packets = pages(list.found.total, at: list.found.position ?? 0, list.rows, of: session) {
            try await session.rows($0)
        }
        packets.arrived = { [weak self] range in
            guard let self else { return }
            if let selectedRow, range.contains(selectedRow) { selection = packet(at: selectedRow) }
            rowsLoaded(range)
        }
        conversationLabel = list.found.conversation?.joined(separator: " ↔ ")
        selectedRow = list.found.position
        // Never describe a packet that the list no longer shows.
        selection = selectedRow.flatMap(packet)
        wanted = nil
        show(list.services, of: session)
        // The decoder may have stopped before it sent this packet.
        if case .ready(let detail) = detail, detail.index == shownPacket {} else { loadDetail() }
    }

    private func show(_ list: List.Services?, of session: CaptureSession) {
        guard let list else { return services = nil }
        var place = list.selected
        // Never describe a connection that the list no longer shows. A group is
        // selected as a whole, even if one of its entries names it.
        if let old = place, let selectedService {
            place = .init(group: old.group, entries: old.entries, entry: selectedService.isGroup ? nil : old.entry)
            if !selectedService.isGroup, old.entry == nil { place = nil }
        }
        if place == nil { selectedService = nil }
        let groups = pages(list.summary.groups, at: place?.group ?? list.selected?.group ?? 0, list.groups, of: session) {
            try await session.groups($0)
        }
        services = ServiceTree(
            options: list.options, summary: list.summary, groups: groups, open: list.open, selected: place
        ) { [weak self] group, range in
            await self?.load(of: session) { try await session.entries(range, of: group) }
        }
    }

    private func pages<Row>(
        _ total: Int, at position: Int, _ rows: [Row], of session: CaptureSession,
        read: @escaping @MainActor (Range<Int>) async throws -> [Row]
    ) -> Pages<Row> {
        Pages(total: total, at: position, rows: rows) { [weak self] range in
            await self?.load(of: session) { try await read(range) }
        }
    }

    /// Nil while a new list is on its way, because the helper then reads from that one.
    private func load<Row>(
        of session: CaptureSession, _ read: @MainActor () async throws -> [Row]
    ) async -> [Row]? {
        guard session === self.session, !stopped, listTask == nil else { return nil }
        do {
            return try await read()
        } catch {
            failed(session)
            return nil
        }
    }

    /// A row that is not loaded yet is nil. `rowsLoaded` reports when it arrives.
    func packet(at row: Int) -> Packet? { packets[row] }

    func select(_ row: Int?) {
        wanted = nil
        selectedRow = row
        if let row {
            // Otherwise the packet follows as soon as its row is loaded.
            if let packet = packet(at: row) { selection = packet }
        } else {
            selection = nil
        }
    }

    func selectService(_ service: ServiceSelection?) { selectedService = service }

    // MARK: Detail

    private func loadDetail() {
        detailTask?.cancel()
        guard let number = shownPacket, let session else {
            detail = .none
            return
        }
        // The other view may show the same packet.
        if case .ready(let detail) = detail, detail.index == number { return }
        // Keep the previous packet visible briefly so arrow keys do not flicker.
        if case .ready = detail {} else { detail = .loading }
        detailTask = Task {
            do {
                try await Task.sleep(for: .milliseconds(60))
                let packet = try await session.detail(number)
                try Task.checkCancellation()
                detail = .ready(packet)
            } catch {
                guard !Task.isCancelled else { return }
                if case CaptureSession.Failure.refused = error {
                    return detail = .failed(error.localizedDescription)
                }
                failed(session)
                if opening == nil { showDecoderStopped() } else { detail = .loading }
            }
        }
    }

    private func showDecoderStopped() {
        detail = .failed(CaptureSession.Failure.stopped.localizedDescription)
    }
}

func counted(_ count: Int, _ noun: String) -> String {
    "\(count.formatted()) \(noun)\(count == 1 ? "" : "s")"
}

func date(_ timestamp: String) -> Date? {
    try? Date(timestamp, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: true))
}

func elapsed(_ seconds: TimeInterval) -> String {
    if seconds < 60 { return String(format: "%.3f s", seconds) }
    let total = Int(seconds.rounded())
    let (hours, minutes, rest) = (total / 3600, total % 3600 / 60, total % 60)
    return hours > 0 ? "\(hours) h \(minutes) min \(rest) s" : "\(minutes) min \(rest) s"
}
