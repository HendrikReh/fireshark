import AppKit
import SwiftUI

@MainActor
final class ViewerModel: ObservableObject {
    enum Detail {
        case none, loading, ready(PacketDetail), failed(String)
    }

    static let pageSize = 200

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
    @Published var searching = false
    @Published var error: String?

    @Published var query = Query() { didSet { if query != oldValue { refresh() } } }
    /// The number of packets in the list, and a value that changes with every new list.
    @Published private(set) var total = 0
    @Published private(set) var version = 0
    @Published private(set) var selectedRow: Int?
    @Published private(set) var selection: Packet? {
        didSet { if selection?.id != oldValue?.id { loadDetail() } }
    }
    @Published private(set) var conversationLabel: String?
    @Published private(set) var detail = Detail.none
    /// Layers the user expanded or collapsed, by name, so the choice holds
    /// while stepping through packets.
    @Published var layerChoices: [String: Bool] = [:]

    /// Tells the table that rows it asked for have arrived.
    var rowsLoaded: (Range<Int>) -> Void = { _ in }

    let cli: URL
    private static let recentKey = "recentCaptures"
    private let defaults: UserDefaults?
    private var openTask: Task<Void, Never>?
    private var progressTask: Task<Void, Never>?
    private var detailTask: Task<Void, Never>?
    private var listTask: Task<Void, Never>?
    private var listIsOld = false
    private var pages: [Int: [Packet]] = [:]
    private var loadingPages: Set<Int> = []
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
    var isSearching: Bool { listTask != nil }

    // MARK: Opening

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
                self.error = error.localizedDescription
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

    func show(_ session: CaptureSession, from url: URL) async throws {
        let list = try await Self.list(Query(), in: session)
        try Task.checkCancellation()
        // The new filters must not start a search of their own.
        self.session = nil
        query = Query()
        selection = nil
        self.session = session
        self.url = url
        restarted = false
        stopped = false
        show(list)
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

    private struct List {
        let query: Query
        let found: CaptureSession.Found
        let page: Int
        let rows: [Packet]
    }

    /// Read the first visible rows too, so that the table never flashes empty.
    private static func list(_ query: Query, in session: CaptureSession) async throws -> List {
        let found = try await session.find(query)
        let page = (found.position ?? 0) / pageSize
        let rows = try await session.rows(page * pageSize..<(page + 1) * pageSize)
        return List(query: query, found: found, page: page, rows: rows)
    }

    /// One request at a time. While it runs, only the latest filters wait.
    private func refresh() {
        guard session != nil else { return }
        listIsOld = true
        guard listTask == nil else { return }
        listTask = Task {
            defer { listTask = nil }
            while listIsOld, let session {
                listIsOld = false
                var query = query
                query.selected = selection?.id
                do {
                    let list = try await Self.list(query, in: session)
                    guard session === self.session, !listIsOld else { continue }
                    // The user chose another packet in the old list.
                    guard query.selected == selection?.id else {
                        listIsOld = true
                        continue
                    }
                    show(list)
                } catch {
                    failed(session)
                }
            }
        }
    }

    private func show(_ list: List) {
        total = list.found.total
        version += 1
        pages = [list.page: list.rows]
        loadingPages = []
        conversationLabel = list.found.conversation?.joined(separator: " ↔ ")
        selectedRow = list.found.position
        // Never describe a packet that the list no longer shows.
        if selectedRow == nil { selection = nil }
        // The decoder may have stopped before it sent this packet.
        if case .ready = detail {} else if selection != nil { loadDetail() }
    }

    /// A row that is not loaded yet is nil. `rowsLoaded` reports when it arrives.
    func packet(at row: Int) -> Packet? {
        guard (0..<total).contains(row) else { return nil }
        let (page, place) = row.quotientAndRemainder(dividingBy: Self.pageSize)
        if let packets = pages[page] { return packets.indices.contains(place) ? packets[place] : nil }
        load(page)
        return nil
    }

    private func load(_ page: Int) {
        // A new list replaces every row, and the table then asks again.
        guard let session, !stopped, listTask == nil, page * Self.pageSize < total else { return }
        guard loadingPages.insert(page).inserted else { return }
        let version = version
        let range = page * Self.pageSize..<min(total, (page + 1) * Self.pageSize)
        Task {
            do {
                let packets = try await session.rows(range)
                guard version == self.version else { return }
                loadingPages.remove(page)
                // Keep what is near. A capture can have millions of rows.
                if pages.count >= 64 { pages = pages.filter { abs($0.key - page) < 16 } }
                pages[page] = packets
                if let selectedRow, range.contains(selectedRow) { selection = packet(at: selectedRow) }
                rowsLoaded(range)
            } catch {
                failed(session)
            }
        }
    }

    func select(_ row: Int?) {
        selectedRow = row
        if let row {
            // Otherwise the packet follows as soon as its row is loaded.
            if let packet = packet(at: row) { selection = packet }
        } else {
            selection = nil
        }
    }

    // MARK: Detail

    private func loadDetail() {
        detailTask?.cancel()
        guard let selection, let session else {
            detail = .none
            return
        }
        // Keep the previous packet visible briefly so arrow keys do not flicker.
        if case .ready = detail {} else { detail = .loading }
        detailTask = Task {
            do {
                try await Task.sleep(for: .milliseconds(60))
                let packet = try await session.detail(selection.id)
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
