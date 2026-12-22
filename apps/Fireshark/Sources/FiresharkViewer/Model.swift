import AppKit
import SwiftUI

struct ProtocolCount: Identifiable, Equatable {
    let name: String
    let count: Int
    var id: String { name }
}

@MainActor
final class ViewerModel: ObservableObject {
    enum Detail {
        case none, loading, ready(PacketDetail), failed(String)
    }

    @Published private(set) var capture: Capture?
    @Published private(set) var url: URL?
    @Published private(set) var opening: String?
    /// Set only when a load takes long enough to notice, so small files do not flash.
    @Published private(set) var showsProgress = false
    @Published private(set) var recents: [URL] = []
    @Published var choosing = false
    @Published var searching = false
    @Published var error: String?

    @Published var search = "" { didSet { if search != oldValue { refresh() } } }
    @Published var protocolName: String? { didSet { if protocolName != oldValue { refresh() } } }
    @Published var issuesOnly = false { didSet { if issuesOnly != oldValue { refresh() } } }
    /// An address, with or without a port, that one end of the packet must have.
    @Published var address: String? { didSet { if address != oldValue { refresh() } } }
    @Published var conversation: Int? { didSet { if conversation != oldValue { refresh() } } }
    @Published var order = [KeyPathComparator(\Packet.index)] { didSet { refresh() } }
    @Published var selection: Packet.ID? { didSet { if selection != oldValue { loadDetail() } } }

    @Published private(set) var rows: [Packet] = []
    @Published private(set) var protocols: [ProtocolCount] = []
    @Published private(set) var detail = Detail.none
    /// Layers the user expanded or collapsed, by name, so the choice holds
    /// while stepping through packets.
    @Published var layerChoices: [String: Bool] = [:]
    private(set) var issueCount = 0
    private(set) var spansDays = false
    private(set) var overview = ""

    let cli: URL
    private static let recentKey = "recentCaptures"
    private let defaults: UserDefaults?
    private var openTask: Task<Void, Never>?
    private var progressTask: Task<Void, Never>?
    private var detailTask: Task<Void, Never>?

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
    var isFiltered: Bool {
        !search.isEmpty || protocolName != nil || address != nil || conversation != nil || issuesOnly
    }
    var selectedPacket: Packet? { capture?.packets.first { $0.id == selection } }

    // MARK: Opening

    /// Opening another file replaces a load in progress. The current capture
    /// stays until the new one is ready, so a failure or Cancel loses nothing.
    func open(_ url: URL) {
        openTask?.cancel()
        opening = url.lastPathComponent
        progressTask?.cancel()
        progressTask = Task {
            try? await Task.sleep(for: .milliseconds(250))
            if !Task.isCancelled, opening != nil { showsProgress = true }
        }
        openTask = Task {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            do {
                let capture = try await Capture.read(url, using: cli)
                try Task.checkCancellation()
                show(capture, from: url)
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
    }

    func show(_ capture: Capture, from url: URL) {
        self.capture = capture
        self.url = url
        let counts = Dictionary(grouping: capture.packets, by: \.protocol).mapValues(\.count)
        protocols = counts.map { ProtocolCount(name: $0.key, count: $0.value) }
            .sorted { ($1.count, $0.name) < ($0.count, $1.name) }
        issueCount = capture.packets.count { $0.hasIssues == true }
        spansDays = Set(capture.packets.compactMap(\.day)).count > 1
        overview = Self.overview(capture)
        order = [KeyPathComparator(\Packet.index)]
        clearFilters()
        selection = nil
        refresh()
        selection = rows.first?.id
    }

    private static func overview(_ capture: Capture) -> String {
        let packets = capture.packets
        var parts = [counted(packets.count, "packet") + (capture.truncated ? " shown" : "")]
        let conversations = Set(packets.compactMap(\.streamId)).count
        if conversations > 0 { parts.append(counted(conversations, "conversation")) }
        let times = packets.compactMap(\.timestamp)
        if let first = times.min().flatMap(date), let last = times.max().flatMap(date) {
            parts.append(elapsed(last.timeIntervalSince(first)))
        }
        return parts.joined(separator: " · ")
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

    // MARK: Filtering

    func clearFilters() {
        search = ""
        protocolName = nil
        issuesOnly = false
        address = nil
        conversation = nil
    }

    func showConversation(of packet: Packet) {
        guard let stream = packet.streamId else { return }
        // Start from the whole conversation, not from what the old filters left.
        clearFilters()
        conversation = stream
        selection = packet.id
    }

    var conversationLabel: String? {
        guard let conversation, let first = capture?.packets.first(where: { $0.streamId == conversation })
        else { return nil }
        return "\(first.source) ↔ \(first.destination)"
    }

    private func refresh() {
        rows = (capture?.packets ?? []).filter {
            (protocolName == nil || $0.protocol == protocolName)
                && (!issuesOnly || $0.hasIssues == true)
                && (address.map($0.involves) ?? true)
                && (conversation == nil || $0.streamId == conversation)
                && $0.matches(search)
        }.sorted(using: order)
        // Never describe a packet that the list no longer shows.
        if let selection, !rows.contains(where: { $0.id == selection }) { self.selection = nil }
    }

    // MARK: Detail

    private func loadDetail() {
        detailTask?.cancel()
        guard let selection, let url else {
            detail = .none
            return
        }
        // Keep the previous packet visible briefly so arrow keys do not flicker.
        if case .ready = detail {} else { detail = .loading }
        detailTask = Task {
            do {
                try await Task.sleep(for: .milliseconds(60))
                let packet = try await Capture.detail(selection, of: url, using: cli)
                try Task.checkCancellation()
                detail = .ready(packet)
            } catch {
                guard !Task.isCancelled else { return }
                detail = .failed("The capture may have moved or changed since you opened it.")
            }
        }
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
