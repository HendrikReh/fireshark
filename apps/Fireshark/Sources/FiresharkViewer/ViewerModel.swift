import Combine
import Foundation

@MainActor
final class ViewerModel: ObservableObject {
    @Published private(set) var page: PacketPage?
    @Published private(set) var activity: String?
    @Published private(set) var search = ""
    @Published private(set) var needsReopen = false
    @Published private(set) var detail: PacketDetails?
    @Published var choosing = false
    @Published var error: String?
    @Published var selection: Packet.ID? {
        didSet { if selection != oldValue { loadDetail() } }
    }

    private let helpers: ViewerHelpers
    private let pageSize: Int
    private var source: URL?
    private var preview: Capture?
    private(set) var session: CaptureSession?
    private(set) var operation: Task<Void, Never>?
    private(set) var inspection: Task<Void, Never>?

    var filename: String { source?.lastPathComponent ?? "" }
    var packetCount: Int { session?.packetCount ?? preview?.packets.count ?? 0 }
    var isPreview: Bool { preview != nil }
    var hasWarnings: Bool { preview?.warnings ?? false }
    var loading: Bool { activity != nil }
    var selected: Packet? {
        guard let selection else { return nil }
        return page?.packets.first { $0.id == selection }
    }

    init(helpers: ViewerHelpers = .bundled, pageSize: Int = 250) {
        self.helpers = helpers
        self.pageSize = min(999, max(1, pageSize))
    }

    func open(_ url: URL) {
        let previous = session
        clear()
        source = url
        activity = "Opening capture…"
        operation = Task {
            await previous?.close()
            guard !Task.isCancelled else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer {
                if scoped { url.stopAccessingSecurityScopedResource() }
                if !Task.isCancelled { activity = nil }
            }
            do {
                let opened = try await CaptureSession.open(url, using: helpers)
                do {
                    try Task.checkCancellation()
                    activity = "Reading packet summaries…"
                    let first = try await opened.page(offset: 0, size: pageSize, query: "")
                    try Task.checkCancellation()
                    session = opened
                    page = first
                } catch {
                    await opened.close()
                    throw error
                }
            } catch SessionFailure.tooLarge {
                // A partial MCP session would misrepresent the scope of the evidence.
                guard !Task.isCancelled else { return }
                activity = "Reading limited preview…"
                do {
                    let capture = try await Capture.read(url, using: helpers.cli)
                    try Task.checkCancellation()
                    preview = capture
                    page = previewPage(capture, offset: 0, query: "")
                } catch { failed(error) }
            } catch { failed(error) }
        }
    }

    private func previewPage(_ capture: Capture, offset: Int, query: String) -> PacketPage {
        let rows = capture.packets.filter { $0.matches(query) }
        return PacketPage(
            packets: Array(rows.dropFirst(offset).prefix(pageSize)),
            offset: offset, query: query, hasNext: offset + pageSize < rows.count)
    }

    func setSearch(_ text: String) {
        guard page != nil, !needsReopen else { return }
        search = text
        load(offset: 0, debounce: true)
    }

    func move(forward: Bool) {
        guard let page, !loading, !needsReopen else { return }
        guard forward ? page.hasNext : page.offset > 0 else { return }
        load(offset: page.offset + (forward ? pageSize : -pageSize), debounce: false)
    }

    private func load(offset: Int, debounce: Bool) {
        operation?.cancel()
        selection = nil
        let query = search
        activity = debounce ? "Filtering packets…" : "Loading page…"
        operation = Task {
            defer { if !Task.isCancelled { activity = nil } }
            do {
                if debounce { try await Task.sleep(for: .milliseconds(200)) }
                try Task.checkCancellation()
                let next: PacketPage
                if let session {
                    next = try await session.page(offset: offset, size: pageSize, query: query)
                } else if let preview {
                    next = previewPage(preview, offset: offset, query: query)
                } else { return }
                try Task.checkCancellation()
                page = next
            } catch { failed(error) }
        }
    }

    private func loadDetail() {
        inspection?.cancel()
        detail = nil
        guard let packet = selected, let session, !needsReopen, !loading else { return }
        inspection = Task {
            do {
                let value = try await session.details(for: packet)
                try Task.checkCancellation()
                detail = value
            } catch { failed(error) }
        }
    }

    private func failed(_ failure: Error) {
        guard !Task.isCancelled else { return }
        error = failure.localizedDescription
        search = page?.query ?? ""
        // Never silently combine the last page with a possibly modified source.
        needsReopen = page != nil
        if !needsReopen { source = nil }
    }

    func reopen() {
        if let source { open(source) }
    }

    func cancel() {
        operation?.cancel()
        operation = nil
        inspection?.cancel()
        inspection = nil
        activity = nil
        search = page?.query ?? ""
        if page == nil { source = nil }
    }

    private func clear() {
        cancel()
        selection = nil
        detail = nil
        session = nil
        page = nil
        preview = nil
        source = nil
        search = ""
        needsReopen = false
        error = nil
    }

    func close() {
        let previous = session
        if loading { previous?.interrupt() }
        clear()
        Task { await previous?.close() }
    }
}
