import Foundation
import Combine

@MainActor
final class ViewerModel: ObservableObject {
    @Published private(set) var capture: Capture?
    @Published private(set) var filename = ""
    @Published private(set) var activity: String?
    @Published var choosing = false
    @Published var error: String?
    @Published var search = ""
    @Published var selection: Packet.ID?

    private let helpers: ViewerHelpers
    private(set) var session: CaptureSession?
    private var operation: Task<Void, Never>?
    var loading: Bool { activity != nil }

    init(helpers: ViewerHelpers = .bundled) {
        self.helpers = helpers
    }

    func open(_ url: URL) {
        let previous = session
        cancel()
        session = nil
        capture = nil
        selection = nil
        search = ""
        filename = url.lastPathComponent
        error = nil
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
                    let rows = try await opened.packets(offset: 0, limit: 250)
                    try Task.checkCancellation()
                    session = opened
                    capture = Capture(
                        packets: rows, truncated: rows.count < opened.packetCount,
                        warnings: opened.skippedFrames > 0 || opened.issueCount > 0)
                } catch {
                    await opened.close()
                    throw error
                }
            } catch SessionFailure.tooLarge {
                // A partial MCP session would misrepresent the scope of the evidence.
                // Keep the original streaming preview for captures beyond the server limit.
                guard !Task.isCancelled else { return }
                activity = "Reading limited preview…"
                do {
                    let preview = try await Capture.read(url, using: helpers.cli)
                    try Task.checkCancellation()
                    capture = preview
                } catch { if !Task.isCancelled { self.error = error.localizedDescription } }
            } catch {
                if !Task.isCancelled { self.error = error.localizedDescription }
            }
        }
    }

    func cancel() {
        operation?.cancel()
        operation = nil
        activity = nil
    }

    func close() {
        cancel()
        let previous = session
        session = nil
        capture = nil
        selection = nil
        filename = ""
        Task { await previous?.close() }
    }
}
