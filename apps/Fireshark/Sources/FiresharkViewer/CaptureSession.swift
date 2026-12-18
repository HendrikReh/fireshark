import Foundation
import MCP
import System

/// Only these operations are available to the viewer. No tools are selected from capture text.
private enum OfflineTool: String, CaseIterable {
    case open = "open_capture"
    case list = "list_packets"
    case search = "search_packets"
    case detail = "get_packet"
    case close = "close_capture"

    var readsOnly: Bool { self != .open && self != .close }
}

enum SessionFailure: LocalizedError, Equatable {
    case unavailable, incompatible, invalidResponse, disconnected, expired, tooLarge

    var errorDescription: String? {
        switch self {
        case .unavailable: "The bundled analysis helper could not start."
        case .incompatible: "The analysis helper does not match this version of Fireshark."
        case .invalidResponse: "The analysis helper returned incomplete evidence."
        case .disconnected: "The local analysis helper stopped responding."
        case .expired: "The analysis session expired."
        case .tooLarge: "This capture exceeds the analysis session limit."
        }
    }
}

struct ViewerHelpers: Sendable {
    let directory: URL
    let version: String

    static var bundled: Self {
        Self(directory: Bundle.main.bundleURL.appending(path: "Contents/Helpers"),
             version: Bundle.main.object(forInfoDictionaryKey: "FiresharkReleaseVersion") as? String ?? "")
    }

    var server: URL { directory.appending(path: "fireshark-mcp") }
    var cli: URL { directory.appending(path: "fireshark") }
}

// The SDK borrows the pipe descriptors. Keep the Pipe owners alive until it disconnects.
private final class LocalServer: Sendable {
    let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private let client: Client

    init(_ helpers: ViewerHelpers) throws {
        client = Client(
            name: "FiresharkViewer", version: helpers.version,
            configuration: .init(
                isStrict: true, connectTimeout: .seconds(10),
                requestTimeout: RequestTimeout(.seconds(60))))
        process.executableURL = helpers.server
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        // No shell, user-supplied arguments, monitor grant or collector.
        do { try process.run() } catch { throw SessionFailure.unavailable }
    }

    func negotiate(version: String) async throws {
        let transport = StdioTransport(
            input: FileDescriptor(rawValue: output.fileHandleForReading.fileDescriptor),
            output: FileDescriptor(rawValue: input.fileHandleForWriting.fileDescriptor))
        let peer = try await client.connect(transport: transport)
        guard !version.isEmpty, peer.serverInfo?.name == "fireshark-mcp",
              peer.serverInfo?.version == version, peer.capabilities.tools != nil
        else { throw SessionFailure.incompatible }
        let tools = try await client.listTools().tools
        for operation in OfflineTool.allCases {
            guard let tool = tools.first(where: { $0.name == operation.rawValue }),
                  tool.annotations.readOnlyHint == operation.readsOnly,
                  tool.annotations.openWorldHint == false, tool.outputSchema != nil
            else { throw SessionFailure.incompatible }
        }
    }

    func call<T: Decodable>(_ operation: OfflineTool, _ arguments: [String: Value]) async throws -> T {
        try Task.checkCancellation()
        guard process.isRunning else { throw SessionFailure.disconnected }
        let result: CallTool.Result
        do {
            result = try await client.callTool(name: operation.rawValue, arguments: arguments)
        } catch MCPError.internalError(let reason) where operation == .open {
            if reason?.contains("exceeds maximum packet count") == true { throw SessionFailure.tooLarge }
            throw Capture.Failure.unreadable
        } catch MCPError.resourceNotFound {
            throw SessionFailure.expired
        } catch let error as MCPError where error.code.rawValue == -32002 {
            throw SessionFailure.expired
        } catch {
            try Task.checkCancellation()
            throw SessionFailure.disconnected
        }
        try Task.checkCancellation()
        guard !result.isError, let value = result.structuredContent else {
            throw SessionFailure.invalidResponse
        }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        do { return try decoder.decode(T.self, from: JSONEncoder().encode(value)) }
        catch { throw SessionFailure.invalidResponse }
    }

    func terminate() {
        if process.isRunning { process.terminate() }
    }

    func disconnect() async {
        await client.disconnect()
        try? input.fileHandleForWriting.close()
        try? output.fileHandleForReading.close()
        terminate()
    }

    deinit { terminate() }
}

/// A session owns one immutable snapshot and one private helper process.
actor CaptureSession {
    private struct Opened: Decodable {
        let sessionId: String
        let packetCount: Int
        let skippedFrames: Int
        let decodeIssueCount: Int
    }

    private struct Rows: Decodable { let packets: [Packet] }
    private struct Closed: Decodable { let closed: Bool }

    private let server: LocalServer
    private let id: String
    private var closed = false
    nonisolated let packetCount: Int
    nonisolated let skippedFrames: Int
    nonisolated let issueCount: Int

    private init(server: LocalServer, opened: Opened) {
        self.server = server
        id = opened.sessionId
        packetCount = opened.packetCount
        skippedFrames = opened.skippedFrames
        issueCount = opened.decodeIssueCount
    }

    static func open(_ url: URL, using helpers: ViewerHelpers) async throws -> CaptureSession {
        guard url.isFileURL, try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true
        else { throw Capture.Failure.invalidFile }
        try Task.checkCancellation()
        let server = try LocalServer(helpers)
        do {
            return try await withTaskCancellationHandler {
                try await server.negotiate(version: helpers.version)
                // Never send a selected path to an unidentified or incompatible process.
                let opened: Opened = try await server.call(.open, ["path": .string(url.path)])
                guard !opened.sessionId.isEmpty, opened.packetCount >= 0 else {
                    throw SessionFailure.invalidResponse
                }
                return CaptureSession(server: server, opened: opened)
            } onCancel: { server.terminate() }
        } catch {
            await server.disconnect()
            try Task.checkCancellation()
            if error is MCPError { throw SessionFailure.incompatible }
            throw error
        }
    }

    func packets(offset: Int, limit: Int, text: String = "") async throws -> [Packet] {
        guard !closed else { throw SessionFailure.expired }
        guard offset >= 0, (1...1_000).contains(limit) else { throw SessionFailure.invalidResponse }
        var arguments: [String: Value] = ["session_id": .string(id), "offset": .int(offset), "limit": .int(limit)]
        if !text.isEmpty { arguments["text"] = .string(text) }
        let rows: Rows = try await server.call(text.isEmpty ? .list : .search, arguments)
        guard rows.packets.count <= limit else { throw SessionFailure.invalidResponse }
        return rows.packets
    }

    func page(offset: Int, size: Int, query: String) async throws -> PacketPage {
        // Search has no result count. Look ahead one match without ever exceeding
        // the server's 1,000-row cap or skipping that match on the next page.
        guard (1...999).contains(size), (0...packetCount).contains(offset) else {
            throw SessionFailure.invalidResponse
        }
        let rows = try await packets(offset: offset, limit: query.isEmpty ? size : size + 1, text: query)
        guard rows.allSatisfy({ (0..<packetCount).contains($0.index) && $0.frame != nil }),
              zip(rows, rows.dropFirst()).allSatisfy({ $0.index < $1.index })
        else { throw SessionFailure.invalidResponse }
        if query.isEmpty {
            guard rows.count == min(size, packetCount - offset),
                  rows.enumerated().allSatisfy({ $0.element.index == offset + $0.offset })
            else { throw SessionFailure.invalidResponse }
        }
        let more = query.isEmpty ? offset + rows.count < packetCount : rows.count > size
        return PacketPage(packets: Array(rows.prefix(size)), offset: offset, query: query, hasNext: more)
    }

    func details(for packet: Packet) async throws -> PacketDetails {
        guard !closed else { throw SessionFailure.expired }
        let detail: PacketDetails = try await server.call(.detail, [
            "session_id": .string(id), "packet_index": .int(packet.index),
        ])
        guard detail.index == packet.index, detail.frame == packet.frame else {
            throw SessionFailure.invalidResponse
        }
        return detail
    }

    /// Abort a stalled request without waiting for the server to finish decoding.
    nonisolated func interrupt() {
        server.terminate()
    }

    func close() async {
        guard !closed else { return }
        closed = true
        let _: Closed? = try? await server.call(.close, ["session_id": .string(id)])
        await server.disconnect()
    }
}
