import Foundation
import Synchronization

/// A running helper that writes lines and may read requests, one line each.
/// It stops when the last reference goes away.
final class Helper: Sendable {
    private struct State {
        var waiting: [CheckedContinuation<Data, any Error>] = []
        /// Lines that arrived before anyone asked for them.
        var unread: [Data] = []
        /// The helper's last words, once it has ended.
        var ended: String?
    }

    /// Shared with the reading thread, which must not keep the helper itself alive.
    private final class Output: Sendable {
        let state = Mutex(State())

        func deliver(_ line: Data) {
            let next = state.withLock { state -> CheckedContinuation<Data, any Error>? in
                guard state.waiting.isEmpty else { return state.waiting.removeFirst() }
                state.unread.append(line)
                return nil
            }
            next?.resume(returning: line)
        }

        func end(_ message: String) {
            let waiting = state.withLock { state in
                state.ended = message
                defer { state.waiting = [] }
                return state.waiting
            }
            for reply in waiting { reply.resume(throwing: CaptureSession.Failure.stopped) }
        }
    }

    // A frame can hold megabytes, and hex doubles its size.
    private static let maxLine = 64 << 20
    private let process = Process()
    private let input = Pipe()
    private let output = Output()
    private let writer = DispatchQueue(label: "dev.fireshark.helper-input")

    init(_ cli: URL, _ arguments: [String]) throws {
        let lines = Pipe(), errors = Pipe()
        process.executableURL = cli
        process.arguments = arguments
        process.standardInput = input
        process.standardOutput = lines
        process.standardError = errors
        // Writing to a helper that has just stopped must not end the app.
        _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        try process.run()
        let reader = Thread { [process, output] in
            Self.read(lines.fileHandleForReading, to: output)
            if process.isRunning { process.terminate() }
            process.waitUntilExit()
            let message = (try? errors.fileHandleForReading.read(upToCount: 1 << 16)) ?? Data()
            output.end(String(decoding: message, as: UTF8.self))
        }
        reader.qualityOfService = .userInitiated
        reader.start()
    }

    deinit { stop() }

    var processIdentifier: Int32 { process.processIdentifier }

    func stop() {
        if process.isRunning { process.terminate() }
    }

    /// The text after "error: ", once the helper has ended with one.
    var failure: String? {
        output.state.withLock(\.ended)?.split(separator: "\n").last { $0.hasPrefix("error: ") }
            .map { String($0.dropFirst(7)) }
    }

    /// The next line. Requests and replies stay in the same order.
    func line(sending request: Data? = nil) async throws -> Data {
        try await withCheckedThrowingContinuation { reply in
            let ready = output.state.withLock { state -> Result<Data, any Error>? in
                if !state.unread.isEmpty { return .success(state.unread.removeFirst()) }
                if state.ended != nil { return .failure(CaptureSession.Failure.stopped) }
                state.waiting.append(reply)
                if let request {
                    writer.async { [input] in try? input.fileHandleForWriting.write(contentsOf: request) }
                }
                return nil
            }
            if let ready { reply.resume(with: ready) }
        }
    }

    // `FileHandle.read(upToCount:)` may wait for a full buffer. A reply must not.
    private static func read(_ file: FileHandle, to output: Output) {
        var buffer = [UInt8](repeating: 0, count: 1 << 16)
        var line = Data()
        while true {
            let count = Darwin.read(file.fileDescriptor, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { return }
            var rest = buffer[..<count]
            while let newline = rest.firstIndex(of: 10) {
                line.append(contentsOf: rest[..<newline])
                output.deliver(line)
                line = Data()
                rest = rest[(newline + 1)...]
            }
            line.append(contentsOf: rest)
            guard line.count <= maxLine else { return }
        }
    }
}

/// One capture file, kept open by a helper of its own.
final class CaptureSession: Sendable {
    enum Failure: LocalizedError, Equatable {
        case invalidFile, unreadable(String?), invalidOutput, stopped, refused(String)

        var errorDescription: String? {
            switch self {
            case .invalidFile: "Choose a capture file, not a folder."
            case .unreadable(let reason):
                "Choose a valid pcap or pcapng file." + (reason.map { "\n\nDecoder message: \($0)" } ?? "")
            case .invalidOutput: "The decoder returned something this version of Fireshark cannot read."
            case .stopped: "The decoder stopped."
            case .refused(let reason): reason.prefix(1).uppercased() + reason.dropFirst() + "."
            }
        }
    }

    struct Progress: Decodable, Sendable {
        let packets: Int
        let bytes: Int
        let totalBytes: Int
    }

    struct Found: Decodable, Sendable {
        let total: Int
        let position: Int?
        let conversation: [String]?
    }

    private struct Reply: Decodable {
        let progress: Progress?
        let overview: Capture?
        let found: Found?
        let rows: [Packet]?
        let services: ServiceSummary?
        let groups: [ServiceGroup]?
        let entries: [ServiceEntry]?
        let detail: PacketDetail?
        let error: String?
    }

    /// Tells whether a file is still the one that was opened.
    struct FileStamp: Equatable, Sendable {
        let number, size: UInt64?
        let modified: Date?

        init(_ url: URL) throws {
            let values = try FileManager.default.attributesOfItem(atPath: url.path)
            number = (values[.systemFileNumber] as? NSNumber)?.uint64Value
            size = (values[.size] as? NSNumber)?.uint64Value
            modified = values[.modificationDate] as? Date
        }
    }

    let capture: Capture
    let file: FileStamp
    let helper: Helper

    private init(capture: Capture, file: FileStamp, helper: Helper) {
        self.capture = capture
        self.file = file
        self.helper = helper
    }

    /// Read the whole file. Cancelling the calling task stops the helper.
    static func open(
        _ url: URL, using cli: URL, progress: @MainActor @Sendable (Progress) -> Void = { _ in }
    ) async throws -> CaptureSession {
        guard url.isFileURL, try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true
        else { throw Failure.invalidFile }
        try Task.checkCancellation()
        let file = try FileStamp(url)
        let helper = try Helper(cli, ["browse", "--", url.path])
        return try await withTaskCancellationHandler {
            do {
                while true {
                    let reply = try decode(await helper.line())
                    try Task.checkCancellation()
                    if let now = reply.progress {
                        await progress(now)
                    } else if let capture = reply.overview {
                        return CaptureSession(capture: capture, file: file, helper: helper)
                    } else {
                        throw Failure.invalidOutput
                    }
                }
            } catch Failure.stopped {
                try Task.checkCancellation()
                throw Failure.unreadable(helper.failure)
            }
        } onCancel: {
            helper.stop()
        }
    }

    /// Make a new list. `rows` and `services` read from it.
    func find(_ query: Query) async throws -> Found {
        try await ask(["find": query], \.found)
    }

    func rows(_ range: Range<Int>) async throws -> [Packet] {
        try await ask(["rows": ["offset": range.lowerBound, "limit": range.count]], \.rows)
    }

    private struct Arrange: Encodable {
        let options: ServiceOptions
        let locate: [Int]
    }

    /// Group what the packets of the list belong to. `groups` and `entries` read from it.
    /// The summary also has the places of the entries in `locate`.
    func services(_ options: ServiceOptions, locate: [Int] = []) async throws -> ServiceSummary {
        try await ask(["services": Arrange(options: options, locate: locate)], \.services)
    }

    func groups(_ range: Range<Int>) async throws -> [ServiceGroup] {
        try await ask(["groups": ["offset": range.lowerBound, "limit": range.count]], \.groups)
    }

    func entries(_ range: Range<Int>, of group: Int) async throws -> [ServiceEntry] {
        try await ask(
            ["entries": ["group": group, "offset": range.lowerBound, "limit": range.count]], \.entries)
    }

    func detail(_ number: Int) async throws -> PacketDetail {
        try await ask(["detail": number], \.detail)
    }

    private func ask<Answer>(
        _ request: some Encodable, _ answer: (Reply) -> Answer?
    ) async throws -> Answer {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        let reply = try Self.decode(await helper.line(sending: encoder.encode(request) + [10]))
        if let error = reply.error { throw Failure.refused(error) }
        guard let value = answer(reply) else { throw Failure.invalidOutput }
        return value
    }

    private static func decode(_ line: Data) throws -> Reply {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        guard let reply = try? decoder.decode(Reply.self, from: line) else { throw Failure.invalidOutput }
        return reply
    }

    /// The version that the helper itself reports, such as "fireshark 1.0.0".
    static func helperVersion(_ cli: URL) async throws -> String {
        String(decoding: try await Helper(cli, ["--version"]).line(), as: UTF8.self)
    }
}
