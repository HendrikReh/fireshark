import Foundation
import Synchronization

/// A running helper that writes lines and may read requests, one line each.
/// It stops when the last reference goes away.
final class Helper: Sendable {
    private struct State {
        var waiting: [CheckedContinuation<Data, any Error>] = []
        /// Lines that arrived before anyone asked for them.
        var unread: [Data] = []
        /// The end of what it wrote beside its lines.
        var remarks = Data()
        var ended = false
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

        func hear(_ remark: Data) {
            state.withLock { $0.remarks = ($0.remarks + remark).suffix(1 << 16) }
        }

        func end() {
            let waiting = state.withLock { state in
                state.ended = true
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
        // A file can have a warning for every packet. A helper whose warnings
        // nobody reads would wait forever.
        let heard = DispatchSemaphore(value: 0)
        let listener = Thread { [output] in
            while let remark = try? errors.fileHandleForReading.read(upToCount: 1 << 16), !remark.isEmpty {
                output.hear(remark)
            }
            heard.signal()
        }
        let reader = Thread { [process, output] in
            Self.read(lines.fileHandleForReading, to: output)
            if process.isRunning { process.terminate() }
            process.waitUntilExit()
            heard.wait()
            output.end()
        }
        for thread in [listener, reader] {
            thread.qualityOfService = .userInitiated
            thread.start()
        }
    }

    deinit { stop() }

    var processIdentifier: Int32 { process.processIdentifier }

    func stop() {
        if process.isRunning { process.terminate() }
    }

    /// The text after "error: ", once the helper has ended with one.
    var failure: String? {
        let remarks = output.state.withLock { $0.ended ? $0.remarks : Data() }
        return String(decoding: remarks, as: UTF8.self).split(separator: "\n")
            .last { $0.hasPrefix("error: ") }.map { String($0.dropFirst(7)) }
    }

    /// The next line. Requests and replies stay in the same order.
    func line(sending request: Data? = nil) async throws -> Data {
        try await withCheckedThrowingContinuation { reply in
            let ready = output.state.withLock { state -> Result<Data, any Error>? in
                if !state.unread.isEmpty { return .success(state.unread.removeFirst()) }
                if state.ended { return .failure(CaptureSession.Failure.stopped) }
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
                guard line.count <= maxLine else { return }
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
        case invalidFile, unreadable(String?), invalidOutput, incompatible, stopped, refused(String)

        var errorDescription: String? {
            switch self {
            case .invalidFile: "Choose a capture file, not a folder."
            case .unreadable(let reason):
                "Choose a valid pcap or pcapng file." + (reason.map { "\n\nDecoder message: \($0)" } ?? "")
            case .incompatible: "The decoder and viewer are incompatible. Reinstall the complete Fireshark app."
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

    private let url: URL
    let capture: Capture
    let file: FileStamp
    let helper: Helper

    private init(url: URL, capture: Capture, file: FileStamp, helper: Helper) {
        self.url = url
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
        let helper = try await Helper.connect(cli, .browse, ["--", url.path])
        return try await withTaskCancellationHandler {
            do {
                while true {
                    let reply: Reply = try Helper.result(await helper.line())
                    try Task.checkCancellation()
                    if let now = reply.progress {
                        await progress(now)
                    } else if let capture = reply.overview {
                        let session = CaptureSession(url: url, capture: capture, file: file, helper: helper)
                        try session.validateSource()
                        return session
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

    // A replacement may leave the original descriptor readable. Check the
    // path as well as the decoder's per-frame check before publishing a reply.
    private func validateSource() throws {
        guard (try? FileStamp(url)) == file else {
            throw Failure.refused("the capture file has changed since it was opened")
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
        let reply: Reply = try Helper.result(await helper.line(sending: encoder.encode(request) + [10]))
        try validateSource()
        if let error = reply.error { throw Failure.refused(error) }
        guard let value = answer(reply) else { throw Failure.invalidOutput }
        return value
    }

    static func decode<Answer: Decodable>(_ line: Data) throws -> Answer {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        guard let reply = try? decoder.decode(Answer.self, from: line) else { throw Failure.invalidOutput }
        return reply
    }

    /// The version that the helper itself reports, such as "fireshark 1.0.0".
    static func helperVersion(_ cli: URL) async throws -> String {
        String(decoding: try await Helper(cli, ["--version"]).line(), as: UTF8.self)
    }
}
