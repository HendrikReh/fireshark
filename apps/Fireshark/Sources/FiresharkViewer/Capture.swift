import Foundation

struct ProcessRole: Decodable, Sendable {
    let status: String
    let name: String?
    let pid: Int?

    /// The recorded name, or why there is none. Nil when nothing was recorded.
    var label: String? {
        switch status {
        case "observed": name ?? pid.map { "PID \($0)" }
        case "conflicting": "Conflicting records"
        case "invalid", "unresolved": "Unreadable record"
        default: nil
        }
    }
}

struct FrameInfo: Decodable, Sendable {
    let process: ProcessRole?
    let effectiveProcess: ProcessRole?
    let interfaceName: String?
    let direction: String?
}

struct Packet: Identifiable, Decodable, Sendable {
    let index: Int
    let timestamp: String?
    let `protocol`: String
    let source: String
    let destination: String
    let length: Int
    let streamId: Int?
    let hasIssues: Bool?
    let frame: FrameInfo?

    var id: Int { index }
    /// An observed process name only. Other states must not look like a name.
    var process: String? { frame?.process?.status == "observed" ? frame?.process?.name : nil }

    // Sort keys. Table columns need non-optional values.
    var sortTime: String { timestamp ?? "" }
    var sortProcess: String { process ?? "" }

    var day: Substring? { timestamp?.split(separator: "T").first }
    var clock: String? {
        timestamp?.split(separator: "T").last.map { $0.replacingOccurrences(of: "Z", with: "") }
    }

    /// Every word must match some column, so "tls 443" narrows instead of widening.
    func matches(_ text: String) -> Bool {
        text.split(whereSeparator: \.isWhitespace).allSatisfy { word in
            [`protocol`, source, destination, process ?? ""].contains {
                $0.localizedCaseInsensitiveContains(word)
            }
        }
    }

    /// Unlike search, this compares whole addresses, so 192.168.1.1 does not match
    /// 192.168.1.112. An address without a port matches every port. IPv6 addresses
    /// are in brackets, so a colon after the address always starts a port.
    func involves(_ address: String) -> Bool {
        [source, destination].contains { $0 == address || $0.hasPrefix(address + ":") }
    }
}

struct PacketDetail: Decodable, Sendable {
    struct Field: Decodable, Sendable {
        let name: String
        let values: [String]
    }
    struct Layer: Decodable, Sendable {
        let name: String
        let offset: Int?
        let length: Int?
        let fields: [Field]

        var range: Range<Int>? {
            guard let offset, let length, offset >= 0, length > 0 else { return nil }
            return offset..<(offset + length)
        }

        /// One line that stands in for the fields while the layer is collapsed.
        var summary: String {
            func value(_ name: String) -> String? { fields.first { $0.name == name }?.values.first }
            for (from, to) in [("Source", "Destination"), ("Source port", "Destination port"),
                               ("Sender IP", "Target IP")] {
                if let source = value(from), let destination = value(to) {
                    return "\(source) → \(destination)" + (value("Flags").map { "  \($0)" } ?? "")
                }
            }
            return fields.prefix(2).compactMap(\.values.first).joined(separator: " · ")
        }
    }
    struct Issue: Decodable, Sendable {
        let kind: String
        let offset: Int
    }
    let index: Int
    let timestamp: String?
    let length: Int
    let originalLength: Int
    let frame: FrameInfo?
    let layers: [Layer]
    let issues: [Issue]
    let bytes: String

    var data: [UInt8] {
        let digits = Array(bytes.utf8)
        return stride(from: 0, to: digits.count - 1, by: 2).compactMap {
            UInt8(String(decoding: digits[$0...($0 + 1)], as: UTF8.self), radix: 16)
        }
    }

    /// Plain text for the clipboard.
    var text: String {
        layers.map { layer in
            ([layer.name] + layer.fields.map { "  \($0.name): \($0.values.joined(separator: ", "))" })
                .joined(separator: "\n")
        }.joined(separator: "\n")
    }
}

/// Bounded text from the helper's standard error.
struct Diagnostics: Sendable {
    static let limit = 100
    var warnings: [String] = []
    var warningCount = 0
    var failure: String?

    mutating func add(_ line: String) {
        if line.hasPrefix("warning: ") {
            warningCount += 1
            if warnings.count < Self.limit { warnings.append(String(line.dropFirst(9))) }
        } else if line.hasPrefix("error: ") {
            failure = String(line.dropFirst(7))
        }
    }
}

struct Capture: Sendable {
    let packets: [Packet]
    let truncated: Bool
    let diagnostics: Diagnostics

    enum Failure: LocalizedError, Equatable {
        case invalidFile, unreadable(String?), invalidOutput

        var errorDescription: String? {
            switch self {
            case .invalidFile: "Choose a capture file, not a folder."
            case .unreadable(let reason):
                "Choose a valid pcap or pcapng file." + (reason.map { "\n\nDecoder message: \($0)" } ?? "")
            case .invalidOutput: "The decoder returned something this version of Fireshark cannot read."
            }
        }
    }

    // Drain both pipes concurrently. A stream of skipped-frame diagnostics
    // must not block the analyzer or accumulate unbounded error text.
    private static func diagnostics(_ file: FileHandle) async throws -> Diagnostics {
        try await withCheckedThrowingContinuation { result in
            DispatchQueue.global(qos: .utility).async {
                do {
                    var found = Diagnostics()
                    var pending = Data()
                    while let chunk = try file.read(upToCount: 8192), !chunk.isEmpty {
                        pending.append(chunk)
                        while let newline = pending.firstIndex(of: 10) {
                            found.add(String(decoding: pending[..<newline], as: UTF8.self))
                            pending.removeSubrange(...newline)
                        }
                        if pending.count > 1 << 16 { pending.removeAll() }
                    }
                    if !pending.isEmpty { found.add(String(decoding: pending, as: UTF8.self)) }
                    result.resume(returning: found)
                } catch {
                    result.resume(throwing: error)
                }
            }
        }
    }

    /// The version that the helper itself reports, such as "fireshark 1.0.0".
    static func helperVersion(_ cli: URL) async throws -> String {
        var version = ""
        _ = try await run(cli, ["--version"], maxLine: 1024) { line in
            version = String(decoding: line, as: UTF8.self)
            return true
        }
        guard !version.isEmpty else { throw Failure.invalidOutput }
        return version
    }

    /// Run the helper and pass each output line to `row`, which returns false to stop early.
    /// Cancelling the calling task stops the helper.
    private static func run(
        _ cli: URL, _ arguments: [String], maxLine: Int, row: (Data) throws -> Bool
    ) async throws -> Diagnostics {
        let task = Process()
        let output = Pipe()
        let errors = Pipe()
        task.executableURL = cli
        task.arguments = arguments
        task.standardInput = FileHandle.nullDevice
        task.standardOutput = output
        task.standardError = errors
        try Task.checkCancellation()
        try task.run()
        return try await withTaskCancellationHandler {
            async let found = diagnostics(errors.fileHandleForReading)
            let stream = output.fileHandleForReading
            var pending = Data()
            var stopped = false
            // Stop the helper on a malformed row or when the caller has enough.
            // Close stdout before waiting so a blocked write cannot deadlock.
            do {
                chunks: while let chunk = try stream.read(upToCount: 64 * 1024), !chunk.isEmpty {
                    pending.append(chunk)
                    while let newline = pending.firstIndex(of: 10) {
                        guard try row(Data(pending[..<newline])) else {
                            stopped = true
                            break chunks
                        }
                        pending.removeSubrange(...newline)
                    }
                    guard pending.count <= maxLine else { throw Failure.invalidOutput }
                }
            } catch {
                try? stream.close()
                if task.isRunning { task.terminate() }
                task.waitUntilExit()
                throw error
            }
            try? stream.close()
            if stopped && task.isRunning { task.terminate() }
            task.waitUntilExit()
            let diagnostics = try await found
            try Task.checkCancellation()
            guard stopped || task.terminationStatus == 0 else { throw Failure.unreadable(diagnostics.failure) }
            guard stopped || pending.isEmpty else { throw Failure.invalidOutput }
            return diagnostics
        } onCancel: {
            if task.isRunning { task.terminate() }
        }
    }

    private static func decode<Row: Decodable>(_ type: Row.Type, _ data: Data) throws -> Row {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        guard let row = try? decoder.decode(type, from: data) else { throw Failure.invalidOutput }
        return row
    }

    private static func validate(_ url: URL) throws {
        guard url.isFileURL else { throw Failure.invalidFile }
        guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true
        else { throw Failure.invalidFile }
    }

    static func read(_ url: URL, using cli: URL, limit: Int = 10_000) async throws -> Capture {
        try validate(url)
        var packets: [Packet] = []
        var truncated = false
        let diagnostics = try await run(
            cli, ["summary", "--backend", "native", "--json", "--", url.path], maxLine: 1 << 20
        ) { line in
            if packets.count == limit {
                truncated = true
                return false
            }
            packets.append(try decode(Packet.self, line))
            return true
        }
        return Capture(packets: packets, truncated: truncated, diagnostics: diagnostics)
    }

    static func detail(_ index: Int, of url: URL, using cli: URL) async throws -> PacketDetail {
        try validate(url)
        var detail: PacketDetail?
        // A frame can hold megabytes, and hex doubles its size.
        _ = try await run(
            cli, ["detail", "--backend", "native", "--json", "--", url.path, String(index)], maxLine: 64 << 20
        ) { line in
            detail = try decode(PacketDetail.self, line)
            return true
        }
        guard let detail else { throw Failure.invalidOutput }
        return detail
    }
}
