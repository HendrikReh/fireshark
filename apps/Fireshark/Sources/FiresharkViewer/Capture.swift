import Foundation

struct Packet: Identifiable, Decodable, Sendable {
    struct Frame: Decodable, Sendable, Equatable {
        struct Role: Decodable, Sendable, Equatable {
            let pid: Int?
            let name: String?
            let status: String
        }
        let frameNumber: Int
        let recordOffset: UInt64
        let sectionId: Int
        let interfaceId: Int
        let direction: String
        let process: Role?
        let effectiveProcess: Role?
        let interfaceName: String?
    }
    let index: Int
    let timestamp: String?
    let `protocol`: String
    let source: String
    let destination: String
    let length: Int
    let frame: Frame?

    var id: Int { index }
    var number: Int { frame?.frameNumber ?? index }
    var process: String? {
        guard let role = frame?.process, role.status == "observed" else { return nil }
        return role.name
    }

    func matches(_ text: String) -> Bool {
        text.isEmpty || [`protocol`, source, destination, process ?? ""].contains {
            $0.localizedCaseInsensitiveContains(text)
        }
    }
}

struct PacketDetails: Decodable, Sendable {
    struct Layer: Decodable, Sendable { let type: String }
    struct Issue: Decodable, Sendable {
        let kind: String
        let offset: Int
    }
    let index: Int
    let frame: Packet.Frame
    let layers: [Layer]
    let issues: [Issue]
}

struct PacketPage: Sendable {
    let packets: [Packet]
    let offset: Int
    let query: String
    let hasNext: Bool

    var rangeDescription: String {
        packets.isEmpty ? "0" : "\(offset + 1)–\(offset + packets.count)"
    }
}

struct Capture: Sendable {
    let packets: [Packet]
    let truncated: Bool
    let warnings: Bool

    enum Failure: LocalizedError {
        case invalidFile, unreadable, invalidOutput

        var errorDescription: String? {
            switch self {
            case .invalidFile: "Choose a regular local capture file."
            case .unreadable: "Fireshark could not read this capture. Choose a valid pcap or pcapng file."
            case .invalidOutput: "The packet summary could not be decoded."
            }
        }
    }

    // Drain both pipes concurrently. A stream of skipped-frame diagnostics
    // must not block the analyzer or accumulate unbounded error text.
    private static func diagnostics(_ file: FileHandle) async throws -> Bool {
        try await withCheckedThrowingContinuation { result in
            DispatchQueue.global(qos: .utility).async {
                do {
                    var found = false
                    while let chunk = try file.read(upToCount: 8192), !chunk.isEmpty { found = true }
                    result.resume(returning: found)
                } catch {
                    result.resume(throwing: error)
                }
            }
        }
    }

    static func read(_ url: URL, using cli: URL, limit: Int = 10_000) async throws -> Capture {
        guard url.isFileURL, try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true
        else { throw Failure.invalidFile }
        let task = Process()
        let output = Pipe()
        let errors = Pipe()
        task.executableURL = cli
        task.arguments = ["summary", "--backend", "native", "--json", "--", url.path]
        task.standardInput = FileHandle.nullDevice
        task.standardOutput = output
        task.standardError = errors
        try Task.checkCancellation()
        try task.run()
        return try await withTaskCancellationHandler {
            try await readOutput(task, output: output, errors: errors, limit: limit)
        } onCancel: {
            // A capture with long stretches of skipped frames can leave stdout silent.
            if task.isRunning { task.terminate() }
        }
    }

    private static func readOutput(
        _ task: Process, output: Pipe, errors: Pipe, limit: Int
    ) async throws -> Capture {
        async let warnings = diagnostics(errors.fileHandleForReading)
        let stream = output.fileHandleForReading
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        var packets: [Packet] = []
        var pending = Data()
        var truncated = false
        // Stop the helper on a malformed row or after the preview limit.
        // Close stdout before waiting so a blocked write cannot deadlock.
        do {
            chunks: while let chunk = try stream.read(upToCount: 64 * 1024), !chunk.isEmpty {
                try Task.checkCancellation()
                pending.append(chunk)
                while let newline = pending.firstIndex(of: 10) {
                    if packets.count == limit {
                        truncated = true
                        break chunks
                    }
                    guard let row = try? decoder.decode(Packet.self, from: pending[..<newline])
                    else { throw Failure.invalidOutput }
                    packets.append(row)
                    pending.removeSubrange(...newline)
                }
                guard pending.count <= 1 << 20 else { throw Failure.invalidOutput }
            }
        } catch {
            try? stream.close()
            if task.isRunning { task.terminate() }
            task.waitUntilExit()
            throw error
        }
        try? stream.close()
        if truncated && task.isRunning { task.terminate() }
        task.waitUntilExit()
        try Task.checkCancellation()
        guard truncated || task.terminationStatus == 0 else { throw Failure.unreadable }
        guard truncated || pending.isEmpty else { throw Failure.invalidOutput }
        return try await Capture(packets: packets, truncated: truncated, warnings: warnings)
    }
}
