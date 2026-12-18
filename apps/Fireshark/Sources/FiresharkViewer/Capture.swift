import Foundation

struct Packet: Identifiable, Decodable, Sendable {
    struct Frame: Decodable {
        struct Role: Decodable {
            let name: String?
            let status: String
        }
        let frameNumber: Int
        let process: Role?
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
        try task.run()
        async let warnings = diagnostics(errors.fileHandleForReading)
        let stream = output.fileHandleForReading
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        var packets: [Packet] = []
        var pending = Data()
        var truncated = false
        // Stop the helper on a malformed row or after the first page.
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
        guard truncated || task.terminationStatus == 0 else { throw Failure.unreadable }
        guard truncated || pending.isEmpty else { throw Failure.invalidOutput }
        return try await Capture(packets: packets, truncated: truncated, warnings: warnings)
    }
}
