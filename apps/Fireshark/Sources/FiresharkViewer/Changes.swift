import Foundation

/// What apps do differently after some time than before it. The names are those
/// of `fireshark changes --json`.
struct ChangeList: Decodable, Sendable {
    enum Period: String, Sendable { case before, after }

    /// One of the recordings.
    struct Facts: Decodable, Sendable {
        let firstSeen: String?
        let durationMs: Double?
        let packets: Int
        let connections: Int
        let hasApps: Bool
    }
    struct App: Decodable, Sendable {
        let app: String
        let connections: Int
    }
    /// The changes of one app. `app` is nil if the recordings do not name apps.
    struct Section: Equatable, Sendable {
        let app: String?
        let updated: Bool
        var changes: [Int]
    }

    let before: Facts
    let after: Facts
    /// What makes the result less certain, in full sentences.
    let limits: [String]
    let appsOnlyBefore: [App]
    let appsOnlyAfter: [App]
    let totalChanges: Int
    /// By app. Only the first ones if there are very many.
    let changes: [Change]

    /// Everything to know before trusting the changes.
    var notes: [String] {
        var notes = limits
        for (apps, which) in [(appsOnlyBefore, "first"), (appsOnlyAfter, "second")] where !apps.isEmpty {
            let names = apps.map { "\($0.app) (\(counted($0.connections, "connection")))" }
            notes.append("Only in the \(which) recording: \(names.joined(separator: ", ")).")
        }
        if changes.count < totalChanges {
            notes.append("Only the first \(changes.count.formatted()) of \(totalChanges.formatted()) changes are listed.")
        }
        return notes
    }

    /// The changes that match every word, by their place in `changes`.
    func sections(matching text: String) -> [Section] {
        var sections: [Section] = []
        for (at, change) in changes.enumerated() where change.matches(text) {
            if let last = sections.last, last.app == change.app {
                sections[sections.count - 1].changes.append(at)
            } else {
                sections.append(Section(app: change.app, updated: change.appUpdated, changes: [at]))
            }
        }
        return sections
    }
}

struct Change: Decodable, Sendable {
    enum Kind: String, CaseIterable, Decodable, Sendable {
        case newServer = "new_server"
        case serverFails = "server_fails"
        case sendsMore = "sends_more"
        case unencrypted

        var title: String {
            switch self {
            case .newServer: "New server"
            case .serverFails: "No longer works"
            case .sendsMore: "Sends much more"
            case .unencrypted: "Unencrypted"
            }
        }

        /// What the earlier recording has, if it has nothing to show.
        var nothingBefore: String {
            switch self {
            case .newServer: "No contact with this server"
            case .serverFails: "Not contacted"
            case .sendsMore: "Nothing sent"
            case .unencrypted: "No unencrypted web requests"
            }
        }
    }

    /// The connections and DNS lookups in one of the recordings.
    struct Side: Decodable, Sendable {
        let connections: Int
        let lookups: Int
        let failed: Int
        let unresolved: Int?
        let uploadedBytes: Int
        let uploadedBytesPerHour: Int?
        /// At most 3 of them.
        let evidence: [ServiceEntry]

        var facts: String {
            var parts: [String] = []
            if connections > 0 { parts.append(counted(connections, "connection")) }
            if lookups > 0 { parts.append(counted(lookups, "DNS lookup")) }
            if failed > 0 { parts.append("\(failed.formatted()) failed") }
            if let unresolved, unresolved > 0 { parts.append("\(unresolved.formatted()) unresolved") }
            if uploadedBytes > 0 { parts.append("\(shortSize(uploadedBytes)) sent") }
            if let uploadedBytesPerHour { parts.append("\(shortSize(uploadedBytesPerHour)) per hour") }
            return parts.joined(separator: " · ")
        }

        var hidden: Int { connections + lookups - evidence.count }
    }

    let kind: Kind
    let app: String?
    let processes: [String]?
    /// The app has a different build in the later recording.
    let appUpdated: Bool
    /// One plain sentence.
    let summary: String
    let server: String?
    let names: [String]?
    /// The names rest only on DNS answers.
    let inferred: Bool
    let before: Side
    let after: Side

    subscript(period: ChangeList.Period) -> Side { period == .before ? before : after }

    var title: String {
        if kind == .serverFails && (after.unresolved ?? 0) > 0 { return "Failed and unresolved" }
        return kind.title
    }

    /// Tells the line apart from the others, for VoiceOver.
    var label: String { [app, title, server].compactMap { $0 }.joined(separator: ", ") }

    /// What the sentence leaves out.
    var notes: [String] {
        var notes: [String] = []
        let names = (names ?? []).filter { $0 != server }
        if !names.isEmpty { notes.append("Names: " + names.joined(separator: ", ")) }
        if inferred { notes.append("The name is a guess from DNS. No connection sent it.") }
        if let processes, !processes.isEmpty { notes.append("Processes: " + processes.joined(separator: ", ")) }
        if appUpdated { notes.append("The app was updated between the recordings.") }
        return notes
    }

    /// Every word must be part of what is known about the change.
    func matches(_ text: String) -> Bool {
        let known = [summary, title, app, server].compactMap { $0 } + (names ?? []) + (processes ?? [])
        return text.split(whereSeparator: \.isWhitespace).allSatisfy { word in
            known.contains { $0.localizedCaseInsensitiveContains(word) }
        }
    }
}

/// Two recordings, and what changed between them.
struct Comparison: Sendable {
    struct Recording: Sendable {
        let url: URL
        let file: CaptureSession.FileStamp
    }

    enum Failure: LocalizedError, Equatable {
        case sameFile(String), unreadable(String, String?), changed(String)

        var errorDescription: String? {
            switch self {
            case .sameFile(let name): "“\(name)” cannot be compared with itself. Choose another recording."
            case .unreadable(let which, let reason):
                "Fireshark cannot read the \(which).\n\nDecoder message: \(reason ?? "none")"
            case .changed(let name): "“\(name)” has changed since it was opened or compared. Open it and compare again."
            }
        }
    }

    let before: Recording
    let after: Recording
    let list: ChangeList

    subscript(period: ChangeList.Period) -> Recording { period == .before ? before : after }

    /// The file name, with its folder if the other file has the same name.
    func name(_ period: ChangeList.Period) -> String {
        let url = self[period].url, name = url.lastPathComponent
        guard before.url.lastPathComponent == after.url.lastPathComponent else { return name }
        return url.deletingLastPathComponent().lastPathComponent + "/" + name
    }

    /// Run `fireshark changes`, so that both give the same answer. Cancelling the
    /// calling task stops it.
    static func read(_ before: URL, _ after: URL, using cli: URL) async throws -> Comparison {
        let files = try [before, after].map(CaptureSession.FileStamp.init)
        guard files[0] != files[1] else { throw Failure.sameFile(before.lastPathComponent) }
        try Task.checkCancellation()
        let helper = try Helper(cli, ["changes", "--json", "--limit", "1000", "--", before.path, after.path])
        let line = try await withTaskCancellationHandler {
            do {
                return try await helper.line()
            } catch {
                try Task.checkCancellation()
                throw unreadable(helper.failure, before, after)
            }
        } onCancel: {
            helper.stop()
        }
        // Packet numbers would point to other packets.
        for (url, file) in zip([before, after], files) where try CaptureSession.FileStamp(url) != file {
            throw Failure.changed(url.lastPathComponent)
        }
        return Comparison(
            before: Recording(url: before, file: files[0]), after: Recording(url: after, file: files[1]),
            list: try CaptureSession.decode(line))
    }

    /// The command puts the path of the file before the reason.
    private static func unreadable(_ message: String?, _ before: URL, _ after: URL) -> Failure {
        for (which, url) in [("earlier", before), ("later", after)] {
            let path = url.path + ": "
            if let message, message.hasPrefix(path) {
                let reason = String(message.dropFirst(path.count))
                return .unreadable("\(which) recording “\(url.lastPathComponent)”", reason)
            }
        }
        return .unreadable("recordings", message)
    }
}

func shortSize(_ bytes: Int) -> String { bytes.formatted(.byteCount(style: .file)) }
