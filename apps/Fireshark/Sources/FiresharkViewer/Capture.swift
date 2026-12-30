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

    var day: Substring? { timestamp?.split(separator: "T").first }
    var clock: String? {
        timestamp?.split(separator: "T").last.map { $0.replacingOccurrences(of: "Z", with: "") }
    }
}

struct PacketDetail: Decodable, Sendable {
    struct Field: Decodable, Sendable {
        let id: String?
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
            func value(_ id: String) -> String? { fields.first { $0.id == id }?.values.first }
            let endpoints: [(String, String, String?)] = [
                ("ip.src", "ip.dst", nil),
                ("tcp.srcport", "tcp.dstport", "tcp.flags"),
                ("udp.srcport", "udp.dstport", nil),
                ("arp.spa", "arp.tpa", nil),
                ("viewer.eth.src", "viewer.eth.dst", nil),
                ("wlan.sa", "wlan.da", "viewer.wlan.flags")
            ]
            for (from, to, flags) in endpoints {
                if let source = value(from), let destination = value(to) {
                    return "\(source) → \(destination)" + (flags.flatMap(value).map { "  \($0)" } ?? "")
                }
            }
            return ["viewer.primary", "viewer.secondary"].compactMap(value).joined(separator: " · ")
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

struct ProtocolCount: Identifiable, Equatable, Decodable, Sendable {
    let name: String
    let count: Int
    var id: String { name }
}

/// What the helper reports about the whole file.
struct Capture: Decodable, Sendable {
    let packets: Int
    let conversations: Int
    let first: String?
    let last: String?
    /// Most frequent first.
    let protocols: [ProtocolCount]
    let issues: Int
    /// Frames that could not be decoded, with the reasons for the first of them.
    let skipped: Int
    let warnings: [String]
    /// The file has more packets than the helper keeps.
    let truncated: Bool
    /// Why the file could not be read to its end.
    let damage: String?

    var spansDays: Bool { first?.prefix(10) != last?.prefix(10) }

    /// One line for the title bar.
    var summary: String {
        var parts = [counted(packets, "packet") + (truncated ? " shown" : "")]
        if conversations > 0 { parts.append(counted(conversations, "conversation")) }
        if let first = first.flatMap(date), let last = last.flatMap(date) {
            parts.append(elapsed(last.timeIntervalSince(first)))
        }
        return parts.joined(separator: " · ")
    }
}

/// The time of a timestamp such as 2026-12-29T14:13:20.000Z, with its day if needed.
func clock(_ timestamp: String, day: Bool) -> String {
    let text = timestamp.replacingOccurrences(of: "Z", with: "").replacingOccurrences(of: "T", with: " ")
    return day ? text : String(text.split(separator: " ").last ?? "")
}

/// Which packets to list, and in what order.
struct Query: Encodable, Equatable, Sendable {
    enum Column: String, CaseIterable, Encodable, Sendable {
        case number, time, `protocol`, source, destination, bytes, process
    }
    struct Sort: Encodable, Equatable, Sendable {
        var column: Column
        var descending = false
    }
    /// Every word must match the protocol, an address, a port or the process name.
    var text = ""
    var `protocol`: String?
    var issuesOnly = false
    /// An address, with or without a port, that one end of the packet must have.
    var address: String?
    var conversation: Int?
    /// A connection, DNS lookup or whole service, chosen in the services view.
    var scope: Scope?
    /// Later columns order packets that are equal in the earlier ones.
    var sort = [Sort(column: .number)]
    /// A packet whose row in the new list the helper should report.
    var selected: Int?

    var isFiltered: Bool {
        !text.isEmpty || `protocol` != nil || issuesOnly || address != nil || conversation != nil
            || scope != nil
    }
}
