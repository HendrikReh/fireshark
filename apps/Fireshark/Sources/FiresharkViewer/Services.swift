import Foundation

/// How to arrange the services of the packets in the list.
struct ServiceOptions: Encodable, Equatable, Sendable {
    enum Grouping: String, CaseIterable, Encodable, Sendable { case service, app }
    enum Order: String, CaseIterable, Encodable, Sendable { case first, name, bytes, duration }

    var by = Grouping.service
    /// Earliest or alphabetical first, but most bytes and longest first.
    var sort = Order.first
    var reversed = false
    var failures = false
}

/// The packets of some connections or DNS lookups, or of the whole group they are in.
struct Scope: Encodable, Equatable, Sendable {
    /// Numbers of packets, one for each connection or lookup.
    let packets: [Int]
    /// Nil means only the connections and lookups themselves.
    let by: ServiceOptions.Grouping?
    let label: String

    private enum CodingKeys: CodingKey { case packets, by }
}

/// What the helper reports about all groups.
struct ServiceSummary: Decodable, Equatable, Sendable {
    /// Where an entry is in the list. `entry` is nil if a filter hides it.
    struct Place: Decodable, Equatable, Sendable {
        let group: Int
        let entries: Int
        let entry: Int?
    }
    let groups: Int
    let connections: Int
    let lookups: Int
    let failed: Int
    /// The capture names processes, so grouping by app is useful.
    let hasApps: Bool
    /// The time that the bars cover.
    let first: String?
    let last: String?
    let spanMs: Double
    let places: [Place?]
}

struct ServiceGroup: Decodable, Sendable {
    enum Kind: String, Decodable, Sendable {
        case service, address, lookups, other, app
        case unknownApp = "unknown_app"
    }
    /// The number of one of its packets, which stands for the group in requests.
    let id: Int
    let name: String
    let kind: Kind
    /// The name rests only on DNS answers.
    let inferred: Bool
    /// Names that DNS gave for the address, if there are several.
    let candidates: [String]?
    let candidatesTruncated: Bool
    let connections: Int
    let lookups: Int
    let failed: Int
    let packets: Int
    let wireBytes: Int
    let firstFrame: Int
    let durationMs: Double?
    let totalEntries: Int
    /// Start and end of its busy times, in milliseconds from the first bar.
    let bars: [[Double]]

    /// What the title alone would not tell.
    var note: String {
        if inferred { return "name from DNS" }
        guard let candidates, !candidates.isEmpty else { return "" }
        let shown = candidates.prefix(2)
        let more = candidates.count - shown.count
        if more == 0 { return "maybe " + shown.joined(separator: " or ") }
        return "maybe " + shown.joined(separator: ", ") + " or \(more)\(candidatesTruncated ? "+" : "") more"
    }

    var help: String {
        if inferred {
            return "\(name)\nNo connection sent this name. A DNS answer gave this address for it."
        }
        guard let candidates, !candidates.isEmpty else { return name }
        return "\(name)\nDNS answers gave this address for several names: " + candidates.joined(separator: ", ")
    }

    var facts: String {
        var parts: [String] = []
        if connections > 0 { parts.append(counted(connections, "connection")) }
        if lookups > 0 { parts.append(counted(lookups, "DNS lookup")) }
        if parts.isEmpty { parts.append(counted(packets, "packet")) }
        return parts.joined(separator: ", ")
    }

    var problem: String? { failed > 0 ? "\(failed.formatted()) failed" : nil }
}

struct ServiceEntry: Decodable, Sendable {
    enum Kind: String, Decodable, Sendable { case connection, lookup, other }
    enum NameSource: String, Decodable, Sendable { case tls, http, dns }
    struct Lookup: Decodable, Sendable {
        let recordType: String?
        let answers: [String]
        let responseMs: Double?
    }
    struct Request: Decodable, Sendable {
        let method: String?
        let host: String?
        let uri: String?
        let status: Int?
    }
    struct Failure: Decodable, Sendable {
        enum Kind: String, Decodable, Sendable {
            case refused, unreachable
            case noReply = "no_reply"
            case dnsError = "dns_error"
            case httpError = "http_error"
        }
        let kind: Kind
        let detail: String?

        var text: String {
            switch kind {
            case .refused: "Connection refused"
            case .noReply: "No reply recorded"
            case .unreachable: "Unreachable"
            case .dnsError: detail ?? "DNS error"
            case .httpError: "HTTP \(detail ?? "error")"
            }
        }
    }
    let kind: Kind
    let `protocol`: String
    let client: String?
    let server: String?
    let name: String?
    let nameSource: NameSource?
    let app: String?
    let packets: Int
    let wireBytes: Int
    let firstFrame: Int
    let startMs: Double?
    let durationMs: Double?
    let lookup: Lookup?
    /// Only the first ones.
    let requests: [Request]?
    let totalRequests: Int?
    let failures: [Failure]?
    let reset: Bool?

    /// Below an app, the service is the news. Below a service, the server is.
    func title(by grouping: ServiceOptions.Grouping) -> String {
        switch kind {
        case .connection: (grouping == .app ? name : nil) ?? server ?? `protocol`
        case .lookup: "DNS lookup"
        case .other: `protocol`
        }
    }

    func isInferred(by grouping: ServiceOptions.Grouping) -> Bool {
        grouping == .app && kind == .connection && nameSource == .dns
    }

    func note(by grouping: ServiceOptions.Grouping) -> String {
        switch kind {
        case .connection:
            var parts: [String] = []
            if isInferred(by: grouping) { parts.append("name from DNS") }
            if grouping == .app, name != nil, let server { parts.append(server) }
            if let client { parts.append("from \(client)") }
            return parts.joined(separator: ", ")
        case .lookup:
            let type = lookup?.recordType.map { " (\($0))" } ?? ""
            return (name ?? "unknown name") + type
        case .other: return ""
        }
    }

    /// Names the entry above its packets.
    var label: String {
        switch kind {
        case .connection: "Connection " + [client, server].compactMap { $0 }.joined(separator: " ↔ ")
        case .lookup: "DNS lookup \(name ?? "")"
        case .other: `protocol`
        }
    }

    /// The whole entry in one line, except for what failed.
    var description: String {
        let parts = kind == .lookup
            ? [label + (lookup?.recordType.map { " (\($0))" } ?? ""), facts]
            : [[name, server].compactMap { $0 }.joined(separator: ", "), facts]
        return (parts + [counted(packets, "packet"), shortSize(wireBytes)]).filter { !$0.isEmpty }
            .joined(separator: " · ")
    }

    var facts: String {
        switch kind {
        case .connection:
            var parts = [`protocol`]
            if let requests, let first = requests.first {
                let count = totalRequests ?? requests.count
                if count == 1 {
                    parts.append([first.method, first.uri].compactMap { $0 }.joined(separator: " "))
                } else {
                    parts.append(counted(count, "request"))
                }
            }
            if reset == true { parts.append("ended by reset") }
            return parts.filter { !$0.isEmpty }.joined(separator: ", ")
        case .lookup:
            let answers = lookup?.answers ?? []
            let more = answers.count - 2
            return answers.prefix(2).joined(separator: ", ") + (more > 0 ? " and \(more) more" : "")
        case .other: return counted(packets, "packet")
        }
    }

    var problem: String? {
        guard let failures, !failures.isEmpty else { return nil }
        return failures.map(\.text).joined(separator: ", ")
    }
}

/// A selected row of the services view.
enum ServiceSelection: Sendable {
    case group(ServiceGroup), entry(ServiceEntry)

    /// The number of a packet that stands for it, whatever the filters.
    var id: Int {
        switch self {
        case .group(let group): group.id
        case .entry(let entry): entry.firstFrame
        }
    }
    var isGroup: Bool { if case .group = self { true } else { false } }
    /// The number of its first packet.
    var packet: Int {
        switch self {
        case .group(let group): group.firstFrame
        case .entry(let entry): entry.firstFrame
        }
    }

    func scope(by grouping: ServiceOptions.Grouping) -> Scope {
        switch self {
        case .group(let group):
            Scope(packets: [group.id], by: grouping, label: (grouping == .app ? "App " : "Service ") + group.name)
        case .entry(let entry): Scope(packets: [entry.firstFrame], by: nil, label: entry.label)
        }
    }
}

/// The arrangement of the services for one packet list.
@MainActor
final class ServiceTree {
    let options: ServiceOptions
    let summary: ServiceSummary
    let groups: Pages<ServiceGroup>
    /// Groups to open, and the selected line, both from the list before.
    let open: [ServiceSummary.Place]
    let selected: ServiceSummary.Place?
    /// Rows that arrived: groups if `group` is nil, otherwise entries of a group.
    var arrived: (_ group: Int?, Range<Int>) -> Void = { _, _ in }
    private var entries: [Int: Pages<ServiceEntry>] = [:]
    private let read: @MainActor (Int, Range<Int>) async -> [ServiceEntry]?

    init(
        options: ServiceOptions, summary: ServiceSummary, groups: Pages<ServiceGroup>,
        open: [ServiceSummary.Place], selected: ServiceSummary.Place?,
        read: @escaping @MainActor (Int, Range<Int>) async -> [ServiceEntry]?
    ) {
        self.options = options
        self.summary = summary
        self.groups = groups
        self.open = open
        self.selected = selected
        self.read = read
        groups.arrived = { [weak self] in self?.arrived(nil, $0) }
    }

    func entry(_ row: Int, of group: Int, total: Int) -> ServiceEntry? {
        if let pages = entries[group] { return pages[row] }
        let pages = Pages(total: total) { [read] in await read(group, $0) }
        pages.arrived = { [weak self] in self?.arrived(group, $0) }
        entries[group] = pages
        return pages[row]
    }
}

/// "0.4 ms", "12 ms" or as long times are written elsewhere.
func shortTime(_ milliseconds: Double) -> String {
    if milliseconds > 0, milliseconds < 0.05 { return "< 0.1 ms" }
    if milliseconds >= 999.5 { return elapsed(milliseconds / 1000) }
    return String(format: milliseconds < 9.95 ? "%.1f ms" : "%.0f ms", milliseconds)
}
