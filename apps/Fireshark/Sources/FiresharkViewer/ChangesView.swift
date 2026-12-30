import SwiftUI

extension Change.Kind {
    /// Each kind has a shape of its own, so that the color only helps.
    var symbol: String {
        switch self {
        case .newServer: "plus.circle.fill"
        case .serverFails: "exclamationmark.triangle.fill"
        case .sendsMore: "arrow.up.circle.fill"
        case .unencrypted: "lock.open.fill"
        }
    }

    var color: Color {
        switch self {
        case .newServer: .blue
        case .serverFails: .orange
        case .sendsMore: .purple
        case .unencrypted: .pink
        }
    }
}

/// What each app does differently than in an earlier recording.
struct ChangesView: View {
    @ObservedObject var model: ViewerModel

    var body: some View {
        content.frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder private var content: some View {
        if let name = model.comparing {
            ComparisonProgress(name: name) { model.cancelComparison() }
        } else if let comparison = model.comparison {
            if let page = model.changePage {
                VStack(spacing: 0) {
                    ChangeRows(
                        list: comparison.list, page: page, selected: $model.selectedChange,
                        earlier: comparison.name(.before), clear: { model.clearFilters() },
                        show: { model.showPackets(of: $0, $1) })
                    if page.isPartial {
                        Divider()
                        HStack {
                            Text("Showing \(page.offset + 1)–\(page.end) of \(page.totalMatches) matching changes")
                                .monospacedDigit()
                            Spacer()
                            Button("Previous") {
                                model.showChangePage(at: max(0, page.offset - Comparison.pageSize))
                            }.disabled(page.offset == 0)
                            Button("Next") { model.showChangePage(at: page.end) }.disabled(!page.hasNext)
                        }
                        .controlSize(.small).padding(8)
                    }
                }
            } else {
                VStack {
                    ProgressView("Searching changes…")
                    Button("Cancel") { model.cancelComparison() }.keyboardShortcut(.cancelAction)
                }
            }
        } else {
            chooser
        }
    }

    private var chooser: some View {
        ContentUnavailableView {
            Label("Compare with an earlier recording", systemImage: "arrow.left.arrow.right")
        } description: {
            Text("Fireshark lists what each app does differently in “\(model.url?.lastPathComponent ?? "")”: new servers, "
                + "failed attempts to reach servers, much more data sent and unencrypted web requests.")
        } actions: {
            let recents = model.recents.filter { $0 != model.url }.prefix(5)
            VStack(spacing: 6) {
                Button("Choose Earlier Recording…") { model.chooseFile(earlier: true) }
                    .buttonStyle(.borderedProminent).controlSize(.large)
                if !recents.isEmpty { Text("Recent").font(.headline).padding(.top, 12) }
                ForEach(recents, id: \.self) { url in
                    Button { model.compare(with: url) } label: {
                        Label(url.lastPathComponent, systemImage: "doc")
                    }
                    .buttonStyle(.link).help("Compare with \(url.path)")
                }
            }
        }
    }
}

private struct ComparisonProgress: View {
    let name: String
    let cancel: () -> Void
    @ViewState private var shown = false

    var body: some View {
        VStack(spacing: 12) {
            ProgressView()
            Text("Comparing with \(name)…").foregroundStyle(.secondary)
            Button("Cancel", action: cancel).keyboardShortcut(.cancelAction)
        }
        .opacity(shown ? 1 : 0)
        // Small files must not flash.
        .task {
            try? await Task.sleep(for: .milliseconds(250))
            shown = true
        }
    }
}

/// Names the recordings, beside the choice of the view.
struct ChangesBar: View {
    @ObservedObject var model: ViewerModel

    var body: some View {
        if model.comparing == nil, let comparison = model.comparison {
            let (before, after) = (comparison.name(.before), comparison.name(.after))
            Text("\(before) → \(after)").lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                .help("\(comparison.before.url.path)\n\(comparison.after.url.path)")
                .accessibilityLabel("\(after) compared with \(before)")
            Spacer(minLength: 0)
            Text(count(comparison.list)).monospacedDigit().foregroundStyle(.secondary).fixedSize()
            Group {
                Button("Swap") { model.swapRecordings() }.help("Treat \(after) as the earlier recording")
                Button("Compare with Another…") { model.chooseFile(earlier: true) }
                    .help("Choose another earlier recording for \(after)")
            }
            .controlSize(.small).fixedSize()
        } else {
            Spacer(minLength: 0)
        }
    }

    private func count(_ list: ChangeList) -> String {
        let all = counted(list.totalChanges, "change")
        guard let page = model.changePage, !page.text.isEmpty else { return all }
        return "\(page.totalMatches.formatted()) of \(all)"
    }
}

/// One line for each change, by app. It does not know where the changes come from.
struct ChangeRows: View {
    /// Stands for the first line, which describes the comparison.
    private static let overview = -1

    let list: ChangeList
    let page: ChangePage
    @Binding var selected: Int?
    /// The name of the earlier recording.
    let earlier: String
    let clear: () -> Void
    let show: (Change, ChangeList.Period) -> Void
    @Environment(\.isSearching) private var isSearching
    @FocusState private var focused: Bool

    var body: some View {
        let sections = page.sections
        // A line that the search hides is not selected.
        let visible = selected.flatMap { page.positions.contains($0) ? $0 : nil }
        List(selection: Binding(
            get: { visible ?? Self.overview }, set: { selected = $0.flatMap { $0 == Self.overview ? nil : $0 } }
        )) {
            ChangeLine(
                symbol: "info.circle.fill", color: .secondary, title: "About this comparison",
                note: list.notes.isEmpty ? "" : counted(list.notes.count, "note"), selected: visible == nil
            )
            .tag(Self.overview)
            ForEach(sections, id: \.changes.first) { section in
                Section {
                    ForEach(section.changes, id: \.self) { at in
                        let change = page.changes[at]
                        let position = page.positions[at]
                        ChangeLine(
                            symbol: change.kind.symbol, color: change.kind.color, title: change.summary,
                            note: change.title, selected: position == visible
                        )
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel(change.label).accessibilityValue(change.summary)
                        .tag(position)
                    }
                } header: {
                    Text((section.app ?? "All traffic") + (section.updated ? " (updated)" : ""))
                }
            }
        }
        .listStyle(.inset)
        .focused($focused)
        // A search replaces the page while the user is still typing.
        .onAppear { if !isSearching { focused = true } }
        .accessibilityLabel("Changes")
        .contextMenu(forSelectionType: Int.self) { chosen in
            if let change = change(chosen) { menu(change) }
        } primaryAction: { chosen in
            if let change = change(chosen) { show(change, .after) }
        }
        .overlay { if page.totalMatches == 0 { empty } }
    }

    private func change(_ chosen: Set<Int>) -> Change? {
        chosen.first.flatMap { page.change(at: $0) }
    }

    @ViewBuilder private func menu(_ change: Change) -> some View {
        Button("Show Packets") { show(change, .after) }
        if !change.before.evidence.isEmpty {
            Button("Show Packets in “\(earlier)”") { show(change, .before) }
        }
        Divider()
        Button("Copy Description") { copyText(change.summary) }
        if let server = change.server { Button("Copy Server") { copyText(server) } }
    }

    @ViewBuilder private var empty: some View {
        if list.totalChanges == 0 {
            ContentUnavailableView(
                "No changes found", systemImage: "checkmark.circle",
                description: Text("No new servers, no servers that stopped working, no app that sends much more, "
                    + "and no new unencrypted web requests."))
        } else {
            ContentUnavailableView {
                Label("No matching changes", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                Text("Try fewer words, or part of the name of an app or server.")
            } actions: {
                Button("Clear Filters", action: clear)
            }
        }
    }
}

private struct ChangeLine: View {
    let symbol: String
    let color: Color
    let title: String
    let note: String
    let selected: Bool

    var body: some View {
        HStack(spacing: 8) {
            // A blue icon cannot be seen on the blue of the selection.
            Image(systemName: symbol).foregroundStyle(selected ? .primary : color).frame(width: 18)
            Text(title).lineLimit(1).truncationMode(.middle).help(title)
            Spacer(minLength: 12)
            Text(note).foregroundStyle(.secondary).fixedSize()
        }
    }
}

/// What is behind the selected change, or behind the whole comparison.
struct ChangeDetailPane: View {
    @ObservedObject var model: ViewerModel
    let comparison: Comparison

    var body: some View {
        let change = model.shownChange
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Label {
                    Text(change?.summary ?? "About this comparison").lineLimit(1).truncationMode(.middle)
                        .textSelection(.enabled)
                } icon: {
                    if let change {
                        Image(systemName: change.kind.symbol).foregroundStyle(change.kind.color)
                            .accessibilityLabel(change.title)
                    }
                }
                .font(.headline)
                Spacer()
                if let change {
                    Button("Show Packets") { model.showPackets(of: change) }
                        .help("List the packets that show this change in \(comparison.name(.after))")
                }
            }
            .controlSize(.small)
            .padding(.horizontal, 14).padding(.vertical, 8)
            Divider()
            ScrollView {
                Group {
                    if let change {
                        ChangeDetail(change: change, name: comparison.name) { entry, period in
                            model.showPackets(of: [entry], period, label: entry.label)
                        }
                    } else {
                        ComparisonOverview(list: comparison.list, name: comparison.name)
                    }
                }
                // In a wide window, the buttons stay near their lines.
                .frame(maxWidth: 900, alignment: .leading)
                .padding(14).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

private struct ChangeDetail: View {
    let change: Change
    let name: (ChangeList.Period) -> String
    let show: (ServiceEntry, ChangeList.Period) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if !change.notes.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(change.notes, id: \.self) { Text($0).textSelection(.enabled) }
                }
            }
            side(.before)
            side(.after)
        }
    }

    private func side(_ period: ChangeList.Period) -> some View {
        let side = change[period]
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(period == .before ? "Before" : "After").font(.headline)
                Text(side.evidence.isEmpty ? change.kind.nothingBefore : side.facts).foregroundStyle(.secondary)
            }
            ForEach(side.evidence, id: \.firstFrame) { entry in
                HStack(spacing: 8) {
                    Image(systemName: "circle.fill").font(.system(size: 8)).foregroundStyle(protocolColor(entry.protocol))
                        .accessibilityHidden(true)
                    Text(entry.description).textSelection(.enabled)
                    if let problem = entry.problem {
                        Label {
                            Text(problem)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        }
                    }
                    Spacer(minLength: 12)
                    Button("Show Packets") { show(entry, period) }
                        .help("List the packets of this \(entry.kind == .lookup ? "DNS lookup" : "connection") in \(name(period))")
                        .accessibilityLabel("Show packets, \(entry.label)")
                }
            }
            if side.hidden > 0 { Text("\(side.hidden.formatted()) more like this").foregroundStyle(.secondary) }
        }
        .controlSize(.small)
    }
}

private struct ComparisonOverview: View {
    let list: ChangeList
    let name: (ChangeList.Period) -> String

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 20, verticalSpacing: 4) {
                GridRow {
                    Text("")
                    Text("Before (first recording)")
                    Text("After (second recording)")
                }
                .font(.headline)
                row("File") { name($0) }
                row("Start") { facts($0).firstSeen.map { clock($0, day: true) + " UTC" } ?? "Not recorded" }
                row("Duration") { facts($0).durationMs.map { elapsed($0 / 1000) } ?? "Not recorded" }
                row("Packets") { facts($0).packets.formatted() }
                row("Connections") { facts($0).connections.formatted() }
                row("App names") { facts($0).hasApps ? "Yes" : "No" }
            }
            if !list.notes.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Good to know").font(.headline)
                    ForEach(list.notes, id: \.self) { Text($0) }
                }
            }
        }
        .textSelection(.enabled)
    }

    private func facts(_ period: ChangeList.Period) -> ChangeList.Facts { period == .before ? list.before : list.after }

    private func row(_ title: String, _ value: (ChangeList.Period) -> String) -> some View {
        GridRow {
            Text(title).foregroundStyle(.secondary)
            Text(value(.before)).monospacedDigit()
            Text(value(.after)).monospacedDigit()
        }
        .accessibilityElement(children: .combine)
    }
}
