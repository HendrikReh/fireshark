import SwiftUI

/// The same families as the command-line colors. The name always appears beside the color.
func protocolColor(_ name: String) -> Color {
    switch name.uppercased() {
    case "TCP": .green
    case "UDP": .blue
    case "ARP": .yellow
    case "ICMP": .cyan
    case "DNS": .purple
    case "QUIC": .mint
    case let tls where tls.hasPrefix("TLS") || tls.hasPrefix("SSL"): .mint
    case "HTTP": .orange
    default: .gray
    }
}

struct FilterBar: View {
    @ObservedObject var model: ViewerModel
    let capture: Capture

    var body: some View {
        HStack(spacing: 10) {
            Picker("View", selection: $model.view) {
                Text("Packets").tag(ViewerModel.ViewKind.packets)
                Text("Services").tag(ViewerModel.ViewKind.services)
                Text("Changes").tag(ViewerModel.ViewKind.changes)
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
            .help("Show single packets, the services they belong to, or what changed since an earlier recording")
            if model.view == .changes { ChangesBar(model: model) } else { filters }
        }
        .padding(.horizontal, 14).padding(.vertical, 8)
    }

    @ViewBuilder private var filters: some View {
        ScrollView(.horizontal) {
            HStack(spacing: 6) {
                chip("All", count: capture.packets, color: nil, selected: model.query.protocol == nil) {
                    model.query.protocol = nil
                }
                ForEach(capture.protocols) { item in
                    let selected = model.query.protocol == item.name
                    chip(item.name, count: item.count, color: protocolColor(item.name), selected: selected) {
                        model.query.protocol = selected ? nil : item.name
                    }
                }
                if capture.issues > 0 {
                    chip("Issues", count: capture.issues, symbol: "exclamationmark.triangle.fill",
                         color: .orange, selected: model.query.issuesOnly) { model.query.issuesOnly.toggle() }
                        .help("Show only packets that are truncated, malformed or fail a checksum")
                }
            }
            .padding(.vertical, 1)
        }
        .scrollIndicators(.never)
        if let address = model.query.address {
            removable("Address \(address)", help: "Show packets from every address") {
                model.query.address = nil
            }
        }
        if model.query.conversation != nil, let label = model.conversationLabel {
            removable("Conversation \(label)", help: "Show packets from every conversation") {
                model.query.conversation = nil
            }
        }
        if let scope = model.query.scope {
            removable(scope.label, help: "Show packets of everything else too") { model.query.scope = nil }
        }
        if model.query.isFiltered {
            Text("\(model.total.formatted()) of \(capture.packets.formatted())")
                .monospacedDigit().foregroundStyle(.secondary).fixedSize()
                .accessibilityLabel("\(model.total) of \(capture.packets) packets match")
            Button("Clear Filters") { model.clearFilters() }.controlSize(.small).fixedSize()
        }
    }

    private func removable(_ title: String, help: String, remove: @escaping () -> Void) -> some View {
        Button(action: remove) {
            HStack(spacing: 6) {
                Text(title).lineLimit(1).truncationMode(.middle)
                Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
            }
        }
        .controlSize(.small)
        .help(help)
        .accessibilityLabel("Remove filter, \(title)")
    }

    private func chip(
        _ name: String, count: Int, symbol: String = "circle.fill", color: Color?, selected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                if let color { Image(systemName: symbol).font(.system(size: 8)).foregroundStyle(color) }
                Text(name).fontWeight(selected ? .semibold : .regular)
                Text(count.formatted()).monospacedDigit().foregroundStyle(.secondary)
            }
            .padding(.horizontal, 10).padding(.vertical, 4)
            .background(selected ? Color.accentColor.opacity(0.22) : Color.primary.opacity(0.06), in: Capsule())
            .overlay(Capsule().strokeBorder(selected ? Color.accentColor : .clear))
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(name), \(counted(count, "packet"))")
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// Explains anything that makes the list incomplete.
struct Notices: View {
    @ObservedObject var model: ViewerModel
    let capture: Capture
    @ViewState private var showingWarnings = false

    var body: some View {
        if model.stopped, model.opening == nil {
            row("exclamationmark.triangle") {
                Text("The decoder stopped. Filters and packets that are not loaded yet do not work.")
                Button("Read File Again") { model.readAgain() }.controlSize(.small)
            }
        }
        if capture.truncated {
            row("info.circle") {
                Text("Showing the first \(capture.packets.formatted()) packets. Filters search only these. "
                    + "Use the fireshark command-line tool for the whole capture.")
            }
        }
        if let reason = capture.damage {
            row("exclamationmark.triangle") {
                Text("The file is damaged or incomplete. Only the packets before the damage are listed.")
                    .help(reason)
            }
        }
        let count = capture.skipped
        if count > 0 {
            row("exclamationmark.triangle") {
                Text("\(counted(count, "frame")) could not be decoded and \(count == 1 ? "is" : "are") not listed.")
                Button("Show Details") { showingWarnings = true }
                    .controlSize(.small)
                    .popover(isPresented: $showingWarnings, arrowEdge: .bottom) { details(count) }
            }
        }
    }

    private func row(_ symbol: String, @ViewBuilder content: () -> some View) -> some View {
        HStack(spacing: 8) {
            Image(systemName: symbol).foregroundStyle(.orange).accessibilityHidden(true)
            content()
            Spacer(minLength: 0)
        }
        .font(.callout)
        .padding(.horizontal, 14).padding(.vertical, 6)
        .background(Color.orange.opacity(0.10))
    }

    private func details(_ count: Int) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Frames that could not be decoded").font(.headline)
            ScrollView {
                Text(capture.warnings.joined(separator: "\n"))
                    .font(.callout.monospaced()).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            if count > capture.warnings.count {
                Text("Showing the first \(capture.warnings.count).").foregroundStyle(.secondary)
            }
        }
        .padding().frame(width: 460, height: 240)
    }
}

struct PacketList: View {
    @ObservedObject var model: ViewerModel

    var body: some View {
        PacketTable(model: model).overlay {
            if model.total == 0 { NoPackets(model: model) }
        }
    }
}

struct NoPackets: View {
    @ObservedObject var model: ViewerModel

    var body: some View {
        if model.query.isFiltered {
            ContentUnavailableView {
                Label("No matching packets", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                Text("Try fewer words, or part of an address, port, protocol or process name.")
            } actions: {
                Button("Clear Filters") { model.clearFilters() }
            }
        } else {
            ContentUnavailableView(
                "No packets to show", systemImage: "tray",
                description: Text("This capture has no frames that Fireshark can decode."))
        }
    }
}

@MainActor func copyText(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
}
