import SwiftUI

/// The same families as the command-line colors. The name always appears beside the color.
func protocolColor(_ name: String) -> Color {
    switch name.uppercased() {
    case "TCP": .green
    case "UDP": .blue
    case "ARP": .yellow
    case "ICMP": .cyan
    case "DNS": .purple
    case "TLS", "QUIC": .mint
    case "HTTP": .orange
    default: .gray
    }
}

struct FilterBar: View {
    @ObservedObject var model: ViewerModel
    let capture: Capture

    var body: some View {
        HStack(spacing: 10) {
            ScrollView(.horizontal) {
                HStack(spacing: 6) {
                    chip("All", count: capture.packets.count, color: nil, selected: model.protocolName == nil) {
                        model.protocolName = nil
                    }
                    ForEach(model.protocols) { item in
                        let selected = model.protocolName == item.name
                        chip(item.name, count: item.count, color: protocolColor(item.name), selected: selected) {
                            model.protocolName = selected ? nil : item.name
                        }
                    }
                    if model.issueCount > 0 {
                        chip("Issues", count: model.issueCount, symbol: "exclamationmark.triangle.fill",
                             color: .orange, selected: model.issuesOnly) { model.issuesOnly.toggle() }
                            .help("Show only packets that are truncated, malformed or fail a checksum")
                    }
                }
                .padding(.vertical, 1)
            }
            .scrollIndicators(.never)
            if let address = model.address {
                removable("Address \(address)", help: "Show packets from every address") { model.address = nil }
            }
            if let label = model.conversationLabel {
                removable("Conversation \(label)", help: "Show packets from every conversation") {
                    model.conversation = nil
                }
            }
            if model.isFiltered {
                Text("\(model.rows.count.formatted()) of \(capture.packets.count.formatted())")
                    .monospacedDigit().foregroundStyle(.secondary).fixedSize()
                    .accessibilityLabel("\(model.rows.count) of \(capture.packets.count) packets match")
                Button("Clear Filters") { model.clearFilters() }.controlSize(.small).fixedSize()
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 8)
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
    let capture: Capture
    @ViewState private var showingWarnings = false

    var body: some View {
        if capture.truncated {
            row("info.circle") {
                Text("Showing the first \(capture.packets.count.formatted()) packets. Filters search only these. "
                    + "Use the fireshark command-line tool for the whole capture.")
            }
        }
        let count = capture.diagnostics.warningCount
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
                Text(capture.diagnostics.warnings.joined(separator: "\n"))
                    .font(.callout.monospaced()).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            if count > capture.diagnostics.warnings.count {
                Text("Showing the first \(capture.diagnostics.warnings.count).").foregroundStyle(.secondary)
            }
        }
        .padding().frame(width: 460, height: 240)
    }
}

struct PacketTable: View {
    @ObservedObject var model: ViewerModel
    @FocusState private var focused: Bool

    var body: some View {
        Table(model.rows, selection: $model.selection, sortOrder: $model.order) {
            TableColumn("No.", value: \.index) { Text("\($0.index)").monospacedDigit() }
                .width(min: 40, ideal: 55, max: 80)
            TableColumn("Time (UTC)", value: \.sortTime) { packet in
                Text(time(packet)).monospacedDigit().help(packet.timestamp ?? "This frame has no timestamp")
            }
            .width(min: 95, ideal: model.spansDays ? 175 : 105)
            TableColumn("Protocol", value: \.protocol) { packet in
                HStack(spacing: 6) {
                    Circle().fill(protocolColor(packet.protocol)).frame(width: 8, height: 8)
                        .accessibilityHidden(true)
                    Text(packet.protocol)
                    if packet.hasIssues == true {
                        Image(systemName: "exclamationmark.triangle.fill").font(.caption)
                            .foregroundStyle(.orange).help("This packet has decode issues")
                            .accessibilityLabel("Has decode issues")
                    }
                }
            }
            .width(min: 70, ideal: 85, max: 130)
            TableColumn("Source", value: \.source, comparator: .localizedStandard) { endpoint($0.source) }
                .width(min: 120, ideal: 155)
            TableColumn("Destination", value: \.destination, comparator: .localizedStandard) {
                endpoint($0.destination)
            }
            .width(min: 120, ideal: 155)
            TableColumn("Bytes", value: \.length) { Text("\($0.length)").monospacedDigit() }
                .width(min: 45, ideal: 60, max: 90)
            TableColumn("Process", value: \.sortProcess, comparator: .localizedStandard) { packet in
                let label = packet.frame?.process?.label
                Text(label ?? "—")
                    .foregroundStyle(packet.process == nil ? .secondary : .primary)
                    .help(label ?? "This capture does not record a process for this packet")
            }
            .width(min: 80, ideal: 105)
        }
        // Arrow keys step through packets as soon as a capture opens.
        .focused($focused)
        .onAppear { focused = true }
        .onChange(of: model.url) { focused = true }
        // Stripes behind the empty message make it hard to read.
        .alternatingRowBackgrounds(model.rows.isEmpty ? .disabled : .enabled)
        .contextMenu(forSelectionType: Packet.ID.self) { ids in
            if let packet = model.rows.first(where: { ids.contains($0.id) }) { menu(packet) }
        }
        .overlay {
            if model.rows.isEmpty {
                if model.isFiltered {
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
    }

    private func time(_ packet: Packet) -> String {
        guard let clock = packet.clock else { return "—" }
        return model.spansDays ? "\(packet.day ?? "") \(clock)" : clock
    }

    private func endpoint(_ text: String) -> some View {
        Text(text).monospacedDigit().lineLimit(1).truncationMode(.middle).help(text)
    }

    @ViewBuilder private func menu(_ packet: Packet) -> some View {
        Button("Show Conversation") { model.showConversation(of: packet) }.disabled(packet.streamId == nil)
        Button("Show Only \(packet.protocol)") { model.protocolName = packet.protocol }
        // Frames that Fireshark cannot identify have no addresses, and a Wi-Fi
        // acknowledgment has only a destination.
        let hasSource = !packet.source.isEmpty, hasDestination = !packet.destination.isEmpty
        if hasSource || hasDestination {
            Divider()
            if hasSource { Button("Filter by \(packet.source)") { model.address = packet.source } }
            if hasDestination { Button("Filter by \(packet.destination)") { model.address = packet.destination } }
            Divider()
            if hasSource { Button("Copy Source") { copy(packet.source) } }
            if hasDestination { Button("Copy Destination") { copy(packet.destination) } }
        }
    }
}

@MainActor func copy(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
}
