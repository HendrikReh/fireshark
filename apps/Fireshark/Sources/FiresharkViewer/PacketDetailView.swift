import SwiftUI

struct PacketDetailPane: View {
    @ObservedObject var model: ViewerModel

    var body: some View {
        Group {
            switch model.detail {
            case .none:
                ContentUnavailableView(
                    model.view == .packets ? "No packet selected" : "Nothing selected",
                    systemImage: "cursorarrow.click",
                    description: Text(model.view == .packets
                        ? "Select a packet above to see its decoded layers and bytes."
                        : "Select a service or connection above to see its first packet."))
            case .loading:
                ProgressView().controlSize(.small)
            case .failed(let reason):
                ContentUnavailableView {
                    Label("Unable to decode this packet", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(reason)
                } actions: {
                    Button("Read File Again") { model.readAgain() }
                }
            case .ready(let detail):
                PacketDetailContent(model: model, detail: detail).id(detail.index)
                    // The previous packet stays up, dimmed, until the next is decoded.
                    .opacity(detail.index == model.shownPacket ? 1 : 0.4)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

private struct PacketDetailContent: View {
    @ObservedObject var model: ViewerModel
    let detail: PacketDetail
    private let data: [UInt8]
    @ViewState private var highlighted: Int?

    init(model: ViewerModel, detail: PacketDetail) {
        self.model = model
        self.detail = detail
        data = detail.data
        // The innermost layer is usually why the packet was opened.
        _highlighted = ViewState(initialValue: detail.layers.lastIndex { $0.range != nil })
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            HSplitView {
                layers.frame(minWidth: 285, idealWidth: 460, maxWidth: .infinity, maxHeight: .infinity)
                HexView(data: data, range: highlighted.flatMap { detail.layers[$0].range },
                        name: highlighted.map { detail.layers[$0].name })
                    // A full line of sixteen bytes and its ASCII column.
                    .frame(minWidth: 565, idealWidth: 565, maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private var header: some View {
        HStack(spacing: 10) {
            Text("Packet \(detail.index)").font(.headline)
            Text(facts).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail).help(facts)
            Spacer()
            if model.view == .services, let service = model.selectedService {
                Button("Show Packets") { model.showPackets(of: service) }
                    .help("List all packets of \(service.scope(by: model.serviceOptions.by).label)")
            } else if let packet = model.selection, packet.streamId != nil,
                model.query.conversation != packet.streamId {
                Button("Show Conversation") { model.showConversation(of: packet) }
                    .help("Show only the packets exchanged between these endpoints")
            }
            Menu("Copy") {
                Button("Copy Decoded Fields") { copyText(detail.text) }
                Button("Copy Bytes as Hex") { copyText(detail.bytes) }
            }
            .fixedSize()
        }
        .controlSize(.small)
        .padding(.horizontal, 14).padding(.vertical, 8)
    }

    private var facts: String {
        var parts = [
            detail.originalLength > detail.length
                ? "\(detail.length) of \(detail.originalLength) bytes captured" : counted(detail.length, "byte")
        ]
        if let timestamp = detail.timestamp {
            parts.append(timestamp.replacingOccurrences(of: "T", with: " ").replacingOccurrences(of: "Z", with: " UTC"))
        }
        if let name = detail.frame?.interfaceName { parts.append(name) }
        if let direction = detail.frame?.direction, direction != "unknown" { parts.append(direction) }
        if let process = detail.frame?.process?.label {
            let other = detail.frame?.effectiveProcess?.label
            parts.append(process + (other.map { " for \($0)" } ?? ""))
        }
        return parts.joined(separator: " · ")
    }

    private var layers: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(detail.issues.indices, id: \.self) { index in
                    let issue = detail.issues[index]
                    Label {
                        Text("\(issue.kind) at byte \(issue.offset)")
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                    .padding(.horizontal, 8).padding(.vertical, 3)
                }
                ForEach(detail.layers.indices, id: \.self) { layer($0) }
            }
            .padding(8)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func layer(_ index: Int) -> some View {
        let layer = detail.layers[index]
        // Outer layers start as one line so the innermost one is in view.
        let open = model.layerChoices[layer.name] ?? (index == detail.layers.count - 1)
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Button {
                    model.layerChoices[layer.name] = !open
                } label: {
                    Image(systemName: "chevron.right").rotationEffect(.degrees(open ? 90 : 0))
                        .font(.caption.bold()).foregroundStyle(.secondary)
                        .frame(width: 18, height: 18).contentShape(Rectangle())
                }
                .accessibilityLabel("\(open ? "Collapse" : "Expand") \(layer.name)")
                Button {
                    highlighted = index
                    model.layerChoices[layer.name] = true
                } label: {
                    HStack(spacing: 6) {
                        Circle().fill(protocolColor(layer.name)).frame(width: 8, height: 8)
                        Text(layer.name).fontWeight(.semibold)
                        if !open {
                            Text(layer.summary).font(.callout).foregroundStyle(.secondary)
                                .monospacedDigit().lineLimit(1).truncationMode(.middle)
                        }
                        Spacer()
                        if let length = layer.length {
                            Text(counted(length, "byte")).font(.callout).foregroundStyle(.secondary).fixedSize()
                        }
                    }
                    .contentShape(Rectangle())
                }
                .disabled(layer.range == nil)
                .help("Show this layer and highlight its bytes")
                .accessibilityAddTraits(highlighted == index ? .isSelected : [])
            }
            .buttonStyle(.plain)
            if open {
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 3) {
                    ForEach(layer.fields.indices, id: \.self) { row in
                        GridRow {
                            Text(layer.fields[row].name).foregroundStyle(.secondary)
                                .frame(width: 130, alignment: .leading)
                            Text(layer.fields[row].values.joined(separator: "\n"))
                                .monospacedDigit().textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
                .font(.callout).padding(.leading, 24)
            }
        }
        .padding(.horizontal, 6).padding(.vertical, 5)
        .background(
            highlighted == index ? Color.accentColor.opacity(0.12) : .clear,
            in: RoundedRectangle(cornerRadius: 6))
    }
}

struct HexView: View {
    let data: [UInt8]
    let range: Range<Int>?
    let name: String?

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(0..<(data.count + 15) / 16, id: \.self) { row in
                        Text(Self.line(row, data: data, highlight: range)).id(row).textSelection(.enabled)
                    }
                }
                .font(.system(.callout, design: .monospaced)).fixedSize(horizontal: true, vertical: false)
                .padding(12).frame(maxWidth: .infinity, alignment: .leading)
            }
            .onChange(of: range) { _, range in
                if let range { withAnimation { proxy.scrollTo(range.lowerBound / 16) } }
            }
        }
        .background(Color(nsColor: .textBackgroundColor))
        .accessibilityLabel(name.map { "Packet bytes, \($0) highlighted" } ?? "Packet bytes")
    }

    /// Offset, sixteen hex bytes in two groups, then printable ASCII.
    static func line(_ row: Int, data: [UInt8], highlight: Range<Int>?) -> AttributedString {
        let start = row * 16
        var text = AttributedString(String(format: "%04x  ", start))
        text.foregroundColor = .secondary
        var ascii = AttributedString(" ")
        for offset in start..<(start + 16) {
            let gap = offset == start + 7 ? "  " : " "
            guard offset < data.count else {
                text += AttributedString("  " + gap)
                continue
            }
            let byte = data[offset]
            var hex = AttributedString(String(format: "%02x", byte))
            var character = AttributedString((0x20...0x7e).contains(byte) ? String(UnicodeScalar(byte)) : ".")
            var space = AttributedString(gap)
            if let highlight, highlight.contains(offset) {
                hex.backgroundColor = Color.accentColor.opacity(0.28)
                character.backgroundColor = Color.accentColor.opacity(0.28)
                if highlight.contains(offset + 1), offset != start + 15 {
                    space.backgroundColor = Color.accentColor.opacity(0.28)
                }
            } else {
                hex.foregroundColor = .secondary
                character.foregroundColor = .secondary
            }
            text += hex + space
            ascii += character
        }
        return text + ascii
    }
}
