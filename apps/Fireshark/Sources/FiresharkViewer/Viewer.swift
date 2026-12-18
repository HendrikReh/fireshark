import SwiftUI
import UniformTypeIdentifiers

enum Appearance: String, CaseIterable {
    case system, light, dark

    static let key = "appearance"

    func toggled(in system: ColorScheme) -> Appearance {
        (scheme ?? system) == .dark ? .light : .dark
    }

    var scheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}

@main
struct FiresharkViewer: App {
    @AppStorage(Appearance.key) private var appearance: Appearance = .system

    var body: some Scene {
        Window("Fireshark", id: "capture") {
            Viewer(appearance: $appearance)
                .preferredColorScheme(appearance.scheme)
        }
        .defaultSize(width: 1080, height: 680)
        .commands {
            CommandMenu("Appearance") {
                Picker("Appearance", selection: $appearance) {
                    ForEach(Appearance.allCases, id: \.self) { value in
                        Text(value == .system ? "Follow System" : value.rawValue.capitalized).tag(value)
                    }
                }
                .pickerStyle(.inline)
            }
        }
    }
}

struct AppearanceButton: View {
    @Binding var appearance: Appearance
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let next = appearance.toggled(in: scheme)
        let action = next == .dark ? "Switch to dark mode" : "Switch to light mode"
        Button {
            appearance = next
        } label: {
            Image(systemName: next == .dark ? "moon.stars" : "sun.max")
                .font(.system(size: 17, weight: .medium))
                .foregroundStyle(.primary)
                .frame(width: 32, height: 32)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .keyboardShortcut("l", modifiers: [.command, .shift])
        .accessibilityLabel(action)
        .help(action)
    }
}

struct Viewer: View {
    @Binding var appearance: Appearance
    @StateObject private var model = ViewerModel()
    @FocusState private var searching: Bool

    private var sample: URL? {
        Bundle.main.url(forResource: "apple-history", withExtension: "pcapng")
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                if let logo = NSImage(named: "fireshark-logo") {
                    Image(nsImage: logo).resizable().frame(width: 40, height: 40)
                        .clipShape(RoundedRectangle(cornerRadius: 9)).accessibilityHidden(true)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text("Fireshark").font(.title2.bold())
                    Text(model.filename.isEmpty ? "Offline capture viewer" : model.filename)
                        .font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer()
                AppearanceButton(appearance: $appearance)
                Divider().frame(height: 24)
                Button("Open Capture…", systemImage: "folder") { model.choosing = true }
                    .keyboardShortcut("o")
                    .disabled(model.loading)
            }
            .padding(.horizontal, 22).padding(.vertical, 16)
            .background(.bar)
            Divider()
            if let page = model.page {
                packetList(page)
            } else if model.loading {
                VStack(spacing: 16) {
                    ProgressView(model.activity ?? "Reading capture…")
                    Button("Cancel") { model.cancel() }.keyboardShortcut(.cancelAction)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ContentUnavailableView {
                    Label("Inspect a capture", systemImage: "waveform.path.ecg")
                } description: {
                    Text("Open a pcap or pcapng file to explore packet summaries on this Mac.")
                } actions: {
                    Button("Choose File…") { model.choosing = true }.buttonStyle(.borderedProminent)
                    if let sample {
                        Button("Try Sample") { model.open(sample) }
                    }
                }
            }
        }
        .frame(minWidth: 820, minHeight: 450)
        .background(Color(nsColor: .windowBackgroundColor))
        .fileImporter(isPresented: $model.choosing, allowedContentTypes: ["pcap", "pcapng", "cap"].compactMap {
            UTType(filenameExtension: $0)
        }) { result in
            do { model.open(try result.get()) } catch { model.error = error.localizedDescription }
        }
        .onOpenURL { model.open($0) }
        .onDisappear { model.close() }
        .alert("Capture unavailable", isPresented: Binding(
            get: { model.error != nil }, set: { if !$0 { model.error = nil } }
        )) {
            Button("OK") { model.error = nil }
        } message: { Text(model.error ?? "") }
    }

    @ViewBuilder private func packetList(_ page: PacketPage) -> some View {
        HStack(spacing: 10) {
            Text("Packets").font(.headline)
            Text(page.query.isEmpty
                 ? "\(page.rangeDescription) of \(model.packetCount)"
                 : "\(page.rangeDescription) matching")
                .monospacedDigit().foregroundStyle(.secondary)
            Spacer()
            if let activity = model.activity {
                ProgressView().controlSize(.small).accessibilityLabel(activity)
                Button("Cancel") { model.cancel() }.keyboardShortcut(.cancelAction)
            }
            Button("Find packets", systemImage: "magnifyingglass") { searching = true }
                .labelStyle(.iconOnly).buttonStyle(.borderless)
                .keyboardShortcut("f").help("Find packets (⌘F)")
            TextField("Protocol, endpoint or process", text: Binding(
                get: { model.search }, set: { model.setSearch($0) }))
                .textFieldStyle(.roundedBorder).frame(width: 250).focused($searching)
                .accessibilityLabel("Filter packets across pages")
                .disabled(model.needsReopen)
            if !model.search.isEmpty && !model.needsReopen {
                Button("Clear search", systemImage: "xmark.circle.fill") { model.setSearch("") }
                    .labelStyle(.iconOnly).buttonStyle(.borderless).help("Clear search")
            }
        }
        .padding(.horizontal, 20).padding(.vertical, 12)

        if model.needsReopen {
            HStack {
                Label("Session ended. Reopen to read a fresh copy.", systemImage: "exclamationmark.triangle")
                Spacer()
                Button("Reopen Capture") { model.reopen() }.keyboardShortcut("r")
            }
            .padding(.horizontal, 20).padding(.vertical, 8).background(.orange.opacity(0.12))
        }

        Table(page.packets, selection: $model.selection) {
            TableColumn("Frame") { Text("\($0.number)").monospacedDigit() }.width(60)
            TableColumn("Time (UTC)") { packet in
                Text(packet.timestamp?.split(separator: "T").last.map(String.init) ?? "—")
                    .monospacedDigit().help(packet.timestamp ?? "Time unavailable")
            }.width(112)
            TableColumn("Protocol", value: \.protocol).width(78)
            TableColumn("Source", value: \.source)
            TableColumn("Destination", value: \.destination)
            TableColumn("Bytes") { Text("\($0.length)").monospacedDigit() }.width(55)
            TableColumn("Process") { Text($0.process ?? "—") }
        }
        .id(page.offset)
        .disabled(model.loading || model.needsReopen)
        .overlay {
            if page.packets.isEmpty {
                Text(page.query.isEmpty ? "No decoded packets" : "No matching packets")
                    .foregroundStyle(.secondary)
            }
        }
        if let packet = model.selected {
            Divider()
            PacketInspector(packet: packet, detail: model.detail)
        }
        Divider()
        HStack(spacing: 14) {
            if model.isPreview {
                Label("Preview · First \(model.packetCount) packets", systemImage: "eye")
                    .help("This file exceeds the 100,000-frame session limit. Search covers only this preview.")
                if model.hasWarnings { Text("Decoder warnings") }
            } else if let session = model.session {
                Label("Offline", systemImage: "internaldrive")
                if session.skippedFrames > 0 {
                    Label("\(session.skippedFrames) skipped", systemImage: "exclamationmark.triangle")
                }
                if session.issueCount > 0 { Text("\(session.issueCount) decode issues") }
            }
            Spacer()
            Button("Previous", systemImage: "chevron.left") { model.move(forward: false) }
                .keyboardShortcut("[").disabled(page.offset == 0 || model.loading || model.needsReopen)
            Button("Next", systemImage: "chevron.right") { model.move(forward: true) }
                .keyboardShortcut("]").disabled(!page.hasNext || model.loading || model.needsReopen)
        }
        .lineLimit(1).foregroundStyle(.secondary)
        .padding(.horizontal, 20).padding(.vertical, 12).background(.bar)
    }
}

private struct PacketInspector: View {
    let packet: Packet
    let detail: PacketDetails?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Frame \(packet.number)").font(.headline)
                Text("\(packet.source) → \(packet.destination)")
                    .font(.system(.callout, design: .monospaced))
                Spacer()
                Text(packet.timestamp ?? "Time unavailable").monospacedDigit()
            }
            if let frame = packet.frame {
                HStack(spacing: 14) {
                    Text("Section \(frame.sectionId)")
                    Text("Interface \(frame.interfaceId) \(frame.interfaceName ?? "")")
                    Text("Byte offset \(String(frame.recordOffset))")
                    Text(frame.direction.capitalized)
                    if let name = packet.process { Text("Process \(name)") }
                    if let role = frame.effectiveProcess, role.status == "observed", let name = role.name {
                        Text("Effective \(name)")
                    }
                }
                .foregroundStyle(.secondary)
            }
            if let detail {
                HStack {
                    Text(detail.layers.map(\.type).joined(separator: " › ")).foregroundStyle(.tint)
                    if let first = detail.issues.first {
                        Label("\(first.kind) at byte \(first.offset)", systemImage: "exclamationmark.triangle")
                    }
                }
            }
        }
        .font(.callout).textSelection(.enabled).lineLimit(1)
        .padding(.horizontal, 20).padding(.vertical, 12)
    }
}
