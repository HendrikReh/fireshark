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

@MainActor
final class ViewerModel: ObservableObject {
    @Published var capture: Capture?
    @Published var filename = ""
    @Published var loading = false
    @Published var choosing = false
    @Published var error: String?
    @Published var search = ""
    @Published var selection: Packet.ID?

    func open(_ url: URL) {
        guard !loading else { return }
        loading = true
        Task {
            let scoped = url.startAccessingSecurityScopedResource()
            defer {
                if scoped { url.stopAccessingSecurityScopedResource() }
                loading = false
            }
            let cli = Bundle.main.bundleURL.appending(path: "Contents/Helpers/fireshark")
            do {
                capture = try await Capture.read(url, using: cli)
                filename = url.lastPathComponent
                selection = nil
                search = ""
            } catch {
                self.error = error.localizedDescription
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
            if model.loading {
                ProgressView("Reading capture…").frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let capture = model.capture {
                packetList(capture)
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
        .alert("Unable to open capture", isPresented: Binding(
            get: { model.error != nil }, set: { if !$0 { model.error = nil } }
        )) {
            Button("OK") { model.error = nil }
        } message: { Text(model.error ?? "") }
    }

    @ViewBuilder private func packetList(_ capture: Capture) -> some View {
        let rows = capture.packets.filter { $0.matches(model.search) }
        HStack {
            Text("Packets").font(.headline)
            Text("\(rows.count) of \(capture.packets.count)").monospacedDigit().foregroundStyle(.secondary)
            Spacer()
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
            TextField("Filter protocol, endpoint or process", text: $model.search)
                .textFieldStyle(.roundedBorder).frame(maxWidth: 280)
                .accessibilityLabel("Filter packets")
        }
        .padding(.horizontal, 20).padding(.vertical, 12)
        Table(rows, selection: $model.selection) {
            TableColumn("No.") { Text("\($0.index)").monospacedDigit() }.width(55)
            TableColumn("Time (UTC)") { packet in
                Text(packet.timestamp?.split(separator: "T").last.map(String.init) ?? "—")
                    .monospacedDigit().help(packet.timestamp ?? "Time unavailable")
            }.width(112)
            TableColumn("Protocol", value: \.protocol).width(78)
            TableColumn("Source", value: \.source)
            TableColumn("Destination", value: \.destination)
            TableColumn("Bytes") { Text("\($0.length)").monospacedDigit() }.width(60)
            TableColumn("Process") { Text($0.process ?? "—") }
        }
        .overlay {
            if rows.isEmpty {
                Text(model.search.isEmpty ? "No decoded packets" : "No matching packets")
                    .foregroundStyle(.secondary)
            }
        }
        Divider()
        HStack {
            if let packet = rows.first(where: { $0.id == model.selection }) {
                Text("#\(packet.index)   \(packet.source) → \(packet.destination)")
                    .font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            } else {
                Label("Offline", systemImage: "internaldrive")
            }
            Spacer()
            if capture.truncated { Text("First \(capture.packets.count) summaries only") }
            if capture.warnings { Label("Decoder warnings", systemImage: "exclamationmark.triangle") }
        }
        .lineLimit(1).foregroundStyle(.secondary)
        .padding(.horizontal, 20).padding(.vertical, 12).background(.bar)
    }
}
