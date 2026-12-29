import SwiftUI
import UniformTypeIdentifiers

/// Recent SDKs declare `@State` as a macro whose plugin ships only with Xcode.
/// The alias names the property wrapper, so the Command Line Tools can build the app.
typealias ViewState = SwiftUI.State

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
    @StateObject private var model = ViewerModel()

    var body: some Scene {
        Window("Fireshark", id: "capture") {
            Viewer(appearance: $appearance, model: model)
                .preferredColorScheme(appearance.scheme)
        }
        .defaultSize(width: 1180, height: 820)
        .commands {
            CommandGroup(replacing: .appInfo) { AboutButton() }
            CommandGroup(replacing: .newItem) {
                Button("Open…") { model.chooseFile() }.keyboardShortcut("o")
                Menu("Open Recent") {
                    ForEach(model.recents, id: \.self) { url in
                        Button(url.lastPathComponent) { model.open(url) }
                    }
                    Divider()
                    Button("Clear Menu") { model.clearRecents() }.disabled(model.recents.isEmpty)
                }
                if let sample = model.sample {
                    Button("Open Sample Capture") { model.open(sample) }
                }
                Divider()
                Button("Compare with Earlier Recording…") { model.chooseFile(earlier: true) }
                    .disabled(model.capture == nil)
            }
            CommandGroup(after: .textEditing) {
                Button("Filter Packets") { model.searching = true }
                    .keyboardShortcut("f").disabled(model.capture == nil)
                Button("Clear Filters") { model.clearFilters() }
                    .keyboardShortcut("k").disabled(!model.query.isFiltered)
            }
            CommandGroup(before: .toolbar) {
                Button("Packet List") { model.view = .packets }.keyboardShortcut("1")
                    .disabled(model.capture == nil)
                // "Services" alone is the name of a system menu.
                Button("Service List") { model.view = .services }.keyboardShortcut("2")
                    .disabled(model.capture == nil)
                Button("Changes") { model.view = .changes }.keyboardShortcut("3")
                    .disabled(model.capture == nil)
                Divider()
            }
            CommandMenu("Packet") {
                Button(model.view == .packets ? "Show Conversation" : "Show Packets") {
                    switch model.view {
                    case .packets: if let packet = model.selection { model.showConversation(of: packet) }
                    case .services: if let service = model.selectedService { model.showPackets(of: service) }
                    case .changes: if let change = model.shownChange { model.showPackets(of: change) }
                    }
                }
                .keyboardShortcut("j")
                .disabled(hasNoPackets)
            }
            CommandMenu("Appearance") {
                Picker("Appearance", selection: $appearance) {
                    ForEach(Appearance.allCases, id: \.self) { value in
                        Text(value == .system ? "Follow System" : value.rawValue.capitalized).tag(value)
                    }
                }
                .pickerStyle(.inline)
            }
        }
        Window("About Fireshark", id: AboutView.id) {
            AboutView(cli: model.cli).preferredColorScheme(appearance.scheme)
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)
        .commandsRemoved()
    }

    private var hasNoPackets: Bool {
        switch model.view {
        case .packets: model.selection?.streamId == nil
        case .services: model.selectedService == nil
        case .changes: model.shownChange == nil
        }
    }
}

struct AppearanceButton: View {
    @Binding var appearance: Appearance
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let next = appearance.toggled(in: scheme)
        let action = next == .dark ? "Switch to dark mode" : "Switch to light mode"
        Button(action, systemImage: next == .dark ? "moon.stars" : "sun.max") { appearance = next }
            .keyboardShortcut("l", modifiers: [.command, .shift])
            .help(action)
    }
}

struct Viewer: View {
    @Binding var appearance: Appearance
    @ObservedObject var model: ViewerModel
    @ViewState private var dropping = false

    var body: some View {
        NavigationStack {
            content
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .navigationTitle(model.url?.lastPathComponent ?? "Fireshark")
                .navigationSubtitle(model.capture?.summary ?? "")
                .toolbar {
                    ToolbarItemGroup(placement: .primaryAction) {
                        AppearanceButton(appearance: $appearance)
                        Button("Open Capture", systemImage: "folder") { model.chooseFile() }
                            .help("Open a capture file (⌘O)")
                    }
                }
        }
        .frame(minWidth: 860, minHeight: 560)
        .overlay {
            if dropping {
                RoundedRectangle(cornerRadius: 8).strokeBorder(Color.accentColor, lineWidth: 3).padding(4)
                    .allowsHitTesting(false)
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first else { return false }
            model.open(url)
            return true
        } isTargeted: { dropping = $0 }
        .fileImporter(isPresented: $model.choosing, allowedContentTypes: ["pcap", "pcapng", "cap"].compactMap {
            UTType(filenameExtension: $0)
        }) { result in
            do {
                model.chosen(try result.get())
            } catch {
                model.error = .init(title: "Unable to open capture", text: error.localizedDescription)
            }
        }
        .fileDialogMessage(model.choosesEarlier ? "Choose a recording that is older than this one." : "")
        .fileDialogConfirmationLabel(model.choosesEarlier ? "Compare" : "Open")
        .onOpenURL { model.open($0) }
        .alert(model.error?.title ?? "", isPresented: Binding(
            get: { model.error != nil }, set: { if !$0 { model.error = nil } }
        )) {
            Button("OK") { model.error = nil }
        } message: { Text(model.error?.text ?? "") }
    }

    @ViewBuilder private var content: some View {
        if model.showsProgress, let name = model.opening {
            VStack(spacing: 12) {
                if let progress = model.progress, progress.totalBytes > 0 {
                    ProgressView(value: Double(min(progress.bytes, progress.totalBytes)),
                                 total: Double(progress.totalBytes)).frame(width: 260)
                    Text("Reading \(name)…").foregroundStyle(.secondary)
                    Text(counted(progress.packets, "packet")).monospacedDigit().foregroundStyle(.secondary)
                } else {
                    ProgressView()
                    Text("Reading \(name)…").foregroundStyle(.secondary)
                }
                Button("Cancel") { model.cancelOpening() }.keyboardShortcut(.cancelAction)
            }
        } else if let capture = model.capture {
            Group {
                // A pane that is added to a split view later gets a gap at its top.
                if model.view != .changes {
                    VSplitView {
                        list(capture).frame(minHeight: 300, maxHeight: .infinity)
                        PacketDetailPane(model: model)
                            .frame(minHeight: 180, maxHeight: .infinity)
                            .layoutPriority(1)
                    }
                } else if model.comparing == nil, let comparison = model.comparison {
                    VSplitView {
                        list(capture).frame(minHeight: 300, maxHeight: .infinity)
                        ChangeDetailPane(model: model, comparison: comparison)
                            .frame(minHeight: 180, maxHeight: .infinity)
                    }
                } else {
                    // Without it, the choice of the view vanishes after a message.
                    VSplitView { list(capture) }
                }
            }
            .searchable(text: $model.query.text, isPresented: $model.searching,
                        prompt: model.view == .changes ? "App or server" : "Address, port, protocol or process")
        } else {
            welcome
        }
    }

    private func list(_ capture: Capture) -> some View {
        VStack(spacing: 0) {
            FilterBar(model: model, capture: capture)
            Notices(model: model, capture: capture)
            Divider()
            switch model.view {
            case .packets: PacketList(model: model)
            case .services: ServicesView(model: model)
            case .changes: ChangesView(model: model)
            }
        }
    }

    private var welcome: some View {
        VStack(spacing: 18) {
            if let logo = NSImage(named: "fireshark-logo") {
                Image(nsImage: logo).resizable().frame(width: 72, height: 72)
                    .clipShape(RoundedRectangle(cornerRadius: 16)).accessibilityHidden(true)
            }
            VStack(spacing: 6) {
                Text("Open a packet capture").font(.title2.bold())
                Text("Drop a pcap or pcapng file here, or choose one. Captures stay on this Mac.")
                    .foregroundStyle(.secondary)
            }
            HStack {
                Button("Choose File…") { model.chooseFile() }.buttonStyle(.borderedProminent)
                if let sample = model.sample {
                    Button("Try Sample") { model.open(sample) }
                }
            }
            .controlSize(.large)
            if !model.recents.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Recent").font(.headline)
                    ForEach(model.recents.prefix(5), id: \.self) { url in
                        Button { model.open(url) } label: {
                            Label(url.lastPathComponent, systemImage: "doc")
                        }
                        .buttonStyle(.link).help(url.path)
                    }
                }
                .padding(.top, 8)
            }
        }
        .padding(40)
    }
}
