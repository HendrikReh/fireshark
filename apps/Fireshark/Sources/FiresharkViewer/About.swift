import SwiftUI

/// What this build is and what it runs on. The build script records the commit.
struct BuildInfo {
    var version: String
    var commit: String?
    var modified: Bool
    var copyright: String
    var decoder: String?

    static let project = URL(string: "https://github.com/HendrikReh/fireshark")!

    init(_ info: [String: Any] = Bundle.main.infoDictionary ?? [:]) {
        version = info["FiresharkReleaseVersion"] as? String ?? "Unknown"
        copyright = info["NSHumanReadableCopyright"] as? String ?? ""
        // `git describe` adds this suffix when tracked files differ from the commit.
        let recorded = info["FiresharkGitCommit"] as? String
        modified = recorded?.hasSuffix("-dirty") == true
        commit = recorded.map { modified ? String($0.dropLast("-dirty".count)) : $0 }
    }

    /// The window shortens the commit to fit on one line. Reports carry all of it.
    func details(fullCommit: Bool = false) -> [(name: String, value: String)] {
        let system = ProcessInfo.processInfo.operatingSystemVersion
        let patch = system.patchVersion > 0 ? ".\(system.patchVersion)" : ""
        #if arch(arm64)
        let processor = "Apple silicon (arm64)"
        #else
        let processor = "Intel (x86_64)"
        #endif
        return [
            ("Version", version),
            ("Commit", commit.map { $0.prefix(fullCommit ? 40 : 12) + (modified ? " with local changes" : "") } ?? "Not recorded"),
            ("Decoder", decoder ?? "Not available"),
            ("Built for", processor),
            ("Running on", "macOS \(system.majorVersion).\(system.minorVersion)\(patch)")
        ]
    }

    /// Plain text for a bug report.
    var report: String {
        (["Fireshark"] + details(fullCommit: true).map { "\($0.name): \($0.value)" }).joined(separator: "\n")
    }
}

struct AboutButton: View {
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("About Fireshark") { openWindow(id: AboutView.id) }
    }
}

struct AboutView: View {
    static let id = "about"

    let cli: URL
    @Environment(\.dismiss) private var dismiss
    @ViewState private var info = BuildInfo()
    @ViewState private var showingLicense = false

    var body: some View {
        VStack(spacing: 16) {
            VStack(spacing: 6) {
                Image(nsImage: NSApplication.shared.applicationIconImage)
                    .resizable().frame(width: 80, height: 80).accessibilityHidden(true)
                Text("Fireshark").font(.title.bold())
                Text("Packet analyzer for people and LLMs").foregroundStyle(.secondary)
            }
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 6) {
                ForEach(info.details(), id: \.name) { detail in
                    GridRow {
                        Text(detail.name).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
                        Text(detail.value).textSelection(.enabled)
                            .help(detail.name == "Commit" ? info.commit ?? "" : "")
                    }
                    .accessibilityElement(children: .combine)
                }
            }
            .font(.callout)
            HStack {
                Button("Copy Details") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(info.report, forType: .string)
                }
                .help("Copy the version and technical details for a bug report")
                Button("License…") { showingLicense = true }
                Link("Project on GitHub", destination: BuildInfo.project).buttonStyle(.bordered)
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            VStack(spacing: 2) {
                Text(info.copyright)
                Text("Free for noncommercial use")
            }
            .font(.caption).foregroundStyle(.secondary)
        }
        .padding(24)
        .frame(width: 480)
        .task { info.decoder = try? await CaptureSession.helperVersion(cli) }
        .sheet(isPresented: $showingLicense) { LicenseView() }
    }
}

private struct LicenseView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let text = Bundle.main.url(forResource: "LICENSE", withExtension: nil)
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) }
        VStack(alignment: .trailing, spacing: 12) {
            ScrollView {
                Text(text ?? "The license file is missing from this build.")
                    .font(.callout).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            }
            Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
        }
        .padding(16)
        .frame(width: 460, height: 380)
    }
}
