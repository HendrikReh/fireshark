import Foundation
import SwiftUI
import Testing
@testable import FiresharkViewer

@Test func appearanceChoices() {
    #expect(Appearance.system.scheme == nil)
    #expect(Appearance.light.scheme == .light)
    #expect(Appearance.dark.scheme == .dark)
    for value in Appearance.allCases {
        #expect(Appearance(rawValue: value.rawValue) == value)
    }
}

@Test @MainActor func iconSwitchUsesEffectiveSchemeAndPersistsTheChoice() throws {
    let suite = "fireshark-viewer-test-\(UUID())"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    func preference() -> AppStorage<Appearance> {
        AppStorage(wrappedValue: .system, Appearance.key, store: defaults)
    }
    let choice = preference()
    #expect(choice.wrappedValue == .system)
    #expect(choice.wrappedValue.toggled(in: .dark) == .light)
    choice.wrappedValue = choice.wrappedValue.toggled(in: .light)
    #expect(preference().wrappedValue == .dark)
    choice.wrappedValue = choice.wrappedValue.toggled(in: .light)
    #expect(preference().wrappedValue == .light)
    #expect(choice.wrappedValue.toggled(in: .dark) == .dark)
}

private let root = URL(filePath: #filePath).deletingLastPathComponent()
    .appending(path: "../../../..").standardizedFileURL
private let cli = root.appending(path: "target/release/fireshark")
private let fixtures = root.appending(path: "fixtures/smoke")

@Test func nativeSummariesAndSearch() async throws {
    let capture = try await Capture.read(fixtures.appending(path: "apple-history.pcapng"), using: cli)
    #expect(capture.packets.count == 9)
    #expect(!capture.truncated && !capture.warnings)
    let packet = try #require(capture.packets.first)
    #expect(packet.index == 1 && packet.process == "Resolver")
    #expect(packet.matches("resolver") && packet.matches("DNS") && packet.matches("192.0.2.10"))
    #expect(!packet.matches("missing-process"))
    let pcap = try await Capture.read(fixtures.appending(path: "minimal.pcap"), using: cli)
    #expect(pcap.packets.first?.protocol == "TCP")
}

@Test func overflowAndDiagnosticsAreVisible() async throws {
    let preview = try await Capture.read(fixtures.appending(path: "apple-history.pcapng"), using: cli, limit: 3)
    #expect(preview.truncated && preview.packets.count == 3)
    let mixed = try await Capture.read(fixtures.appending(path: "mixed-interfaces.pcapng"), using: cli)
    #expect(mixed.warnings && !mixed.packets.isEmpty)
    await #expect(throws: Capture.Failure.unreadable) {
        try await Capture.read(fixtures.appending(path: "PROVENANCE.md"), using: cli)
    }
    await #expect(throws: Capture.Failure.invalidFile) {
        try await Capture.read(fixtures, using: cli)
    }
}
