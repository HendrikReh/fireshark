import SwiftUI

/// Who talked to which service, when, how much, and what failed.
struct ServicesView: View {
    @ObservedObject var model: ViewerModel

    var body: some View {
        VStack(spacing: 0) {
            bar
            Divider()
            ServicesOutline(model: model).overlay {
                if model.services?.groups.total == 0 { empty }
            }
        }
    }

    private var bar: some View {
        HStack(spacing: 12) {
            if let services = model.services {
                Text(Self.summary(services)).monospacedDigit().foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            Toggle("Failures only", isOn: $model.serviceOptions.failures)
                .toggleStyle(.checkbox)
                .help("Show only connections and DNS lookups that failed")
            if model.services?.summary.hasApps == true {
                Picker("Group by", selection: $model.serviceOptions.by) {
                    Text("Service").tag(ServiceOptions.Grouping.service)
                    Text("App").tag(ServiceOptions.Grouping.app)
                }
                .pickerStyle(.segmented).fixedSize()
                .help("Apps come from the process names in the capture")
            }
        }
        .controlSize(.small)
        .padding(.horizontal, 14).padding(.vertical, 6)
    }

    static func summary(_ services: ServiceTree) -> String {
        let summary = services.summary
        var parts = [counted(summary.groups, services.options.by == .app ? "app" : "service")]
        if summary.connections > 0 { parts.append(counted(summary.connections, "connection")) }
        if summary.lookups > 0 { parts.append(counted(summary.lookups, "DNS lookup")) }
        if summary.failed > 0 { parts.append("\(summary.failed.formatted()) failed") }
        return parts.joined(separator: " · ")
    }

    @ViewBuilder private var empty: some View {
        if model.serviceOptions.failures {
            ContentUnavailableView {
                Label("No failures found", systemImage: "checkmark.circle")
            } description: {
                Text(model.query.isFiltered
                    ? "Nothing that matches the filters failed." : "No recorded connection or DNS lookup failed.")
            } actions: {
                Button("Show All Services") { model.serviceOptions.failures = false }
            }
        } else {
            NoPackets(model: model)
        }
    }
}
