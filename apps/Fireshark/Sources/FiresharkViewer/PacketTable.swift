import AppKit
import SwiftUI

/// The packet list. SwiftUI's `Table` compares every row whenever the list
/// changes, which takes seconds from 100,000 rows on. `NSTableView` asks only
/// for the rows in view.
struct PacketTable: NSViewRepresentable {
    @ObservedObject var model: ViewerModel

    func makeCoordinator() -> PacketTableController { PacketTableController(model) }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.documentView = context.coordinator.table
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) { context.coordinator.update() }
}

@MainActor
final class PacketTableController: NSObject, NSTableViewDataSource, NSTableViewDelegate, NSMenuDelegate {
    private final class Table: NSTableView {
        var willDraw: () -> Void = {}

        override func viewWillDraw() {
            super.viewWillDraw()
            willDraw()
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            takeFocus()
        }
    }

    var table: NSTableView { packets }
    private let packets = Table()
    /// A row to scroll to as soon as the table has a size.
    private var hiddenRow: Int?
    private let model: ViewerModel
    /// The list on screen.
    private weak var shown: Pages<Packet>?
    private var url: URL?
    /// Set while the table follows the model, so its own messages are ignored.
    private var updating = false

    init(_ model: ViewerModel) {
        self.model = model
        super.init()
        for (id, title, least, ideal, most) in [
            (Query.Column.number, "No.", 40, 60, 90), (.time, "Time (UTC)", 95, 105, 200),
            (.protocol, "Protocol", 70, 90, 130), (.source, "Source", 120, 170, 2_000),
            (.destination, "Destination", 120, 170, 2_000), (.bytes, "Bytes", 45, 60, 90),
            (.process, "Process", 80, 110, 1_000)
        ] {
            let column = NSTableColumn(identifier: .init(id.rawValue))
            column.title = title
            column.minWidth = CGFloat(least)
            column.width = CGFloat(ideal)
            column.maxWidth = CGFloat(most)
            column.sortDescriptorPrototype = NSSortDescriptor(key: id.rawValue, ascending: true)
            table.addTableColumn(column)
        }
        table.style = .inset
        table.allowsTypeSelect = false
        table.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        table.setAccessibilityLabel("Packets")
        table.dataSource = self
        table.delegate = self
        table.menu = NSMenu()
        table.menu?.autoenablesItems = false
        table.menu?.delegate = self
        packets.willDraw = { [weak self] in self?.reveal() }
        model.rowsLoaded = { [weak self] rows in self?.fill(rows) }
    }

    func update() {
        updating = true
        defer { updating = false }
        let isNew = shown !== model.packets
        if isNew {
            shown = model.packets
            table.sortDescriptors = model.query.sort.map {
                NSSortDescriptor(key: $0.column.rawValue, ascending: !$0.descending)
            }
            // Stripes behind the empty message make it hard to read.
            table.usesAlternatingRowBackgroundColors = model.total > 0
            table.reloadData()
        }
        let row = model.selectedRow ?? -1
        if table.selectedRow != row {
            if row < 0 { table.deselectAll(nil) } else { table.selectRowIndexes([row], byExtendingSelection: false) }
        }
        if isNew, model.total > 0 {
            hiddenRow = max(row, 0)
            reveal()
        }
        if url != model.url {
            url = model.url
            table.tableColumn(withIdentifier: .init(Query.Column.time.rawValue))?.width =
                model.capture?.spansDays == true ? 180 : 105
            packets.takeFocus()
        }
    }

    private func reveal() {
        if let row = hiddenRow, table.reveal(row) { hiddenRow = nil }
    }

    /// Fill the cells in place. `reloadData(forRowIndexes:)` visits every cell that
    /// VoiceOver or another accessibility client ever asked for, and takes seconds.
    private func fill(_ rows: Range<Int>) {
        guard shown === model.packets else { return }
        table.enumerateAvailableRowViews { _, row in
            guard rows.contains(row) else { return }
            for column in table.tableColumns.indices {
                let cell = table.view(atColumn: column, row: row, makeIfNecessary: false) as? PacketCell
                cell?.show(model.packet(at: row), day: model.capture?.spansDays == true)
            }
        }
    }

    // MARK: Rows

    func numberOfRows(in table: NSTableView) -> Int { model.total }

    func tableView(_ table: NSTableView, viewFor column: NSTableColumn?, row: Int) -> NSView? {
        guard let column, let kind = Query.Column(rawValue: column.identifier.rawValue) else { return nil }
        let cell = table.makeView(withIdentifier: column.identifier, owner: nil) as? PacketCell ?? PacketCell(kind)
        cell.show(model.packet(at: row), day: model.capture?.spansDays == true)
        return cell
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        guard !updating else { return }
        model.select(table.selectedRow < 0 ? nil : table.selectedRow)
    }

    func tableView(_ table: NSTableView, sortDescriptorsDidChange old: [NSSortDescriptor]) {
        guard !updating else { return }
        model.query.sort = table.sortDescriptors.compactMap { sort in
            sort.key.flatMap(Query.Column.init).map { .init(column: $0, descending: !sort.ascending) }
        }
    }

    // MARK: Menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.items = model.packet(at: table.clickedRow).map(items) ?? []
    }

    func items(for packet: Packet) -> [NSMenuItem] {
        let model = model
        let conversation = ActionItem("Show Conversation") { model.showConversation(of: packet) }
        conversation.isEnabled = packet.streamId != nil
        var items: [NSMenuItem] = [
            conversation,
            ActionItem("Show Only \(packet.protocol)") { model.query.protocol = packet.protocol }
        ]
        // PPP link control frames have no addresses, and a Wi-Fi acknowledgment
        // has only a destination.
        let ends = [("Source", packet.source), ("Destination", packet.destination)].filter { !$0.1.isEmpty }
        if !ends.isEmpty {
            items.append(.separator())
            items += ends.map { end in ActionItem("Filter by \(end.1)") { model.query.address = end.1 } }
            items.append(.separator())
            items += ends.map { end in ActionItem("Copy \(end.0)") { copyText(end.1) } }
        }
        return items
    }
}

extension NSTableView {
    /// Arrow keys step through the list as soon as it appears. A table that gets
    /// the focus before its rows are drawn shows its selection in gray.
    func takeFocus() {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            window?.makeFirstResponder(self)
        }
    }

    /// Show a row in the middle, so that the rows around it are in view too.
    /// False if the table has no size yet, because SwiftUI fills a new one before.
    func reveal(_ row: Int) -> Bool {
        guard !visibleRect.isEmpty else { return false }
        let visible = rows(in: visibleRect)
        if !NSLocationInRange(row, visible) {
            let half = max(visible.length / 2 - 1, 0)
            scrollRowToVisible(max(row - half, 0))
            scrollRowToVisible(min(row + half, numberOfRows - 1))
        }
        // The heading can cover a row that counts as visible.
        scrollRowToVisible(row)
        return true
    }
}

final class ActionItem: NSMenuItem {
    private let run: () -> Void

    init(_ title: String, run: @escaping () -> Void) {
        self.run = run
        super.init(title: title, action: #selector(act), keyEquivalent: "")
        target = self
    }

    required init(coder: NSCoder) { fatalError("Not used with a nib") }

    @objc private func act() { run() }
}

private final class PacketCell: NSTableCellView {
    private let kind: Query.Column
    private let label = NSTextField(labelWithString: "")
    private let dot = NSImageView()
    private let issue = NSImageView()

    init(_ kind: Query.Column) {
        self.kind = kind
        super.init(frame: .zero)
        identifier = .init(kind.rawValue)
        textField = label
        label.font = .monospacedDigitSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        let isEnd = kind == .source || kind == .destination
        label.lineBreakMode = isEnd ? .byTruncatingMiddle : .byTruncatingTail
        label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        let stack = NSStackView(views: [label])
        stack.spacing = 6
        if kind == .protocol {
            // The name beside it says the same, so VoiceOver skips the color.
            dot.image = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: nil)
            dot.symbolConfiguration = .init(pointSize: 8, weight: .regular)
            dot.cell?.setAccessibilityElement(false)
            issue.image = NSImage(
                systemSymbolName: "exclamationmark.triangle.fill", accessibilityDescription: "Has decode issues")
            issue.symbolConfiguration = .init(textStyle: .caption1)
            issue.contentTintColor = .systemOrange
            issue.toolTip = "This packet has decode issues"
            stack.insertArrangedSubview(dot, at: 0)
            stack.addArrangedSubview(issue)
        }
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: leadingAnchor),
            stack.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor)
        ])
    }

    required init?(coder: NSCoder) { fatalError("Not used with a nib") }

    /// Nil leaves the cell blank until the row is loaded.
    func show(_ packet: Packet?, day: Bool) {
        var text = "", help: String?, isKnown = true
        if let packet {
            switch kind {
            case .number: text = "\(packet.index)"
            case .time:
                text = packet.clock.map { day ? "\(packet.day ?? "") \($0)" : $0 } ?? "—"
                help = packet.timestamp ?? "This frame has no timestamp"
            case .protocol: text = packet.protocol
            case .source: (text, help) = (packet.source, packet.source)
            case .destination: (text, help) = (packet.destination, packet.destination)
            case .bytes: text = "\(packet.length)"
            case .process:
                let process = packet.frame?.process?.label
                text = process ?? "—"
                help = process ?? "This capture does not record a process for this packet"
                isKnown = packet.process != nil
            }
        }
        label.stringValue = text
        label.textColor = isKnown ? .labelColor : .secondaryLabelColor
        toolTip = help
        dot.isHidden = packet == nil
        dot.contentTintColor = NSColor(protocolColor(text))
        issue.isHidden = packet?.hasIssues != true
    }
}
