import AppKit
import SwiftUI

/// What one line of the services view shows.
struct ServiceLine {
    let title: String
    /// Set in italics too, so that a guessed name does not look like a read one.
    let inferred: Bool
    let note: String
    let help: String
    let symbol: String
    let color: Color
    let facts: String
    let problem: String?
    let bytes: Int
    let duration: Double?
    let bars: [[Double]]

    init(_ group: ServiceGroup) {
        title = group.name
        inferred = group.inferred
        note = group.note
        help = group.help
        symbol = switch group.kind {
        case .service: "globe"
        case .address: "number"
        case .lookups: "magnifyingglass"
        case .app: "app"
        case .unknownApp: "app.dashed"
        case .other: "ellipsis.circle"
        }
        color = .secondary
        facts = group.facts
        problem = group.problem
        bytes = group.wireBytes
        duration = group.durationMs
        bars = group.bars
    }

    init(_ entry: ServiceEntry, by grouping: ServiceOptions.Grouping) {
        title = entry.title(by: grouping)
        inferred = entry.isInferred(by: grouping)
        note = entry.note(by: grouping)
        help = [title, note].filter { !$0.isEmpty }.joined(separator: "\n")
        symbol = "circle.fill"
        color = protocolColor(entry.protocol)
        facts = entry.facts
        problem = entry.problem
        bytes = entry.wireBytes
        duration = entry.durationMs
        bars = entry.startMs.map { [[$0, $0 + (entry.durationMs ?? 0)]] } ?? []
    }

    /// The bars in words.
    var time: String {
        guard let start = bars.first?.first else { return "This traffic has no timestamps" }
        let lasts = duration.flatMap { $0 > 0 ? ", lasts \(shortTime($0))" : nil } ?? ""
        return "Starts after \(shortTime(start))\(lasts)"
    }
}

/// The services of the packet list, with their connections and DNS lookups below them.
struct ServicesOutline: NSViewRepresentable {
    @ObservedObject var model: ViewerModel

    func makeCoordinator() -> ServicesController { ServicesController(model) }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.documentView = context.coordinator.outline
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) { context.coordinator.update() }
}

@MainActor
final class ServicesController: NSObject, NSOutlineViewDataSource, NSOutlineViewDelegate, NSMenuDelegate {
    private final class Outline: NSOutlineView {
        var willDraw: () -> Void = {}
        var open: () -> Void = {}

        override func viewWillDraw() {
            super.viewWillDraw()
            willDraw()
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            takeFocus()
        }

        override func keyDown(with event: NSEvent) {
            if ["\r", "\u{3}"].contains(event.charactersIgnoringModifiers) { open() } else { super.keyDown(with: event) }
        }
    }

    /// The outline tells its lines apart by these objects.
    private final class Node: NSObject {
        let group: Int
        /// Nil for the group itself.
        let entry: Int?
        /// The entries of a group, once it was opened.
        var entries: [Node]?

        init(group: Int, entry: Int? = nil) {
            self.group = group
            self.entry = entry
        }

        func open(_ count: Int) {
            if entries == nil { entries = (0..<count).map { Node(group: group, entry: $0) } }
        }
    }

    private enum Column: String { case name, facts, bytes, duration, first }

    var outline: NSOutlineView { lines }
    private let lines = Outline()
    private let model: ViewerModel
    private var tree: ServiceTree?
    private var groups: [Int: Node] = [:]
    /// A row to scroll to as soon as the outline has a size.
    private var hiddenRow: Int?
    /// Set while the outline follows the model, so its own messages are ignored.
    private var updating = false

    init(_ model: ViewerModel) {
        self.model = model
        super.init()
        for (id, title, least, ideal, most) in [
            (Column.name, "Service", 180, 360, 2_000), (.facts, "Summary", 120, 220, 2_000),
            (.bytes, "Bytes", 60, 70, 100), (.duration, "Duration", 60, 80, 140),
            (.first, "Time (UTC)", 160, 320, 4_000)
        ] {
            let column = NSTableColumn(identifier: .init(id.rawValue))
            column.title = title
            column.minWidth = CGFloat(least)
            column.width = CGFloat(ideal)
            column.maxWidth = CGFloat(most)
            if id != .facts {
                column.sortDescriptorPrototype = NSSortDescriptor(
                    key: id.rawValue, ascending: id == .name || id == .first)
            }
            outline.addTableColumn(column)
            if id == .name { outline.outlineTableColumn = column }
        }
        outline.style = .inset
        outline.allowsTypeSelect = false
        // Opening a service must not push the bars out of the window.
        outline.autoresizesOutlineColumn = false
        outline.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        outline.setAccessibilityLabel("Services")
        outline.dataSource = self
        outline.delegate = self
        outline.target = self
        outline.doubleAction = #selector(openClicked)
        outline.menu = NSMenu()
        outline.menu?.autoenablesItems = false
        outline.menu?.delegate = self
        lines.willDraw = { [weak self] in self?.reveal() }
        lines.open = { [weak self] in
            if let selected = self?.model.selectedService { self?.model.showPackets(of: selected) }
        }
    }

    func update() {
        guard tree !== model.services else { return }
        updating = true
        defer { updating = false }
        tree = model.services
        groups = [:]
        if let tree { prepareColumns(tree) }
        outline.usesAlternatingRowBackgroundColors = (tree?.groups.total ?? 0) > 0
        outline.reloadData()
        guard let tree else { return }
        tree.arrived = { [weak self] in self?.fill($0, $1) }
        for place in tree.open {
            let node = node(place.group)
            node.open(place.entries)
            outline.expandItem(node)
        }
        var row = -1
        if let place = tree.selected {
            let node = node(place.group)
            row = outline.row(forItem: place.entry.flatMap { node.entries?[$0] } ?? node)
        }
        if row < 0 { outline.deselectAll(nil) } else { outline.selectRowIndexes([row], byExtendingSelection: false) }
        hiddenRow = max(row, 0)
        reveal()
    }

    private func prepareColumns(_ tree: ServiceTree) {
        let options = tree.options
        outline.sortDescriptors = [NSSortDescriptor(
            key: options.sort.rawValue, ascending: options.reversed != (options.sort == .name || options.sort == .first))]
        outline.tableColumn(withIdentifier: .init(Column.name.rawValue))?.title =
            options.by == .app ? "App" : "Service"
        var title = "Time (UTC)"
        if let first = tree.summary.first, let last = tree.summary.last {
            let days = first.prefix(10) != last.prefix(10)
            title += "  \(clock(first, day: days)) – \(clock(last, day: days))"
        }
        outline.tableColumn(withIdentifier: .init(Column.first.rawValue))?.title = title
    }

    private func reveal() {
        guard let row = hiddenRow, outline.reveal(row) else { return }
        hiddenRow = nil
    }

    private func node(_ group: Int) -> Node {
        if let node = groups[group] { return node }
        let node = Node(group: group)
        groups[group] = node
        return node
    }

    // MARK: Lines

    /// Nil while the line is on its way.
    private func selection(_ node: Node) -> ServiceSelection? {
        guard let tree else { return nil }
        guard let entry = node.entry else { return tree.groups[node.group].map { .group($0) } }
        let total = self.node(node.group).entries?.count ?? 0
        return tree.entry(entry, of: node.group, total: total).map { .entry($0) }
    }

    private func line(_ node: Node) -> ServiceLine? {
        switch selection(node) {
        case .group(let group): ServiceLine(group)
        case .entry(let entry): ServiceLine(entry, by: tree?.options.by ?? .service)
        case nil: nil
        }
    }

    /// Fill lines in place. `reloadItem` is slow when VoiceOver has read many of them.
    private func fill(_ group: Int?, _ rows: Range<Int>) {
        outline.enumerateAvailableRowViews { _, row in
            guard let node = outline.item(atRow: row) as? Node,
                group == nil ? node.entry == nil && rows.contains(node.group)
                    : node.group == group && node.entry.map(rows.contains) == true
            else { return }
            let line = line(node)
            for column in outline.tableColumns.indices {
                let cell = outline.view(atColumn: column, row: row, makeIfNecessary: false)
                (cell as? ServiceCell)?.show(line, span: tree?.summary.spanMs ?? 0)
            }
        }
        // It may have been selected before it arrived.
        if model.selectedService == nil, outline.selectedRow >= 0 { selectLine() }
    }

    func outlineView(_ outline: NSOutlineView, numberOfChildrenOfItem item: Any?) -> Int {
        guard let node = item as? Node else { return tree?.groups.total ?? 0 }
        return node.entries?.count ?? 0
    }

    func outlineView(_ outline: NSOutlineView, child index: Int, ofItem item: Any?) -> Any {
        (item as? Node)?.entries?[index] ?? node(index)
    }

    func outlineView(_ outline: NSOutlineView, isItemExpandable item: Any) -> Bool { (item as? Node)?.entry == nil }

    func outlineView(_ outline: NSOutlineView, shouldExpandItem item: Any) -> Bool {
        guard let node = item as? Node else { return false }
        if node.entries == nil, let group = tree?.groups[node.group] { node.open(group.totalEntries) }
        return node.entries != nil
    }

    func outlineViewItemDidExpand(_ notification: Notification) { remember(notification) { $0.insert($1) } }

    func outlineViewItemDidCollapse(_ notification: Notification) { remember(notification) { $0.remove($1) } }

    private func remember(_ notification: Notification, _ change: (inout Set<Int>, Int) -> Void) {
        guard !updating, let node = notification.userInfo?["NSObject"] as? Node,
            let group = tree?.groups[node.group]
        else { return }
        change(&model.openServices, group.id)
    }

    func outlineView(_ outline: NSOutlineView, viewFor column: NSTableColumn?, item: Any) -> NSView? {
        guard let column, let kind = Column(rawValue: column.identifier.rawValue), let node = item as? Node
        else { return nil }
        let cell = outline.makeView(withIdentifier: column.identifier, owner: nil) as? ServiceCell ?? {
            let cell: ServiceCell = switch kind {
            case .name: ServiceNameCell()
            case .facts: ServiceFactsCell()
            case .bytes: ServiceNumberCell { $0.bytes.formatted(.byteCount(style: .file)) }
            case .duration: ServiceNumberCell { $0.duration.map { $0 > 0 ? shortTime($0) : "—" } ?? "—" }
            case .first: ServiceBarsCell()
            }
            cell.identifier = column.identifier
            return cell
        }()
        cell.show(line(node), span: tree?.summary.spanMs ?? 0)
        return cell
    }

    func outlineViewSelectionDidChange(_ notification: Notification) {
        if !updating { selectLine() }
    }

    private func selectLine() {
        model.selectService((outline.item(atRow: outline.selectedRow) as? Node).flatMap(selection))
    }

    func outlineView(_ outline: NSOutlineView, sortDescriptorsDidChange old: [NSSortDescriptor]) {
        guard !updating, let sort = outline.sortDescriptors.first,
            let order = sort.key.flatMap(ServiceOptions.Order.init)
        else { return }
        var options = model.serviceOptions
        options.sort = order
        options.reversed = sort.ascending != (order == .name || order == .first)
        model.serviceOptions = options
    }

    // MARK: Actions

    @objc private func openClicked() {
        // A double click on a heading has no row.
        guard let node = outline.item(atRow: outline.clickedRow) as? Node, let selected = selection(node) else { return }
        model.showPackets(of: selected)
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.items = (outline.item(atRow: outline.clickedRow) as? Node).flatMap(selection).map(items) ?? []
    }

    func items(for service: ServiceSelection) -> [NSMenuItem] {
        let model = model
        var items: [NSMenuItem] = [ActionItem("Show Packets") { model.showPackets(of: service) }]
        switch service {
        case .group(let group):
            items += [.separator(), ActionItem("Copy Name") { copyText(group.name) }]
        case .entry(let entry):
            let texts = [("Name", entry.name), ("Client", entry.client), ("Server", entry.server)]
                .compactMap { title, text in text.map { (title, $0) } }
            if !texts.isEmpty { items.append(.separator()) }
            items += texts.map { title, text in ActionItem("Copy \(title)") { copyText(text) } }
        }
        return items
    }
}

// MARK: Cells

class ServiceCell: NSTableCellView {
    /// Nil leaves the cell blank until the line is loaded.
    func show(_ line: ServiceLine?, span: Double) {}

    fileprivate func fill(with views: [NSView]) {
        let stack = NSStackView(views: views)
        stack.spacing = 6
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: leadingAnchor),
            stack.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor)
        ])
    }

    fileprivate static func label(_ color: NSColor = .labelColor, resists: Float = 250) -> NSTextField {
        let label = NSTextField(labelWithString: "")
        label.font = .monospacedDigitSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        label.textColor = color
        label.lineBreakMode = .byTruncatingTail
        label.setContentCompressionResistancePriority(.init(resists), for: .horizontal)
        return label
    }

    fileprivate static func icon(size: CGFloat) -> NSImageView {
        let icon = NSImageView()
        icon.symbolConfiguration = .init(pointSize: size, weight: .regular)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)
        // The words beside it say the same.
        icon.cell?.setAccessibilityElement(false)
        return icon
    }
}

private final class ServiceNameCell: ServiceCell {
    private let icon = icon(size: 11)
    private let title = label(resists: 260)
    private let note = label(.secondaryLabelColor)

    init() {
        super.init(frame: .zero)
        textField = title
        fill(with: [icon, title, note])
    }

    required init?(coder: NSCoder) { fatalError("Not used with a nib") }

    override func show(_ line: ServiceLine?, span: Double) {
        icon.isHidden = line == nil
        guard let line else { return clear() }
        icon.image = NSImage(systemSymbolName: line.symbol, accessibilityDescription: nil)
        icon.contentTintColor = NSColor(line.color)
        title.stringValue = line.title
        let plain = NSFont.monospacedDigitSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        title.font = line.inferred ? NSFontManager.shared.convert(plain, toHaveTrait: .italicFontMask) : plain
        note.stringValue = line.note
        note.isHidden = line.note.isEmpty
        toolTip = line.help
    }

    private func clear() {
        (title.stringValue, note.stringValue, toolTip) = ("", "", nil)
    }
}

private final class ServiceFactsCell: ServiceCell {
    private let facts = label()
    private let warning = icon(size: 11)
    private let problem = label(resists: 260)
    private let dot = label(.secondaryLabelColor, resists: 1_000)

    init() {
        super.init(frame: .zero)
        textField = facts
        dot.stringValue = "·"
        dot.cell?.setAccessibilityElement(false)
        warning.image = NSImage(systemSymbolName: "exclamationmark.triangle.fill", accessibilityDescription: nil)
        warning.contentTintColor = .systemOrange
        fill(with: [warning, problem, dot, facts])
    }

    required init?(coder: NSCoder) { fatalError("Not used with a nib") }

    override func show(_ line: ServiceLine?, span: Double) {
        facts.stringValue = line?.facts ?? ""
        problem.stringValue = line?.problem ?? ""
        warning.isHidden = line?.problem == nil
        problem.isHidden = line?.problem == nil
        dot.isHidden = line?.problem == nil || line?.facts.isEmpty == true
        toolTip = [line?.problem, line?.facts].compactMap { $0 }.joined(separator: "\n")
    }
}

private final class ServiceNumberCell: ServiceCell {
    private let number = label()
    private let text: (ServiceLine) -> String

    init(_ text: @escaping (ServiceLine) -> String) {
        self.text = text
        super.init(frame: .zero)
        textField = number
        fill(with: [number])
    }

    required init?(coder: NSCoder) { fatalError("Not used with a nib") }

    override func show(_ line: ServiceLine?, span: Double) { number.stringValue = line.map(text) ?? "" }
}

final class ServiceBarsCell: ServiceCell {
    private var line: ServiceLine?
    private var span = 0.0

    override func show(_ line: ServiceLine?, span: Double) {
        self.line = line
        self.span = span
        toolTip = line?.time
        setAccessibilityElement(line != nil)
        setAccessibilityRole(.staticText)
        setAccessibilityValue(line?.time)
        needsDisplay = true
    }

    override var backgroundStyle: NSView.BackgroundStyle { didSet { needsDisplay = true } }

    override func draw(_ dirtyRect: NSRect) {
        guard let line else { return }
        let selected = backgroundStyle == .emphasized
        (selected ? NSColor.alternateSelectedControlTextColor.withAlphaComponent(0.3) : .separatorColor).setFill()
        NSRect(x: 0, y: bounds.midY.rounded(.down), width: bounds.width, height: 1).fill()
        (selected ? .alternateSelectedControlTextColor : line.color == .secondary ? .controlAccentColor
            : NSColor(line.color)).setFill()
        for place in Self.places(of: line.bars, span: span, width: bounds.width) {
            let bar = NSRect(
                x: place.lowerBound, y: bounds.midY - 5, width: place.upperBound - place.lowerBound, height: 10)
            NSBezierPath(roundedRect: bar, xRadius: 2, yRadius: 2).fill()
        }
    }

    /// Even the shortest connection stays visible, and inside the column.
    nonisolated static func places(of bars: [[Double]], span: Double, width: CGFloat) -> [ClosedRange<CGFloat>] {
        bars.compactMap { bar in
            guard let start = bar.first, let end = bar.last, width > 3 else { return nil }
            let scale = span > 0 ? width / span : 0
            let long = max(CGFloat(end - start) * scale, 3)
            let from = min(max(CGFloat(start) * scale, 0), width - min(long, width))
            return from...min(from + long, width)
        }
    }
}
