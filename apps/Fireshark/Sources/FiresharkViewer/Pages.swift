/// The rows of one list. The helper sends them in pages when a table asks for them.
@MainActor
final class Pages<Row: Sendable> {
    typealias Read = @MainActor (Range<Int>) async -> [Row]?

    nonisolated static var size: Int { 200 }

    let total: Int
    /// Tells the table that rows it asked for are there.
    var arrived: (Range<Int>) -> Void = { _ in }
    /// Returns nil if the rows cannot be read now. The table may ask again.
    private let read: Read
    private var pages: [Int: [Row]] = [:]
    private var loading: Set<Int> = []

    /// `rows` is the page around the row at `position`, if it is known already.
    init(total: Int, at position: Int = 0, rows: [Row]? = nil, read: @escaping Read) {
        self.total = total
        self.read = read
        if let rows { pages[position / Self.size] = rows }
    }

    /// The page that contains a row.
    nonisolated static func range(around row: Int) -> Range<Int> {
        let first = row / size * size
        return first..<(first + size)
    }

    /// A row that is not loaded yet is nil. `arrived` reports when it is.
    subscript(row: Int) -> Row? {
        guard (0..<total).contains(row) else { return nil }
        let (page, place) = row.quotientAndRemainder(dividingBy: Self.size)
        if let rows = pages[page] { return rows.indices.contains(place) ? rows[place] : nil }
        load(page)
        return nil
    }

    private func load(_ page: Int) {
        guard loading.insert(page).inserted else { return }
        let range = page * Self.size..<min(total, (page + 1) * Self.size)
        Task {
            let rows = await read(range)
            loading.remove(page)
            guard let rows else { return }
            // Keep what is near. A capture can have millions of rows.
            if pages.count >= 64 { pages = pages.filter { abs($0.key - page) < 16 } }
            pages[page] = rows
            arrived(range)
        }
    }
}
