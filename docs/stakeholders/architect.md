# Fireshark Architecture

[Open the current guide](../architecture/system.md) or follow a section link below. [All documentation](../README.md)

## [Table of Contents](../architecture/system.md#table-of-contents)

## [1. System Overview](../architecture/system.md#1-system-overview)

## [2. Architecture Diagram](../architecture/system.md#2-architecture-diagram)

- <a name="crate-dependency-graph"></a>[Crate Dependency Graph](../architecture/system.md#crate-dependency-graph)
- <a name="selected-dependencies"></a>[Selected dependencies](../architecture/system.md#selected-dependencies)

## [3. Data Flow](../architecture/system.md#3-data-flow)

- <a name="cli-path"></a>[CLI Path](../architecture/system.md#cli-path)
- <a name="mcp-path"></a>[MCP Path](../architecture/system.md#mcp-path)
- <a name="type-progression-through-the-pipeline"></a>[Type Progression Through the Pipeline](../architecture/system.md#type-progression-through-the-pipeline)

## [4. Crate Boundaries](../architecture/system.md#4-crate-boundaries)

- <a name="fireshark-core"></a>[fireshark-core](../architecture/system.md#fireshark-core)
- <a name="fireshark-file"></a>[fireshark-file](../architecture/system.md#fireshark-file)
- <a name="fireshark-dissectors"></a>[fireshark-dissectors](../architecture/system.md#fireshark-dissectors)
- <a name="fireshark-filter"></a>[fireshark-filter](../architecture/system.md#fireshark-filter)
- <a name="fireshark-cli"></a>[fireshark-cli](../architecture/system.md#fireshark-cli)
- <a name="fireshark-mcp"></a>[fireshark-mcp](../architecture/system.md#fireshark-mcp)

## [5. Key Design Decisions](../architecture/system.md#5-key-design-decisions)

- <a name="separation-of-file-parsing-from-protocol-dissection"></a>[Separation of file parsing from protocol dissection](../architecture/system.md#separation-of-file-parsing-from-protocol-dissection)
- <a name="typed-layers-over-ad-hoc-byte-inspection"></a>[Typed layers over ad hoc byte inspection](../architecture/system.md#typed-layers-over-ad-hoc-byte-inspection)
- <a name="hand-written-lexer-and-parser-for-filters"></a>[Hand-written lexer and parser for filters](../architecture/system.md#hand-written-lexer-and-parser-for-filters)
- <a name="no-chrono-dependency-for-timestamps"></a>[No chrono dependency for timestamps](../architecture/system.md#no-chrono-dependency-for-timestamps)
- <a name="parallel-layerspan-tracking-instead-of-embedded-offsets"></a>[Parallel LayerSpan tracking instead of embedded offsets](../architecture/system.md#parallel-layerspan-tracking-instead-of-embedded-offsets)
- <a name="shared-stream-state-and-sqlite"></a>[Shared stream state and SQLite](../architecture/system.md#shared-stream-state-and-sqlite)
- <a name="trackingpipeline-as-an-iterator-adapter"></a>[TrackingPipeline as an iterator adapter](../architecture/system.md#trackingpipeline-as-an-iterator-adapter)
- <a name="canonical-5-tuple-normalization"></a>[Canonical 5-tuple normalization](../architecture/system.md#canonical-5-tuple-normalization)
- <a name="native-vs-tshark-backend-design-rationale"></a>[Native vs tshark Backend Design Rationale](../architecture/system.md#native-vs-tshark-backend-design-rationale)
- <a name="nativetshark-ownership-model"></a>[Native/tshark Ownership Model](../architecture/system.md#nativetshark-ownership-model)

## [6. Extension Points](../architecture/system.md#6-extension-points)

- <a name="adding-a-new-protocol"></a>[Adding a New Protocol](../architecture/system.md#adding-a-new-protocol)
- <a name="adding-a-new-cli-command"></a>[Adding a New CLI Command](../architecture/system.md#adding-a-new-cli-command)
- <a name="adding-a-new-mcp-tool"></a>[Adding a New MCP Tool](../architecture/system.md#adding-a-new-mcp-tool)
- <a name="adding-a-new-filter-field"></a>[Adding a New Filter Field](../architecture/system.md#adding-a-new-filter-field)

## [7. Cross-Cutting Concerns](../architecture/system.md#7-cross-cutting-concerns)

- <a name="error-handling-strategy"></a>[Error Handling Strategy](../architecture/system.md#error-handling-strategy)
- <a name="testing-strategy"></a>[Testing Strategy](../architecture/system.md#testing-strategy)
- <a name="color-and-formatting"></a>[Color and Formatting](../architecture/system.md#color-and-formatting)

## [8. Constraints and Limitations](../architecture/system.md#8-constraints-and-limitations)

- <a name="current-constraints"></a>[Current Constraints](../architecture/system.md#current-constraints)

## [9. Phase Roadmap](../architecture/system.md#9-phase-roadmap)
