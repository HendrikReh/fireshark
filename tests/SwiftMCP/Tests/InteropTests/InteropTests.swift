import Foundation
import MCP
import System
import Testing

// Grant one offline capture and its process history. Neither endpoint opens a socket.
@Test func offlineInvestigation() async throws {
    let root = URL(filePath: #filePath).deletingLastPathComponent()
        .appending(path: "../../../..").standardizedFileURL
    let input = Pipe()
    let output = Pipe()
    let server = Process()
    server.executableURL = root.appending(path: "target/debug/fireshark-mcp")
    let fixture = root.appending(path: "fixtures/smoke/apple-history.pcapng")
    server.arguments = ["--capture", fixture.path, "--allow-history"]
    server.standardInput = input
    server.standardOutput = output
    try server.run()
    defer {
        if server.isRunning { server.terminate() }
        server.waitUntilExit()
    }

    let client = Client(
        name: "FiresharkInterop", version: "1",
        configuration: .init(
            isStrict: true, connectTimeout: .seconds(10),
            requestTimeout: RequestTimeout(.seconds(10))))
    let transport = StdioTransport(
        input: FileDescriptor(rawValue: output.fileHandleForReading.fileDescriptor),
        output: FileDescriptor(rawValue: input.fileHandleForWriting.fileDescriptor))
    let peer = try await client.connect(transport: transport)
    #expect(peer.protocolVersion == "2026-07-28")
    #expect(peer.serverInfo?.name == "fireshark-mcp")

    let tools = try await client.listTools().tools
    #expect(tools.count == 37)
    #expect(tools.allSatisfy { $0.outputSchema != nil && $0.annotations.readOnlyHint != nil })
    #expect(tools.first { $0.name == "process_history" }?.annotations.readOnlyHint == true)
    #expect(tools.first { $0.name == "start_monitor" }?.annotations.readOnlyHint == false)
    do {
        _ = try await client.callTool(name: "monitor_status")
        Issue.record("The server accepted a monitor query without a grant")
    } catch MCPError.invalidParams(let reason) {
        #expect(reason?.contains("monitoring disabled") == true)
    }

    let catalog = try await client.callTool(name: "list_fields", arguments: ["name": "dns.answer"])
    let fields = try #require(catalog.structuredContent?.objectValue?["fields"]?.arrayValue)
    #expect(fields.count == 1)
    #expect(fields.first?.objectValue?["value_type"]?.stringValue == "boolean")

    do {
        let other = root.appending(path: "fixtures/smoke/minimal.pcap")
        _ = try await client.callTool(name: "open_capture", arguments: ["path": .string(other.path)])
        Issue.record("The server opened a capture outside the operator grant")
    } catch MCPError.invalidParams(let reason) {
        #expect(reason?.contains("not authorized") == true)
    }

    let opened = try await client.callTool(name: "open_capture", arguments: ["path": .string(fixture.path)])
    let data = try #require(opened.structuredContent?.objectValue)
    #expect(data["packet_count"]?.intValue == 9)
    let session = try #require(data["session_id"]?.stringValue)
    let page = try await client.callTool(name: "list_packets", arguments: [
        "session_id": .string(session), "offset": 1, "limit": 1,
    ])
    let rows = try #require(page.structuredContent?.objectValue?["packets"]?.arrayValue)
    #expect(rows.count == 1)
    #expect(rows.first?.objectValue?["frame"]?.objectValue?["frame_number"]?.intValue == 2)

    let history = try await client.callTool(name: "process_history", arguments: [
        "session_id": .string(session), "app": "Trace", "role": "effective",
    ])
    let connections = try #require(history.structuredContent?.objectValue?["connections"]?.arrayValue)
    #expect(connections.count == 1)
    #expect(connections.first?.objectValue?["frame_numbers"]?.arrayValue == [3, 5, 6])

    let closed = try await client.callTool(name: "close_capture", arguments: ["session_id": .string(session)])
    #expect(closed.structuredContent?.objectValue?["closed"]?.boolValue == true)
    await client.disconnect()
    try input.fileHandleForWriting.close()
    try output.fileHandleForReading.close()
    server.waitUntilExit()
    #expect(server.terminationStatus == 0)
}
