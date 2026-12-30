import Foundation

/// A process serves exactly one capability. Negotiate on every launch, including
/// recovery, before accepting progress, packet data or comparison pages.
extension Helper {
    enum Capability: String, Codable {
        case browse, changes
    }

    private static let resultVersion = 1

    private struct Offer: Encodable {
        let protocolVersions = [1]
        let resultVersions = [Helper.resultVersion]
        let capability: Capability
    }

    private struct Selection: Decodable {
        let protocolVersion: Int
        let resultVersion: Int
        let capability: Capability
    }

    private struct Envelope<Result: Decodable>: Decodable {
        let resultVersion: Int
        let result: Result
    }

    static func connect(_ cli: URL, _ capability: Capability, _ arguments: [String]) async throws -> Helper {
        try Task.checkCancellation()
        let helper = try Helper(cli, [capability.rawValue, "--viewer"] + arguments)
        let offer = Offer(capability: capability)
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        let request = try encoder.encode(offer) + [10]
        // A legacy or broken helper may never respond. Only the handshake
        // has a deadline, since indexing a large capture can take much longer.
        let timeout = Task {
            try await Task.sleep(for: .seconds(10))
            helper.stop()
        }
        defer { timeout.cancel() }
        return try await withTaskCancellationHandler {
            do {
                let selection: Selection = try CaptureSession.decode(await helper.line(sending: request))
                guard selection.capability == capability,
                    offer.protocolVersions.contains(selection.protocolVersion),
                    offer.resultVersions.contains(selection.resultVersion)
                else { throw CaptureSession.Failure.incompatible }
                try Task.checkCancellation()
                return helper
            } catch {
                helper.stop()
                try Task.checkCancellation()
                throw CaptureSession.Failure.incompatible
            }
        } onCancel: {
            helper.stop()
        }
    }

    static func result<Result: Decodable>(_ line: Data) throws -> Result {
        let envelope: Envelope<Result> = try CaptureSession.decode(line)
        guard envelope.resultVersion == resultVersion else { throw CaptureSession.Failure.incompatible }
        return envelope.result
    }
}
