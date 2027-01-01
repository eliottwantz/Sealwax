import Foundation
import Network
import SealwaxKit

/// The only way out of the sealed room. Passes encrypted connections on to the approved sites, and can't read them.
final class SiteGate: @unchecked Sendable {
    private let listener: NWListener
    private let sites: Set<RoomRequest.Site>
    private let queue = DispatchQueue(label: "sites")
    private var refused: [String] = []
    private var open: [ObjectIdentifier: NWConnection] = [:]
    let port: Int

    init(_ sites: [RoomRequest.Site]) async throws {
        self.sites = Set(sites)
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: parameters)
        self.listener = listener
        // Until it has a number, nobody connects.
        let handler = Handler()
        listener.newConnectionHandler = { connection in handler.take(connection) }
        let states = AsyncStream<NWListener.State> { continuation in listener.stateUpdateHandler = { continuation.yield($0) } }
        listener.start(queue: queue)
        for await state in states {
            if case .failed(let error) = state { throw error }
            if case .ready = state { break }
        }
        port = Int(listener.port?.rawValue ?? 0)
        queue.sync { handler.gate = self }
    }

    /// The listener needs this before the gate itself is complete.
    private final class Handler: @unchecked Sendable {
        weak var gate: SiteGate?
        func take(_ connection: NWConnection) { if let gate { gate.accept(connection) } else { connection.cancel() } }
    }

    /// What the command asked for and didn't get, each once.
    var refusedSites: [String] { queue.sync { refused } }

    func close() {
        queue.sync {
            listener.cancel()
            for connection in open.values { connection.cancel() }
            open = [:]
        }
    }

    private func start(_ connection: NWConnection) {
        open[ObjectIdentifier(connection)] = connection
        connection.start(queue: queue)
    }

    private func end(_ connections: NWConnection...) {
        for connection in connections {
            connection.cancel()
            open[ObjectIdentifier(connection)] = nil
        }
    }

    private func accept(_ client: NWConnection) {
        start(client)
        readRequest(client, Data())
    }

    private func readRequest(_ client: NWConnection, _ start: Data) {
        client.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, isDone, error in
            guard let self else { return }
            let text = start + (data ?? Data())
            guard let end = text.range(of: Data("\r\n\r\n".utf8)) else {
                guard !isDone, error == nil, text.count < 16384 else { return self.end(client) }
                return readRequest(client, text)
            }
            let words = String(decoding: text[..<end.lowerBound], as: UTF8.self).split(separator: "\r\n").first?.split(separator: " ") ?? []
            guard words.count == 3, words[0] == "CONNECT", let site = try? RoomRequest.Site(String(words[1])), sites.contains(site) else {
                let name = words.count > 1 ? Self.name(String(words[1])) : "?"
                if !refused.contains(name), refused.count < 20 { refused.append(name) }
                return answer(client, "403 Not allowed in this sealed room")
            }
            connect(client, to: site, sending: Data(text[end.upperBound...]))
        }
    }

    /// Without the rest of the address, which could hold a secret.
    private static func name(_ text: String) -> String {
        let host = URLComponents(string: text.contains("://") ? text : "https://" + text)
        guard let host, let name = host.host else { return "?" }
        let isPlain = text.hasPrefix("http://")
        return Visible.text((isPlain ? "http://" : "") + name + (host.port.map { $0 == 443 ? "" : ":\($0)" } ?? ""))
    }

    private func answer(_ client: NWConnection, _ status: String) {
        client.send(
            content: Data("HTTP/1.1 \(status)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8), isComplete: true,
            completion: .contentProcessed { [weak self] _ in self?.end(client) })
    }

    private func connect(_ client: NWConnection, to site: RoomRequest.Site, sending first: Data) {
        let server = NWConnection(host: NWEndpoint.Host(site.host), port: NWEndpoint.Port(rawValue: UInt16(site.port))!, using: .tcp)
        server.stateUpdateHandler = { [weak self, weak server] state in
            guard let self, let server else { return }
            switch state {
            case .ready:
                server.stateUpdateHandler = nil
                client.send(content: Data("HTTP/1.1 200 Connected\r\n\r\n".utf8), completion: .contentProcessed { _ in })
                if !first.isEmpty { server.send(content: first, completion: .contentProcessed { _ in }) }
                let pair = Pair(client: client, server: server)
                pass(client, server, pair)
                pass(server, client, pair)
            case .failed, .waiting:
                server.stateUpdateHandler = nil
                end(server)
                answer(client, "502 Not reachable")
            default: break
            }
        }
        start(server)
    }

    /// Both ends close when each side has said all it had. Only on the queue.
    private final class Pair: @unchecked Sendable {
        let client: NWConnection, server: NWConnection
        var sidesDone = 0
        init(client: NWConnection, server: NWConnection) { (self.client, self.server) = (client, server) }
    }

    private func pass(_ from: NWConnection, _ to: NWConnection, _ pair: Pair) {
        from.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { [weak self] data, _, isDone, error in
            guard let self else { return }
            let isLast = isDone || error != nil
            // The next part is read only after this one was sent, so a slow side never fills the memory.
            to.send(content: data, contentContext: isLast ? .finalMessage : .defaultMessage, isComplete: isLast, completion: .contentProcessed { [weak self] problem in
                guard let self else { return }
                if problem != nil || error != nil { return end(pair.client, pair.server) }
                guard isLast else { return pass(from, to, pair) }
                pair.sidesDone += 1
                if pair.sidesDone == 2 { end(pair.client, pair.server) }
            })
        }
    }
}
