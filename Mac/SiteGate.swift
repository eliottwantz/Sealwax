import Foundation
import Network
import SealwaxKit

/// The only way out of the sealed room. Passes encrypted connections on to the approved sites, and can't read them. It does
/// check which site they name, because one address can have many.
final class SiteGate: @unchecked Sendable {
    private let listener: NWListener
    private let sites: Set<RoomRequest.Site>
    private let queue = DispatchQueue(label: "sites")
    private var refused: [String] = [], local: [String] = []
    private var open: [ObjectIdentifier: NWConnection] = [:]
    private let networks = LocalAddress.networks()
    /// Keep other programs off this port at the Mac's other addresses, which the sandbox can't tell from 127.0.0.1.
    private let guards: [Int32]
    let port: Int

    static func open(for sites: [RoomRequest.Site]) async throws -> SiteGate {
        // Another program may have the port at one of them.
        for _ in 0..<5 { if let found = try await ports() { return SiteGate(sites, found.0, found.1, found.2) } }
        throw SealwaxError.badSecrets("There is no free port for the sealed room.")
    }

    private init(_ sites: [RoomRequest.Site], _ listener: NWListener, _ handler: Handler, _ guards: [Int32]) {
        (self.sites, self.listener, self.guards) = (Set(sites), listener, guards)
        port = Int(listener.port?.rawValue ?? 0)
        queue.sync { handler.gate = self }
    }

    deinit { for socket in guards { Darwin.close(socket) } }

    private static func ports() async throws -> (NWListener, Handler, [Int32])? {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: parameters)
        // Until it has a number, nobody connects.
        let handler = Handler()
        listener.newConnectionHandler = { connection in handler.take(connection) }
        let states = AsyncStream<NWListener.State> { continuation in listener.stateUpdateHandler = { continuation.yield($0) } }
        listener.start(queue: DispatchQueue(label: "site listener"))
        for await state in states {
            if case .failed(let error) = state { throw error }
            if case .ready = state { break }
        }
        var guards: [Int32] = []
        for own in Set(LocalAddress.networks().map(\.address)) where own.count == 4 {
            let guardian = socket(AF_INET, SOCK_STREAM, 0)
            var address = sockaddr_in()
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = (listener.port?.rawValue ?? 0).bigEndian
            _ = withUnsafeMutableBytes(of: &address.sin_addr) { own.copyBytes(to: $0) }
            let size = socklen_t(MemoryLayout<sockaddr_in>.size)
            let isBound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(guardian, $0, size) } } == 0
            // An address can go away at any time.
            guard isBound || errno == EADDRNOTAVAIL else {
                for socket in guards + [guardian] { Darwin.close(socket) }
                listener.cancel()
                return nil
            }
            _ = fcntl(guardian, F_SETFD, FD_CLOEXEC)
            guards.append(guardian)
        }
        return (listener, handler, guards)
    }

    /// The listener needs this before the gate itself is complete.
    private final class Handler: @unchecked Sendable {
        weak var gate: SiteGate?
        func take(_ connection: NWConnection) { if let gate { gate.accept(connection) } else { connection.cancel() } }
    }

    /// What the command asked for and didn't get, each once. It chose these names, so they can hold a secret.
    var refusedSites: [String] { queue.sync { refused } }
    /// Approved names that lead to this Mac or its network.
    var localSites: [String] { queue.sync { local } }

    private func note(_ name: String, in list: inout [String]) {
        if !list.contains(name), list.count < 20 { list.append(name) }
    }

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
        guard open.count < 400 else { return client.cancel() }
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
                note(words.count > 1 ? Self.name(String(words[1])) : "?", in: &refused)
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
        return (isPlain ? "http://" : "") + name + (host.port.map { $0 == 443 ? "" : ":\($0)" } ?? "")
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
                // Nothing was sent there yet.
                guard let address = Self.address(server), !LocalAddress.contains(address, in: networks) else {
                    note(site.text, in: &local)
                    end(server)
                    return answer(client, "403 Not a public address")
                }
                client.send(content: Data("HTTP/1.1 200 Connected\r\n\r\n".utf8), completion: .contentProcessed { _ in })
                checkName(client, server, site, first) { [weak self] in self?.readAnswer(client, server, site, Data()) }
            case .failed, .waiting:
                server.stateUpdateHandler = nil
                end(server)
                answer(client, "502 Not reachable")
            default: break
            }
        }
        start(server)
    }

    private static func address(_ connection: NWConnection) -> Data? {
        guard case .hostPort(let host, _) = connection.currentPath?.remoteEndpoint else { return nil }
        return switch host {
        case .ipv4(let address): address.rawValue
        case .ipv6(let address): address.rawValue
        default: nil
        }
    }

    /// Nothing goes to the site before its name is right.
    private func checkName(_ client: NWConnection, _ server: NWConnection, _ site: RoomRequest.Site, _ start: Data, then next: @escaping @Sendable () -> Void) {
        switch ClientHello.read(start) {
        case .site(site.host): forward(start, to: server, orEnd: client, then: next)
        case .site(let name):
            note(name, in: &refused)
            end(client, server)
        case .refused:
            note("a connection to \(site.text) that didn't say so as HTTPS does", in: &refused)
            end(client, server)
        case .incomplete: more(client, start, orEnd: server) { [weak self] in self?.checkName(client, server, site, $0, then: next) }
        }
    }

    /// The client has to wait until the site has answered, because that can lead to a second hello.
    private func readAnswer(_ client: NWConnection, _ server: NWConnection, _ site: RoomRequest.Site, _ start: Data) {
        let goOn: @Sendable () -> Void = { [weak self] in
            guard let self else { return }
            let pair = Pair(client: client, server: server)
            pass(client, server, pair)
            pass(server, client, pair)
        }
        switch ServerHello.read(start) {
        case .goesOn: forward(start, to: client, orEnd: server, then: goOn)
        case .wantsAnotherHello:
            forward(start, to: client, orEnd: server) { [weak self] in self?.checkName(client, server, site, Data(), then: goOn) }
        // Not for the command to know why: a site that only sends an error ends here too.
        case .refused: forward(start, to: client, orEnd: server) { [weak self] in self?.end(client, server) }
        case .incomplete: more(server, start, orEnd: client) { [weak self] in self?.readAnswer(client, server, site, $0) }
        }
    }

    private func forward(_ data: Data, to target: NWConnection, orEnd other: NWConnection, then next: @escaping @Sendable () -> Void) {
        target.send(content: data, completion: .contentProcessed { [weak self] problem in
            if problem != nil { self?.end(target, other) } else { next() }
        })
    }

    /// Reads on, with what came before.
    private func more(_ from: NWConnection, _ start: Data, orEnd other: NWConnection, then next: @escaping @Sendable (Data) -> Void) {
        guard start.count < 1 << 17 else { return end(from, other) }
        from.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { [weak self] data, _, _, error in
            guard let data, !data.isEmpty, error == nil else { self?.end(from, other); return }
            next(start + data)
        }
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
