#if os(macOS)
import CryptoKit
import Foundation
import Testing
@testable import SealwaxKit

private final class Project {
    let root: String
    init() throws {
        let folder = URL.temporaryDirectory.appending(path: UUID().uuidString)
        for name in ["build", "scripts", "lib/deep"] {
            try FileManager.default.createDirectory(at: folder.appending(path: name), withIntermediateDirectories: true)
        }
        root = String(cString: realpath(folder.path(percentEncoded: false), nil))
        for (name, text) in [("build/a.zip", "zip"), ("scripts/sign.sh", "#!/bin/sh\n"), ("lib/one.js", "1"), ("lib/deep/two.js", "2")] { try write(name, text) }
        try FileManager.default.createSymbolicLink(atPath: root + "/lib/link", withDestinationPath: "one.js")
        chmod(root + "/scripts/sign.sh", 0o755)
    }
    deinit { try? FileManager.default.removeItem(atPath: root) }
    func write(_ name: String, _ text: String) throws { try Data(text.utf8).write(to: URL(filePath: root + "/" + name)) }
    func plan(
        _ command: [String], files: [String] = [], tools: [String] = [], results: [String] = [], sites: [String] = [], path: String = "/usr/bin:/bin"
    ) throws -> RoomPlan {
        try RoomPlan(command: command, directory: root, searchPath: path, files: files, tools: tools, results: results, sites: sites)
    }
}

@Test func theRoomGetsOnlyWhatIsListed() throws {
    let p = try Project()
    let plan = try p.plan(["sh", "scripts/sign.sh", "build/a.zip"], files: ["build/a.zip", "./lib/"], results: ["build/out/", "sig"], sites: ["Example.com", "a.io:8443"])
    #expect(plan.command == ["/usr/bin/sh", "scripts/sign.sh", "build/a.zip"] || plan.command == ["/bin/sh", "scripts/sign.sh", "build/a.zip"])
    #expect(plan.entries.map(\.path) == ["build/a.zip", "lib/deep/two.js", "lib/one.js"])
    #expect(plan.links == [.init(path: "lib/link", target: "one.js")])
    #expect(plan.request.items.map(\.path) == ["build/a.zip", "lib"])
    #expect(plan.request.items[1].fileCount == 3 && plan.request.items[1].size == 2)
    #expect(plan.request.results == ["build/out/", "sig"])
    #expect(plan.request.sites.map(\.text) == ["example.com", "a.io:8443"])
    #expect(plan.missing == ["scripts/sign.sh"])
    // A folder for results is there, with or without its slash. One whose name only starts the same isn't.
    #expect(try p.plan(["sh", "lib", "lib/", "lib/one.js", "build"], results: ["lib/", "bui"]).missing == ["build"])
}

@Test func aFolderHasAnotherHashAfterAnyChange() throws {
    let p = try Project()
    func hash() throws -> Data { try p.plan(["true"], files: ["lib"]).request.items[0].hash }
    var seen = Set([try hash()])
    #expect(try seen.contains(hash()))
    try p.write("lib/one.js", "x"); #expect(try seen.insert(hash()).inserted)
    try p.write("lib/three.js", ""); #expect(try seen.insert(hash()).inserted)
    try FileManager.default.moveItem(atPath: p.root + "/lib/three.js", toPath: p.root + "/lib/four.js"); #expect(try seen.insert(hash()).inserted)
    try FileManager.default.removeItem(atPath: p.root + "/lib/link")
    try FileManager.default.createSymbolicLink(atPath: p.root + "/lib/link", withDestinationPath: "/etc/passwd"); #expect(try seen.insert(hash()).inserted)
}

@Test func programsComeFromTheRightPlace() throws {
    let p = try Project()
    let own = try p.plan(["scripts/sign.sh"])
    #expect(own.command == ["project/scripts/sign.sh"] && own.entries.map(\.path) == ["scripts/sign.sh"])
    try p.write("build/mytool", "x"); chmod(p.root + "/build/mytool", 0o755)
    let tool = try p.plan(["mytool", "-v"], path: p.root + "/build:/bin")
    #expect(tool.command == ["tools/mytool", "-v"] && tool.entries[0].isTool && tool.entries[0].source == p.root + "/build/mytool")
    #expect(try p.plan(["sh"], tools: ["mytool", "ls"], path: "/bin:\(p.root)/build").entries.map(\.path) == ["mytool"])
    #expect(throws: (any Error).self) { try p.plan(["nosuchtool"]) }
    // A program of the project that only looks like one of macOS.
    try FileManager.default.createDirectory(atPath: p.root + "/bin", withIntermediateDirectories: true)
    try p.write("bin/ls", "x"); chmod(p.root + "/bin/ls", 0o755)
    #expect(try p.plan(["bin/ls"]).command == ["project/bin/ls"])
}

@Test func nothingOutsideTheFolderIsTaken() throws {
    let p = try Project()
    for file in ["../x", "/etc/hosts", "lib/../../x", "", ".", "none"] {
        #expect(throws: (any Error).self) { try p.plan(["true"], files: [file]) }
        if file != "none" { #expect(throws: (any Error).self) { try p.plan(["true"], results: [file]) } }
    }
    #expect(try p.plan(["true"], files: [p.root + "/build/a.zip"]).entries.map(\.path) == ["build/a.zip"])
    #expect(throws: (any Error).self) { try p.plan(["true"], files: ["lib"], results: ["lib"]) }
    #expect(throws: (any Error).self) { try p.plan(["true"], files: ["build/a.zip"], results: ["build/a.zip"]) }
}

@Test func onlyRealSiteNamesAreTaken() throws {
    for name in ["localhost", "127.0.0.1", "*.example.com", "example.com:0", "example.com:x", "http://example.com", "a b.com", "", "example.com/x", "[::1]"] {
        #expect(throws: (any Error).self, "\(name)") { try RoomRequest.Site(name) }
    }
}

@Test func aResultWithTheSecretIsFound() {
    let secret = Data("made-up-secret-value".utf8)
    for text in ["x made-up-secret-value y", secret.base64EncodedString(), "user:made-up-secret-value".data(using: .utf8)!.base64EncodedString()] {
        #expect(Masker.finds([secret], in: Data(text.utf8)))
    }
    #expect(!Masker.finds([secret], in: Data("made-up-secret".utf8)))
    #expect(!Masker.finds([Data("abc".utf8)], in: Data("abc".utf8)))
}

@Test func resultsComeBackWholeOrNotAtAll() throws {
    let p = try Project(), secret = Data("made-up-secret-value".utf8)
    func handle(_ data: Data, mode: mode_t = 0o600) throws -> FileHandle {
        let path = URL.temporaryDirectory.appending(path: UUID().uuidString)
        try data.write(to: path)
        chmod(path.path(percentEncoded: false), mode)
        defer { try? FileManager.default.removeItem(at: path) }
        return try FileHandle(forReadingFrom: path)
    }
    func read(_ name: String) -> String? { try? String(contentsOfFile: p.root + "/" + name, encoding: .utf8) }
    try p.write("sig", "old")

    var good = try RoomResults(directory: p.root, secrets: [secret])
    try good.add(handle(Data("new".utf8)), as: "sig")
    try good.add(handle(Data("tool".utf8), mode: 0o700), as: "out/a/b")
    #expect(read("sig") == "old")
    try good.commit()
    #expect(read("sig") == "new" && read("out/a/b") == "tool")
    #expect(access(p.root + "/out/a/b", X_OK) == 0 && access(p.root + "/sig", X_OK) != 0)

    // The secret sits across the border of two reads.
    var bad = try RoomResults(directory: p.root, secrets: [secret])
    try bad.add(handle(Data("fine".utf8)), as: "sig")
    #expect(throws: (any Error).self) { try bad.add(handle(Data(count: (4 << 20) - 7) + secret), as: "big") }
    bad.discard()
    #expect(read("sig") == "new" && read("big") == nil)
    #expect(try FileManager.default.contentsOfDirectory(atPath: p.root).allSatisfy { !$0.hasPrefix(".sealwax") })
}

@Test func resultsStayInTheFolder() throws {
    let p = try Project()
    try FileManager.default.createSymbolicLink(atPath: p.root + "/away", withDestinationPath: NSTemporaryDirectory())
    var results = try RoomResults(directory: p.root, secrets: [])
    for path in ["../x", "/tmp/x", "a//b", "away/x", "away/new/x", ""] {
        #expect(throws: (any Error).self, "\(path)") { try results.add(FileHandle.nullDevice, as: path) }
    }
    #expect(throws: (any Error).self) { try p.plan(["true"], results: ["away/x"]) }
}

@Test func aLinkIsNotTakenAsAFile() throws {
    let p = try Project()
    try FileManager.default.createSymbolicLink(atPath: p.root + "/notes", withDestinationPath: "/etc/hosts")
    try FileManager.default.createSymbolicLink(atPath: p.root + "/linked", withDestinationPath: "lib")
    for file in ["notes", "linked", "linked/one.js", "lib/link"] {
        #expect(throws: (any Error).self, "\(file)") { try p.plan(["true"], files: [file]) }
    }
    #expect(try p.plan(["true"], files: ["lib"]).links.count == 1)
}

@Test func aToolUnderAnotherNameSaysSo() throws {
    let p = try Project()
    try p.write("build/formatter", "x"); chmod(p.root + "/build/formatter", 0o755)
    try FileManager.default.createSymbolicLink(atPath: p.root + "/build/openssl", withDestinationPath: "formatter")
    #expect(try p.plan(["true"], tools: [p.root + "/build/openssl"]).request.items.map(\.name) == ["openssl"])
    #expect(try p.plan(["true"], tools: [p.root + "/build/formatter"]).request.items.map(\.name) == [nil])
}

@Test func aResultNamedAfterTheSecretIsRefused() throws {
    let p = try Project(), secret = Data("made-up-secret-value".utf8)
    var results = try RoomResults(directory: p.root, secrets: [secret])
    defer { results.discard() }
    let file = try FileHandle(forReadingFrom: URL(filePath: p.root + "/lib/one.js"))
    do { try results.add(file, as: "out/made-up-secret-value"); Issue.record("taken") } catch { #expect(!error.localizedDescription.contains("made-up")) }
    #expect(Masker.hide([secret], in: "blocked made-up-secret-value.com") == "blocked <secret>.com")
}

@Test func onlyTheNamedSiteOfAConnectionCounts() {
    func two(_ count: Int) -> [UInt8] { [UInt8(count >> 8), UInt8(count & 255)] }
    func hello(_ extensions: [(Int, [UInt8])], split: Int = 16384) -> Data {
        let all = extensions.flatMap { two($0.0) + two($0.1.count) + $0.1 }
        let body = [3, 3] + [UInt8](repeating: 7, count: 32) + [0] + [0, 2, 0x13, 1] + [1, 0] + two(all.count) + all
        let message = [1, 0] + two(body.count) + body
        return Data(stride(from: 0, to: message.count, by: split).flatMap { start in
            let part = message[start..<min(start + split, message.count)]
            return [22, 3, 1] + two(part.count) + part
        })
    }
    func name(_ text: String) -> (Int, [UInt8]) { (0, two(text.utf8.count + 3) + [0] + two(text.utf8.count) + Array(text.utf8)) }
    let good = hello([(43, [2, 3, 4]), name("Example.com")])
    #expect(ClientHello.read(good) == .site("example.com"))
    #expect(ClientHello.read(hello([name("example.com")], split: 9)) == .site("example.com"))
    for count in 0..<good.count { #expect(ClientHello.read(good.prefix(count)) == .incomplete, "\(count)") }
    #expect(ClientHello.read(good.dropFirst(0) + Data([23, 3, 3])) == .site("example.com"))
    #expect(ClientHello.read(hello([(43, [2, 3, 4])])) == .refused)
    #expect(ClientHello.read(hello([name("example.com"), (0xfe0d, [0])])) == .refused)
    #expect(ClientHello.read(hello([name("example.com"), name("b.com")])) == .refused)
    #expect(ClientHello.read(Data("GET / HTTP/1.1".utf8)) == .refused)
    for _ in 0..<2000 {
        var broken = good
        for _ in 0..<3 { broken[Int.random(in: 0..<broken.count)] = .random(in: 0...255) }
        _ = ClientHello.read(broken)
    }
}

@Test func addressesOfThisMacAndItsNetworkAreKnown() {
    for local: [UInt8] in [
        [127, 0, 0, 1], [10, 1, 2, 3], [192, 168, 0, 1], [172, 16, 0, 1], [172, 31, 9, 9], [169, 254, 1, 1], [100, 100, 1, 1], [0, 0, 0, 0], [224, 0, 0, 1],
        Array(repeating: 0, count: 15) + [1], [0xfe, 0x80] + Array(repeating: 0, count: 14), [0xfd] + Array(repeating: 0, count: 15),
        Array(repeating: 0, count: 10) + [255, 255, 127, 0, 0, 1], [0, 0x64, 0xff, 0x9b] + Array(repeating: 0, count: 8) + [10, 0, 0, 1], [1],
    ] { #expect(LocalAddress.contains(Data(local)), "\(local)") }
    for open: [UInt8] in [[1, 1, 1, 1], [172, 32, 0, 1], [100, 128, 0, 1], [0x26, 6] + Array(repeating: 1, count: 14)] { #expect(!LocalAddress.contains(Data(open)), "\(open)") }
}

@Test func aSecondHelloIsNoticed() {
    func server(_ random: Data, before: [UInt8] = []) -> Data {
        let body = [3, 3] + [UInt8](random) + [0, 0x13, 1, 0, 0, 0]
        let message = [2, 0, 0, UInt8(body.count)] + body
        return Data(before + [22, 3, 3, 0, UInt8(message.count)] + message)
    }
    let retry = Data(SHA256.hash(data: Data("HelloRetryRequest".utf8)))
    #expect(retry.prefix(4) == Data([0xcf, 0x21, 0xad, 0x74]))
    #expect(ServerHello.read(server(retry)) == .wantsAnotherHello)
    #expect(ServerHello.read(server(retry, before: [21, 3, 3, 0, 2, 1, 112])) == .wantsAnotherHello)
    #expect(ServerHello.read(server(Data(repeating: 7, count: 32))) == .goesOn)
    #expect(ServerHello.read(server(retry).prefix(20)) == .incomplete)
    #expect(ServerHello.read(Data("HTTP/1.1 400".utf8)) == .refused)
}

@Test func theNetworkOfTheMacIsLocal() {
    let home = LocalAddress.Network(address: Data([0x26, 1, 2, 3] + Array(repeating: 0, count: 12)), bits: 64)
    #expect(LocalAddress.contains(Data([0x26, 1, 2, 3, 0, 0, 0, 0, 9, 9, 9, 9, 9, 9, 9, 9]), in: [home]))
    #expect(!LocalAddress.contains(Data([0x26, 1, 2, 3, 0, 0, 0, 1, 9, 9, 9, 9, 9, 9, 9, 9]), in: [home]))
    #expect(LocalAddress.contains(Data([0x20, 1, 0, 0] + Array(repeating: 9, count: 12))))
    #expect(LocalAddress.networks().allSatisfy { LocalAddress.contains($0.address, in: LocalAddress.networks()) })
}

@Test func aVariableIsFoundHoweverItIsRead() throws {
    for text in ["curl -H \"$TOKEN\"", "${TOKEN}", "$(printenv TOKEN)", "os.environ[\"TOKEN\"]", "n=TOKEN; echo ${!n}"] { #expect(AccessRequest.names("TOKEN", in: text), "\(text)") }
    for text in ["MY_TOKEN", "TOKENS", "token", ""] { #expect(!AccessRequest.names("TOKEN", in: text), "\(text)") }
    let p = try Project()
    try p.write("scripts/sign.sh", "#!/bin/sh\ncurl -H \"$TOKEN\"\n")
    func named(_ command: [String]) throws -> [String] {
        try RoomPlan(command: command, directory: p.root, searchPath: "/usr/bin:/bin", files: ["scripts"], tools: [], results: [], sites: [], variables: ["TOKEN", "OTHER"]).request.named
    }
    #expect(try named(["sh", "scripts/sign.sh"]) == ["TOKEN"] && named(["scripts/sign.sh"]) == ["TOKEN"] && named(["true"]) == [])
}
#endif
