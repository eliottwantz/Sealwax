#if os(macOS)
import Foundation
import Synchronization
import Testing
@testable import SealwaxKit

private func run(_ script: String, child: ChildProcess = ChildProcess(), input: Data? = nil) throws -> (code: Int32, output: String) {
    let output = Mutex(Data())
    let code = try Runner.run(
        ["/bin/sh", "-c", script], directory: "/tmp", environment: Runner.baseEnvironment, input: input,
        output: { data in output.withLock { $0 += data } }, errorOutput: { _ in }, child: child)
    return (code, output.withLock { String(decoding: $0, as: UTF8.self) })
}

/// Gives macOS a moment to clear away a program that just ended.
private func hasEnded(_ text: String) throws -> Bool {
    let id = try #require(Int32(text.trimmingCharacters(in: .whitespacesAndNewlines)))
    for _ in 0..<100 where kill(id, 0) == 0 { usleep(20_000) }
    return kill(id, 0) != 0
}

@Test func aCommandRunsToItsEnd() throws {
    let result = try run("cat; echo done; exit 3", input: Data("in ".utf8))
    #expect(result == (3, "in done\n"))
}

@Test(.timeLimit(.minutes(1))) func aCommandThatIgnoresTheSignalIsStopped() throws {
    let child = ChildProcess(patience: 0.5), start = ContinuousClock.now
    DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) { child.stop() }
    // The inner one holds the output open too.
    let result = try run("trap '' TERM; (trap '' TERM; while :; do sleep 1; done) & echo $!; while :; do sleep 1; done", child: child)
    #expect(result.code == 128 + SIGKILL)
    #expect(ContinuousClock.now - start < .seconds(10))
    #expect(try hasEnded(result.output))
}

@Test func lateOutputArrives() throws {
    #expect(try run("(sleep 0.5; echo late) & echo early").output == "early\nlate\n")
}

@Test(.timeLimit(.minutes(1))) func aCommandMayCleanUpWhenStopped() throws {
    let child = ChildProcess(patience: 10)
    DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) { child.stop() }
    #expect(try run("trap 'echo cleaned; exit 4' TERM; while :; do sleep 0.1; done", child: child) == (4, "cleaned\n"))
}

@Test func aStoppedCommandNeverContinues() throws {
    let child = ChildProcess(patience: 0.2)
    child.stop()
    #expect(try run("sleep 20; echo no", child: child).output.isEmpty)
}

@Test(.timeLimit(.minutes(1))) func nothingIsLeftRunning() throws {
    let result = try run("sleep 50 >/dev/null 2>&1 & echo $!")
    #expect(result.code == 0)
    #expect(try hasEnded(result.output))
}

@Test func addedVariablesCantSteerPrograms() throws {
    for name in ["BASH_ENV", "ENV", "DYLD_INSERT_LIBRARIES", "HOME", "ZDOTDIR", "NODE_OPTIONS", "GIT_SSH_COMMAND", "xcrun_nocache", "PYTHONPATH"] {
        #expect(throws: (any Error).self) { try SecretUse.check([name: "x"], besides: []) }
    }
    try SecretUse.check(["PATH": "/bin", "LANG": "C", "LC_ALL": "C", "NODE_ENV": "production", "VERSION": "1"], besides: [])
}
#endif
