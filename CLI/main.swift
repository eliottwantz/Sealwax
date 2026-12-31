import Foundation
import SealwaxKit

let usage = """
    usage: sealwax run [--stdin op://Sealwax/Item/field] [--secret NAME=op://Sealwax/Item/field ...]
                       [--env NAME[=value] ...] -- command [arguments]

    Asks for approval on your iPhone and this Mac, then runs the command with each secret in its variable.
    One approval covers all the secrets, once. Secrets are hidden in the command's output.
    No sealwax command shows a secret.

    --stdin gives the command one secret on its standard input instead, where other programs can't read it. Prefer it for
    tools that can take a secret that way, such as `gh auth login --with-token`.

    The command gets a small fixed environment, not yours. --env adds a variable: a value you give, or your current one.
    The approval shows every added variable. For a tool outside the usual folders,
    give its full path, or add --env PATH.

    A request waits up to an hour. The exit code is the command's own, or 1 if it didn't run.

    """

func fail(_ text: String, _ code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("sealwax: \(text)\n".utf8))
    exit(code)
}

func parse(_ arguments: [String]) -> RunCommand {
    var rest = arguments[...]
    guard rest.popFirst() == "run" else { fail("unknown command\n\n" + usage, 64) }
    var secrets: [SecretUse] = []
    let current = ProcessInfo.processInfo.environment
    var environment: [String: String] = [:]
    while let option = rest.popFirst(), option != "--" {
        if option == "--env", let added = rest.popFirst() {
            let parts = added.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            guard let value = parts.count > 1 ? parts[1] : current[added] else { fail("\(added) isn't set", 64) }
            environment[parts[0]] = value
            continue
        }
        if option == "--stdin", let reference = rest.popFirst() {
            secrets.append(SecretUse(variable: nil, reference: reference))
            continue
        }
        guard option == "--secret", let value = rest.popFirst(), let equals = value.firstIndex(of: "=") else {
            fail("invalid arguments\n\n" + usage, 64)
        }
        secrets.append(
            SecretUse(variable: String(value[..<equals]), reference: String(value[equals...].dropFirst())))
    }
    guard !rest.isEmpty else { fail("no command after --\n\n" + usage, 64) }
    do {
        try SecretUse.check(secrets)
        try SecretUse.check(environment, besides: secrets)
    } catch { fail(error.localizedDescription, 64) }
    return RunCommand(
        secrets: secrets, command: Array(rest), directory: FileManager.default.currentDirectoryPath,
        environment: environment, searchPath: current["PATH"])
}

let arguments = Array(CommandLine.arguments.dropFirst())
if arguments.isEmpty || ["--help", "-h", "help"].contains(arguments[0]) { print(usage, terminator: ""); exit(0) }
let run = parse(arguments)

let connection: Connection
do { connection = try .connect() } catch { fail("Sealwax isn't running. Open it from Applications first.") }

do {
    try connection.send(run)
    while let event = try connection.receive(RunEvent.self) {
        switch event {
        case .status(let text): FileHandle.standardError.write(Data("sealwax: \(text)\n".utf8))
        case .output(let data): try FileHandle.standardOutput.write(contentsOf: data)
        case .errorOutput(let data): try FileHandle.standardError.write(contentsOf: data)
        case .exit(let code): exit(code)
        case .failed(let reason): fail(reason)
        }
    }
    fail("The Sealwax app stopped before the command finished.")
} catch { fail(error.localizedDescription) }
