import Foundation
import SealwaxKit

let usage = """
    usage: sealwax run [--stdin SECRET] [--secret NAME=SECRET ...]
                       [--file PATH ...] [--tool NAME ...] [--result PATH ...] [--site HOST ...]
                       [--env NAME[=value] ...] [--outside] -- command [arguments]
           sealwax sign KEY FILE ... [--format base64|base64url|hex|raw|ssh] [--output FILE]

    Asks for approval on your iPhone and this Mac, then runs the command with each secret in its variable.
    SECRET is a name from the vault in Sealwax. One approval covers all the secrets, once. Secrets are hidden in the command's output.
    No sealwax command shows a secret.

    --stdin gives the command one secret on its standard input instead. Prefer it for tools that can take a secret that way,
    such as `gh auth login --with-token`. Never make a secret an argument of a program, as in curl -H "Bearer $TOKEN": macOS
    shows arguments to every program. Write a file in $HOME instead, or use the tool's own variable.

    The command runs in a sealed room, where it finds only macOS's own programs and what you list:
      --file PATH    a file or folder of the current folder, copied in under the same path. The copy can't be changed.
      --result PATH  a file that the command makes, put back into the current folder. With a slash at the end, a folder.
                     Use a folder if the tool writes to another name first. A result with a secret in it isn't put back.
      --tool NAME    another program that the command starts. The command's own program is copied in by itself.
      --site HOST    a website that it may reach, such as api.example.com or example.com:8443. Only HTTPS through a proxy,
                     and nothing on this Mac or its own network.
    The approval shows the whole list. Use paths from the current folder, which the room has too. $HOME there is empty
    and writable. If something is missing, the command fails as if it didn't exist, and blocked sites are named.

    --outside runs the command as you would, with all of this Mac. It could copy the secret, so the user must have allowed
    that for the secret in Sealwax, and the approval warns. Only for what can't work in the room, such as Xcode's tools.

    The command gets a small fixed environment, not yours. --env adds a variable: a value you give, or your current one.
    The approval shows every added variable. Outside the room, give a tool's full path, or add --env PATH.

    `sealwax sign` signs files with an Ed25519 key from the vault. The key never leaves Sealwax, and `run` can't use it.
    It prints the signature, or with several files one line for each: the signature, two spaces and the path. FILE can be -
    for standard input. One approval covers all the files, as they were when you asked.

    A request waits up to an hour. The exit code is the command's own, or 1 if it didn't run.

    """

func fail(_ text: String, _ code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("sealwax: \(text)\n".utf8))
    exit(code)
}

func parse(_ arguments: [String]) -> RunCommand {
    var rest = arguments[...]
    var secrets: [SecretUse] = []
    let current = ProcessInfo.processInfo.environment
    var environment: [String: String] = [:]
    var room = RunCommand.Room(), isOutside = false
    while let option = rest.popFirst(), option != "--" {
        if option == "--env", let added = rest.popFirst() {
            let parts = added.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            guard let value = parts.count > 1 ? parts[1] : current[added] else { fail("\(added) isn't set", 64) }
            environment[parts[0]] = value
            continue
        }
        if option == "--outside" { isOutside = true; continue }
        let lists: [String: WritableKeyPath<RunCommand.Room, [String]>] = [
            "--file": \.files, "--tool": \.tools, "--result": \.results, "--site": \.sites,
        ]
        if let list = lists[option], let value = rest.popFirst() {
            room[keyPath: list].append(value)
            continue
        }
        if option == "--stdin", let name = rest.popFirst() {
            secrets.append(SecretUse(variable: nil, name: name))
            continue
        }
        guard option == "--secret", let value = rest.popFirst(), let equals = value.firstIndex(of: "=") else {
            fail("invalid arguments\n\n" + usage, 64)
        }
        secrets.append(
            SecretUse(variable: String(value[..<equals]), name: String(value[equals...].dropFirst())))
    }
    guard !rest.isEmpty else { fail("no command after --\n\n" + usage, 64) }
    if isOutside, !(room.files + room.tools + room.results + room.sites).isEmpty {
        fail("--file, --tool, --result and --site are for the sealed room. Leave them out with --outside.", 64)
    }
    do {
        try SecretUse.check(secrets)
        try SecretUse.check(environment, besides: secrets)
    } catch { fail(error.localizedDescription, 64) }
    return RunCommand(
        secrets: secrets, command: Array(rest), directory: FileManager.default.currentDirectoryPath,
        environment: environment, searchPath: current["PATH"], room: isOutside ? nil : room)
}

func parseSign(_ arguments: [String]) -> (SignCommand, output: String?) {
    var names: [String] = [], format = SignatureFormat.base64, output: String?
    var rest = arguments[...], takesOptions = true
    while let word = rest.popFirst() {
        if takesOptions, word == "--" { takesOptions = false; continue }
        guard takesOptions, word.hasPrefix("-"), word != "-" else { names.append(word); continue }
        if word == "--format", let value = rest.popFirst().flatMap(SignatureFormat.init) { format = value; continue }
        if word == "--output", let value = rest.popFirst() { output = value; continue }
        fail("invalid arguments\n\n" + usage, 64)
    }
    guard names.count >= 2 else { fail("name a key and a file\n\n" + usage, 64) }
    let key = names.removeFirst(), directory = FileManager.default.currentDirectoryPath
    if output != nil, names.count > 1 { fail("--output takes the signature of one file", 64) }
    if names.contains("-"), names.count > 1 { fail("- can't be used with other files", 64) }
    var input: Data?
    if names == ["-"] {
        input = (try? FileHandle.standardInput.read(upToCount: SigningJob.inputLimit + 1)) ?? Data()
        names = []
    }
    return (
        SignCommand(
            key: key, paths: names.map { $0.hasPrefix("/") ? $0 : directory + "/" + $0 }, input: input, format: format,
            directory: directory), output
    )
}

let arguments = Array(CommandLine.arguments.dropFirst())
if arguments.isEmpty || ["--help", "-h", "help"].contains(arguments[0]) { print(usage, terminator: ""); exit(0) }
let command: AppCommand
var output: String?
switch arguments[0] {
case "run": command = .run(parse(Array(arguments.dropFirst())))
case "sign":
    let (sign, file) = parseSign(Array(arguments.dropFirst()))
    (command, output) = (.sign(sign), file)
default: fail("unknown command\n\n" + usage, 64)
}

let connection: Connection
do { connection = try .connect() } catch { fail("Sealwax isn't running. Open it from Applications first.") }

do {
    try connection.send(command)
    while let event = try connection.receive(RunEvent.self) {
        switch event {
        case .status(let text): FileHandle.standardError.write(Data("sealwax: \(text)\n".utf8))
        case .output(let data):
            if let output { try data.write(to: URL(filePath: output), options: .atomic); continue }
            try FileHandle.standardOutput.write(contentsOf: data)
        case .errorOutput(let data): try FileHandle.standardError.write(contentsOf: data)
        case .exit(let code): exit(code)
        case .failed(let reason): fail(reason)
        }
    }
    fail("The Sealwax app stopped before the command finished.")
} catch { fail(error.localizedDescription) }
