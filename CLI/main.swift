import Foundation
import SealwaxKit

let usage = """
    usage: sealwax run --secret NAME=op://Sealwax/Item/field -- command [arguments]

    Asks for approval on your iPhone, then runs the command with the secret in $NAME.
    The secret is hidden in the command's output. No sealwax command shows a secret.

    """

func fail(_ text: String, _ code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("sealwax: \(text)\n".utf8))
    exit(code)
}

var arguments = Array(CommandLine.arguments.dropFirst())
if arguments.first == "--help" || arguments.isEmpty { print(usage, terminator: ""); exit(0) }
guard arguments.count >= 5, arguments[0] == "run", arguments[1] == "--secret", arguments[3] == "--",
    let equals = arguments[2].firstIndex(of: "=")
else { fail("invalid arguments\n\n" + usage, 64) }

let run = RunCommand(
    variable: String(arguments[2][..<equals]), reference: String(arguments[2][equals...].dropFirst()),
    command: Array(arguments[4...]), directory: FileManager.default.currentDirectoryPath,
    environment: ProcessInfo.processInfo.environment)

let connection: Connection
do { connection = try .connect() } catch { fail("Sealwax isn't running. Open the Mac app first.") }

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
