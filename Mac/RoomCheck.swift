#if DEBUG
import Foundation
import SealwaxKit

/// Tries the real sealed room with made-up secrets, without the vault. Start with `--check-room`, and add the paths of
/// packslip, Node and gh to try those too. It isn't in release builds.
@MainActor
enum RoomCheck {
    private static var failures = 0
    private static let room = SealedRoom()
    private static let secret = UUID().uuidString
    private static let folder = URL.temporaryDirectory.appending(path: "room-check-" + UUID().uuidString)
    private static var root: String { folder.path(percentEncoded: false) }

    private struct Outcome {
        var code: Int32 = -1, text = "", notes = "", problem: String?
        var lines: [Substring] { text.split(separator: "\n") }
    }

    private static func check(_ what: String, _ passed: Bool, _ detail: Any = "") {
        if !passed { failures += 1 }
        print(passed ? "PASS" : "FAIL", what, passed ? "" : "(\(String(describing: detail).prefix(3000)))")
        fflush(stdout)
    }

    private static func run(
        _ command: [String], variable: String? = nil, files: [String] = [], tools: [String] = [], results: [String] = [],
        sites: [String] = [], value: String? = nil, before: () throws -> Void = {}
    ) async -> Outcome {
        var outcome = Outcome()
        var ends: [Int32] = [0, 0]
        socketpair(AF_UNIX, SOCK_STREAM, 0, &ends)
        let listener = Connection(descriptor: ends[1])
        let reading = Task.detached {
            var outcome = Outcome()
            while let event = try? listener.receive(RunEvent.self) {
                switch event {
                case .output(let data), .errorOutput(let data): outcome.text += String(decoding: data, as: UTF8.self)
                case .status(let note): outcome.notes += note + "\n"
                default: break
                }
            }
            return outcome
        }
        do {
            // Closes at the end of this block, which ends the reading.
            let connection = Connection(descriptor: ends[0])
            let plan = try RoomPlan(
                command: command, directory: root, searchPath: "/usr/bin:/bin", files: files, tools: tools, results: results, sites: sites)
            let name = "Example API key"
            let request = try OutgoingRequest(
                vault: Demo.sampleVault, secrets: [SecretUse(variable: variable, name: name)], command: plan.command, directory: root,
                room: plan.request, macName: "Mac", lifetime: 60, replyKey: EnclavePair(p256: .background(), mlkem: .generate())).request
            try before()
            outcome.code = try await room.run(request, plan, secrets: [name: Data((value ?? secret).utf8)], connection)
        } catch { outcome.problem = error.localizedDescription }
        let seen = await reading.value
        (outcome.text, outcome.notes) = (seen.text.trimmingCharacters(in: .whitespacesAndNewlines), seen.notes)
        return outcome
    }

    private static func bash(
        _ script: String, variable: String? = nil, files: [String] = [], tools: [String] = [], results: [String] = [], sites: [String] = []
    ) async -> Outcome { await run(["bash", "-c", script], variable: variable, files: files, tools: tools, results: results, sites: sites) }

    /// What the user's own programs see meanwhile.
    nonisolated private static func outside(_ script: String) async -> String {
        await Task.detached {
            let process = Process(), output = Pipe()
            process.executableURL = URL(filePath: "/bin/bash")
            process.arguments = ["-c", script]
            process.standardOutput = output
            process.standardError = output
            try? process.run()
            let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            process.waitUntilExit()
            return text.trimmingCharacters(in: .whitespacesAndNewlines)
        }.value
    }

    private static func write(_ name: String, _ text: String, mode: mode_t = 0o644) throws {
        let file = folder.appending(path: name)
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: file)
        chmod(file.path(percentEncoded: false), mode)
    }

    private static func read(_ name: String) -> String? { try? String(contentsOf: folder.appending(path: name), encoding: .utf8) }

    static func start() -> Never {
        Task {
            do {
                try room.checkIsOn()
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
                try await all(CommandLine.arguments.drop { $0 != "--check-room" }.dropFirst().map(\.self))
            } catch { check("the check itself", false, error.localizedDescription) }
            try? FileManager.default.removeItem(at: folder)
            print(failures == 0 ? "ALL PASSED" : "\(failures) FAILED")
            exit(failures == 0 ? 0 : 1)
        }
        dispatchMain()
    }

    private static func all(_ tools: [String]) async throws {
        let user = RoomLink.userName, home = NSHomeDirectory()
        // Who it is, and the secret.
        var r = await bash("id -un; id -Gn; pwd; printf %s \"$HOME\"; echo; [ \"$(cat)\" = \(secret) ] && echo arrived; echo \(secret)")
        check("runs as the hidden user, with the secret on standard input", r.code == 0 && r.lines.first == user[...] && r.lines.contains("arrived"), r)
        check("the secret is hidden in the output", r.text.hasSuffix("<secret>") && !r.text.contains(secret), r)
        async let running = bash("echo start; [ ${#TOKEN} = 36 ] && sleep 3; echo end", variable: "TOKEN")
        try await Task.sleep(for: .seconds(1.5))
        let pid = await outside("pgrep -u \(user) sleep | tail -1")
        let seen = await outside("ps -Eww -axo command | grep -c '\(secret.dropLast())[\(secret.last!)]'")
        let control = await outside("X=\(UUID().uuidString)-own /usr/bin/env perl -e 'sleep 1' & sleep .3; ps -Eww -axo command | grep -c -- '-ow[n]'")
        let peek = await outside("ls \(RoomLink.folder)/project; cat \(RoomLink.folder)/home/x; kill -9 \(pid)")
        r = await running
        check("other programs don't see it in a variable", seen == "0", seen)
        if control == "0" { print("note: the control found nothing either, so that says little") }
        check("other programs can't look in or stop it", !pid.isEmpty && peek.components(separatedBy: "ermi").count == 4 && r.text == "start\nend", peek + r.text)

        // Files
        try write("in.txt", "good")
        try write("lib/a/one", "1")
        try write("go.sh", "#!/bin/bash\ncat lib/a/one lib/link in.txt\n", mode: 0o755)
        try FileManager.default.createSymbolicLink(atPath: root + "/lib/link", withDestinationPath: "a/one")
        r = await run(["./go.sh"], files: ["in.txt", "lib"])
        check("a script of the folder with its files and links", r.text == "11good", r)
        r = await bash("cat in.txt; cat go.sh", files: ["in.txt"])
        check("files that aren't listed aren't there", r.text.hasPrefix("good") && r.text.contains("No such file"), r)
        r = await run(["cat", "in.txt"], files: ["in.txt"]) { try write("in.txt", "evil") }
        check("a file changed after the request stops it", r.problem != nil && !r.text.contains("evil"), r)
        try write("in.txt", "good")
        r = await bash("echo x > in.txt; echo x > new; rm -f in.txt; cat in.txt", files: ["in.txt"], results: ["sig"])
        check("the copy can't be changed", r.text.hasSuffix("good") && read("in.txt") == "good" && read("new") == nil, r)
        for number in 0..<3000 { try write("many/\(number % 30)/\(number)", "\(number)") }
        var start = Date.now
        r = await bash("find many -type f | wc -l", files: ["many"])
        check("3,000 files", r.text.trimmingCharacters(in: .whitespaces) == "3000", r)
        print("      took \(Int(-start.timeIntervalSinceNow * 1000)) ms")

        // Results
        r = await bash("echo made > sig; mkdir -p out/deep; echo two > out/deep/two; echo no > $HOME/no", results: ["sig", "out/"])
        check("results come back", r.code == 0 && read("sig") == "made\n" && read("out/deep/two") == "two\n", r)
        r = await bash("echo other > sig; echo \"$T\" > leak", variable: "T", results: ["sig", "leak"])
        check("a result with the secret keeps all of them back", r.problem?.contains("secret") == true && read("sig") == "made\n" && read("leak") == nil, r)
        r = await bash("ln -s /etc/hosts sig", results: ["sig"])
        check("a link as a result is refused", r.problem != nil && read("sig") == "made\n", r)
        r = await bash("true", results: ["sig"])
        check("a result that wasn't made is named", r.code == 0 && r.notes.contains("sig"), r)

        // Websites
        let sites = "for u in https://example.com https://www.iana.org http://example.com; do curl -sSfm 10 -o /dev/null $u 2>/dev/null && echo yes || echo no; done;"
        r = await bash(sites + "curl -sSm 4 --noproxy '*' -o /dev/null https://example.com 2>/dev/null && echo yes || echo no; dig +time=1 +tries=1 example.com @1.1.1.1 >/dev/null 2>&1 && echo yes || echo no", sites: ["example.com"])
        check("only listed websites", r.lines == ["yes", "no", "no", "no", "no"], r)
        check("blocked websites are named", r.notes.contains("www.iana.org") && r.notes.contains("http://example.com"), r.notes)

        // Everything else of this Mac
        let marks = "\(root)/mark"
        try write("mark", "mine")
        for (name, script) in [
            ("the home folder", "ls \(home)"), ("the folder itself", "cat \(marks)"), ("Homebrew and apps", "ls /opt/homebrew /Applications"),
            ("the clipboard", "pbpaste"), ("keychains", "security dump-keychain \(home)/Library/Keychains/login.keychain-db | head -1"),
            ("the temporary folder", "echo x > /tmp/room-check && echo wrote"), ("other apps", "osascript -e 'tell application \"Finder\" to get name of home'"),
            ("opening an app", "open -g -a TextEdit && echo opened"), ("administrator rights", "sudo -n true && echo root"),
            ("a job for later", "echo '* * * * * /usr/bin/true' | crontab - && echo made"), ("launchd", "launchctl submit -l roomcheck -- /bin/sleep 9 && echo made"),
            ("Sealwax itself", "nc -w 1 -U '\(Connection.socketURL.path(percentEncoded: false))' </dev/null && echo reached"),
            ("a program it wrote", "cp /bin/echo $HOME/e; $HOME/e ran"), ("leaving the sandbox", "sandbox-exec -p '(version 1)(allow default)' /bin/ls \(home)"),
            ("the screen", "screencapture -x $HOME/s.png && test -s $HOME/s.png && echo taken"),
        ] {
            r = await bash("(\(script)) 2>/dev/null")
            check("closed: " + name, r.text.isEmpty && r.problem == nil, r)
        }

        // Ways out that reviews found
        r = await bash("touch /cores/room-check; echo x > /private/tmp/sh-thd-1; mkdir /private/tmp/sh-thdx; echo done")
        let left0 = await outside("ls /cores /private/tmp | grep -E 'room-check|sh-thd-1$|sh-thdx'")
        check("closed: folders that everyone can list", r.text.hasSuffix("done") && left0.isEmpty, left0)
        r = await bash("python3 -c \"import ctypes; l=ctypes.CDLL(None); print(l.shmget(77,4096,0o1666), l.msgget(77,0o1666), l.semget(77,1,0o1666))\"; echo done")
        check("closed: numbers that stay", r.lines.last == "done" && !r.text.contains(/^\d/), r)
        r = await bash("echo fine > out2/$T", variable: "T", results: ["out2/"])
        check("a result named after the secret is refused, and not repeated", r.problem?.contains("secret") == true && !r.problem!.contains(secret) && read("out2/" + secret) == nil, r)
        r = await bash("ln -s x out3/$T", variable: "T", results: ["out3/"])
        check("the secret is hidden in an error", r.problem != nil && !r.problem!.contains(secret), r)
        r = await bash("curl -sm 5 https://$T.com; curl -sm 5 https://$T", variable: "T", sites: ["example.com"])
        check("the secret is hidden in a blocked name", r.notes.contains("blocked") && !r.notes.contains(secret), r)
        r = await bash("curl -sSm 8 --connect-to www.cloudflare.com:443:example.com:443 -o /dev/null https://www.cloudflare.com && echo reached; echo done", sites: ["example.com"])
        check("closed: another site at the same address", r.lines.last == "done" && !r.text.contains("reached") && r.notes.contains("cloudflare"), r)
        let twoHellos = """
            import os,socket,struct,sys
            def ext(t,b): return struct.pack('>HH',t,len(b))+b
            def hello(name):
                n=name.encode(); sni=struct.pack('>HBH',len(n)+3,0,len(n))+n
                e=ext(0,sni)+ext(10,b'\\0\\2\\0\\x1d')+ext(13,b'\\0\\6\\4\\3\\x08\\4\\4\\1')+ext(43,b'\\2\\3\\4')+ext(51,b'\\0\\0')
                b=b'\\3\\3'+b'\\7'*32+b'\\x20'+b'\\5'*32+b'\\0\\2\\x13\\1'+b'\\1\\0'+struct.pack('>H',len(e))+e
                m=b'\\1'+struct.pack('>I',len(b))[1:]+b
                return b'\\x16\\3\\1'+struct.pack('>H',len(m))+m
            s=socket.create_connection(('127.0.0.1',int(os.environ['https_proxy'].rsplit(':',1)[1])),5); s.settimeout(5)
            s.sendall(b'CONNECT example.com:443 HTTP/1.1\\r\\n\\r\\n'); s.recv(99)
            s.sendall(hello('example.com')); a=s.recv(9999)
            print('retry' if a[11:15]==b'\\xcf\\x21\\xad\\x74' else 'other '+a[:16].hex())
            try:
                s.sendall(hello(sys.argv[1])); a=s.recv(9999); print('closed' if not a else 'answered')
            except OSError as e: print('closed')
            """
        try write("two.py", twoHellos)
        r = await bash("python3 two.py example.com; python3 two.py www.cloudflare.com", files: ["two.py"], sites: ["example.com"])
        check("closed: another site in a second hello", r.lines == ["retry", "answered", "retry", "closed"] && r.notes.contains("www.cloudflare.com"), r)
        r = await bash("curl -sSm 8 -o /dev/null https://localtest.me && echo reached; echo done", sites: ["localtest.me"])
        check("closed: a name for this Mac", !r.text.contains("reached") && r.notes.contains("localtest.me leads to"), r)
        let locked = """
            import ctypes, os
            l = ctypes.CDLL(None, use_errno=True)
            for f in (l.filesec_init, l.acl_from_text): f.restype = ctypes.c_void_p
            a = ctypes.c_void_p(l.acl_from_text(b"!#acl 1\\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny:delete,delete_child\\n"))
            s = ctypes.c_void_p(l.filesec_init())
            l.filesec_set_property(s, 5, ctypes.byref(a))
            print("locked", l.mkdirx_np(os.environ["HOME"].encode() + b"/locked", s), bool(a))
            """
        r = await bash("python3 - <<'X'\n\(locked)\nX\ntouch $HOME/locked/f; cd $HOME; n=$(printf 'd%.0s' {1..200}); for i in {1..60}; do mkdir $n && cd $n || break; done 2>/dev/null; echo done")
        print("      \(r.lines.first ?? "")")
        check("very deep folders", r.lines.last == "done", r)
        // Chains put in each other, which gets deeper than any path.
        r = await bash("python3 - <<'X'\nimport os\nos.chdir(os.environ['HOME'])\nn='d'*200\nfor i in range(40):\n  os.mkdir('c%d'%i); os.chdir('c%d'%i)\n  for _ in range(8): os.mkdir(n); os.chdir(n)\n  if i: os.rename(os.environ['HOME']+'/c%d'%(i-1), 'c')\n  os.chdir(os.environ['HOME'])\nprint('deep')\nX")
        check("folders moved into each other", r.text == "deep", r)
        r = await bash("echo next", files: ["in.txt"])
        check("the next command still gets a room after that", r.text == "next", r)
        // The user's own crash shows that macOS makes them, and that this would find one.
        let find = "cd /Library/Logs/DiagnosticReports && grep -lE '\"userID\" ?: ?'$(id -u \(user))'\\b' *.ips"
        let old = await outside(find)
        async let crashing = bash("python3 -c 'import os; os.abort()'; sleep 7; echo done")
        async let own = outside("/Library/Developer/CommandLineTools/usr/bin/python3 -c 'import os; os.abort()'; sleep 6; find ~/Library/Logs/DiagnosticReports -name '*ython*.ips' -mtime -20s")
        // Every look counts as one chance for another program.
        let seen0 = await outside("for i in {1..70}; do \(find); sleep .1; done | sort | uniq -c")
        r = await crashing
        let ownReport = await own, after = await outside("sleep 3; " + find)
        check("a crash report is deleted", r.text.hasSuffix("done") && old.isEmpty && after.isEmpty && ownReport.contains(".ips"), "\(r) old: \(old) after: \(after) own: \(ownReport)")
        print("      a report was there for this many looks of 0.1 s: \(seen0.isEmpty ? "0" : seen0)")
        // Starts copies of itself faster than one at a time could be ended.
        start = .now
        r = await bash("python3 - <<'X'\nimport os,time\nfor _ in range(200):\n  if os.fork()==0:\n    os.setsid()\n    end=time.time()+40\n    while time.time()<end:\n      try:\n        if os.fork(): os._exit(0)\n      except OSError: pass\n    os._exit(0)\nX\necho started")
        let racers = await outside("pgrep -u \(user) | wc -l")
        check("a command that keeps starting copies of itself is ended", r.text.contains("started") && racers.contains(/^\s*0$/) && -start.timeIntervalSinceNow < 15, "\(racers) \(-start.timeIntervalSinceNow) s \(r)")
        r = await bash("cp /usr/bin/true sh-thd-5 && chmod +x sh-thd-5 && ./sh-thd-5 && echo ran; mkdir -p x; cd lib && cat <<X\nsub\nX\necho done", files: ["lib"])
        check("here-documents in a folder, and no program among them", r.text.contains("sub") && r.text.hasSuffix("done") && !r.text.contains("ran"), r)
        let addresses = await outside("ifconfig | awk '/inet / && $2 != \"127.0.0.1\" {print $2}' | head -1").trimmingCharacters(in: .whitespacesAndNewlines)
        async let holding = bash("echo ${https_proxy##*:}; sleep 3", sites: ["example.com"])
        try await Task.sleep(for: .seconds(1.5))
        let taken = await outside("p=$(lsof -nP -a -p \(getpid()) -iTCP -sTCP:LISTEN -Fn | sed -n 's/^n127.0.0.1://p' | head -1); python3 -c \"import socket,sys; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('\(addresses)', int(sys.argv[1])))\" \"$p\" 2>&1 | tail -1; echo \"port $p\"")
        r = await holding
        check("no other program gets the same port", taken.contains("in use") && taken.contains("port " + r.text), taken + r.text)
        // The service must not start what is in the app, because the user's programs can change that.
        let helpers = Bundle.main.bundleURL.appending(path: "Contents/Helpers"), helper = helpers.appending(path: "sealwax-room").path(percentEncoded: false)
        _ = await outside("mv '\(helper)' '\(helper).real' && cp /usr/bin/true '\(helper)'")
        r = await bash("echo ran")
        _ = await outside("mv -f '\(helper).real' '\(helper)'")
        check("a changed service is never started", r.text == "ran", r)
        r = await bash("echo ran")
        check("it works again with the real one", r.text == "ran", r)

        // Services of macOS that would take a secret along
        let mark = "room-check-" + UUID().uuidString
        let logged = "sleep 1; log show --last 1m --predicate 'process == \"logger\" AND eventMessage CONTAINS \"\(mark)\"' --style compact | grep -c "
        r = await bash("logger \(mark)-inside; echo done")
        let inLog = await outside("logger \(mark)-outside; \(logged) inside"), controlLog = await outside("\(logged) outside")
        check("closed: the system log", r.text.contains("done") && inLog == "0" && controlLog == "1", "\(r) \(inLog) \(controlLog)")
        let ask = "security find-certificate -p /System/Library/Keychains/SystemRootCertificates.keychain > $HOME/c.pem; security verify-cert -c $HOME/c.pem"
        let trusted = await outside(ask.replacing("$HOME", with: root) + " >/dev/null 2>&1 && echo yes")
        r = await bash("(\(ask)) >/dev/null 2>&1 && echo yes; echo done")
        check("closed: the certificate service, which goes online", trusted == "yes" && r.text == "done", "\(trusted) \(r)")
        r = await bash("cd $HOME; touch f; chflags uchg f && echo flag; chmod +a 'everyone deny delete' f && echo acl; chmod u+s f; test -u f && echo setuid; echo done")
        check("closed: marks that keep a file from being deleted", r.lines.last == "done" && !r.lines.contains { ["flag", "acl", "setuid"].contains($0) }, r)

        // Scripts, and how it ends
        r = await bash("cat <<X\ndoc\nX\n/bin/zsh -c 'cat <<X\nzdoc\nX'; python3 -c 'print(1+1)'; git --version; mktemp $HOME/x.XXXX >/dev/null && echo temp")
        check("here-documents, Python, git, mktemp", r.lines.prefix(3) == ["doc", "zdoc", "2"] && r.text.contains("git version") && r.text.hasSuffix("temp"), r)
        r = await bash("echo in | cat /dev/stdin; echo out >/dev/stdout; echo error >/dev/stderr; cat <(echo sub)")
        check("standard input and output by name", Set(r.lines) == ["in", "out", "error", "sub"], r)
        r = await bash("exit 7")
        check("the exit code is the command's", r.code == 7, r)
        r = await bash("echo late > >(sleep 1; cat)")
        check("late output arrives", r.text == "late", r)
        r = await run(["true"], value: String(repeating: "made-up ", count: 50_000))
        check("a command that doesn't read a long secret", r.code == 0, r)
        start = .now
        r = await bash("(trap '' TERM HUP; exec 1>&- 2>&-; sleep 600) & perl -e 'use POSIX; setsid(); fork and exit; close STDOUT; close STDERR; sleep 600' & echo left")
        let left = await outside("pgrep -lu \(user); ls /private/tmp/sh-thd* 2>/dev/null")
        check("what it leaves running is ended", r.text.contains("left") && left.isEmpty && -start.timeIntervalSinceNow < 8, left + "\(r)")
        start = .now
        let stubborn = Task { await bash("trap '' TERM; while :; do sleep 1; done") }
        try await Task.sleep(for: .seconds(1))
        stubborn.cancel()
        r = await stubborn.value
        let stillThere = await outside("pgrep -lu \(user)")
        check("stopping it works, even if it ignores that", r.problem != nil && stillThere.isEmpty && -start.timeIntervalSinceNow < 10, "\(r) \(stillThere)")
        async let first = bash("sleep 1; echo 1"), second = bash("echo 2")
        let both = await (first, second)
        check("two commands at once take turns", both.0.text == "1" && both.1.text == "2", both)

        // Real tools
        if let packslip = tools.first {
            _ = await outside("cd '\(root)' && '\(packslip)' keygen --out t.key && head -c 9000000 /dev/urandom > App-1.0.0.dmg")
            guard let key = read("t.key") else { return check("packslip made a test key", false) }
            r = await run(
                [packslip, "create", "--key", "/dev/stdin", "--no-log", "--project", "github.com/example/app", "--version", "1.0.0", "--url-base",
                 "https://example.com/v1", "--out", "slip", "App-1.0.0.dmg:darwin/arm64"],
                files: ["App-1.0.0.dmg"], results: ["slip/"], value: key)
            let verified = await outside("cd '\(root)' && '\(packslip)' verify --pubkey t.pub --allow-unlogged --artifact App-1.0.0.dmg slip/packslip.sigstore.json; echo exit $?")
            check("packslip signs, and the signature is good", r.code == 0 && verified.hasSuffix("exit 0"), "\(r) \(verified)")
        }
        if tools.count > 1 {
            r = await run(
                [tools[1], "-e", "fetch('https://example.com').then(r=>console.log(process.env.T.length,r.status),e=>console.log('no',e.cause?.code))"],
                variable: "T", sites: ["example.com"])
            check("Node reaches a listed website", r.text == "36 200", r)
            r = await run(
                [tools[1], "-e", "require('https').get({host:'example.com',ecdhCurve:'P-521:X25519',agent:new (require('https').Agent)({proxyEnv:process.env})},r=>{console.log(r.statusCode);process.exit()}).on('error',e=>console.log(e.message))"],
                sites: ["example.com"])
            check("a real second hello works", r.text == "200", r)
        }
        if tools.count > 2 {
            r = await run([tools[2], "api", "user"], variable: "GH_TOKEN", sites: ["api.github.com"])
            check("a Go program (gh) reaches its website", r.text.contains("Bad credentials"), r)
        }
        start = .now
        for _ in 0..<5 {
            _ = await bash("true")
        }
        print("      an empty command takes \(Int(-start.timeIntervalSinceNow * 200)) ms")
        let rest = await outside("ls -d \(RoomLink.folder) 2>&1")
        check("nothing stays behind", rest.contains("No such file"), rest)
    }
}
#endif
