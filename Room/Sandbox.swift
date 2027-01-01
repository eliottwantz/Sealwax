/// What a command in the room may do. Everything that isn't named here is refused by macOS, also for what it starts.
enum Sandbox {
    /// Paths are parameters, so that no name can become a rule.
    static func profile(results: Int, proxyPort: Int) -> String {
        let results = (0..<results).map { "(subpath (param \"RESULT\($0)\"))" }.joined(separator: " ")
        let heredocs = #"(regex #"^/private/var/db/[A-Za-z.]+/project/(.*/)?sh-thd-[0-9]+$")"#
        return """
            (version 1)
            (deny default (with no-log))
            (import "system.sb")
            ; Closes what that opens: services that could carry a secret out, such as the system log, or `trustd`, which goes
            ; online for anyone who gives it a certificate with an address. A rule without a name wouldn't outrank its rules.
            (deny mach-lookup (global-name-prefix "") (local-name-prefix "") (xpc-service-name-prefix ""))
            (deny ipc-posix* (ipc-posix-name-prefix ""))
            (deny network-outbound (path-prefix "/"))
            ; For crash dumps. Everyone can see the names there.
            (deny file-write-create (prefix "/cores/"))
            ; Their numbers stay after the command, for everyone to see.
            (deny syscall-unix (syscall-number SYS_shmget SYS_msgget SYS_semget))
            (deny appleevent-send)

            (allow process-fork)
            (allow process-exec* (subpath "/usr/bin") (subpath "/bin") (subpath "/usr/sbin") (subpath "/sbin") (subpath "/usr/libexec")
              (subpath "/Library/Developer/CommandLineTools") (subpath (param "TOOLS")) (subpath (param "PROJECT")))
            ; Nothing that the command wrote can run.
            (deny process-exec* (subpath (param "HOME")) \(heredocs) \(results))
            (allow signal (target same-sandbox))
            (allow process-info* (target same-sandbox))
            (allow sysctl-read)

            (allow file-read* (literal "/") (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/System")
              (subpath "/Library/Developer/CommandLineTools") (subpath "/Library/Apple") (subpath "/private/etc")
              (subpath "/private/var/db/timezone") (subpath "/private/var/select") (literal "/private/var/db/xcode_select_link")
              (subpath (param "TOOLS")) (subpath (param "PROJECT")) (subpath (param "HOME")) (literal (param "CERTIFICATES")))
            (deny file-read* (subpath "/usr/local") (subpath "/System/Volumes/Data"))
            (allow file-read-metadata (literal "/private") (literal "/private/var") (literal "/var") (literal "/etc") (literal "/tmp")
              (literal "/private/tmp") (literal "/Library") (literal "/Library/Developer") (path-ancestors (param "PROJECT")))

            (allow file-write* (subpath (param "HOME")) \(results))
            (allow file-read* file-write-data file-ioctl (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty"))
            ; What the command has open already, by name.
            (allow file-read* file-write-data (literal "/dev/stdin") (literal "/dev/stdout") (literal "/dev/stderr") (subpath "/dev/fd"))
            ; bash keeps the text of `<<EOF` in the current folder when it can't use /tmp, where others could take it.
            (allow file-read* file-write*
              (require-all (vnode-type REGULAR-FILE) \(heredocs)))
            ; These could keep the service from deleting a file.
            (deny file-write-flags file-write-acl file-write-setugid (subpath "/"))

            (allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))
            (allow network-outbound (remote tcp4 "localhost:\(proxyPort)"))
            """
    }
}
