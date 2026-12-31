# Sealwax

A Mac and iPhone app that lets AI agents use your secrets without ever seeing them. You approve each use
with Face ID on the iPhone or Touch ID on the Mac.

```
sealwax run --secret 'API_KEY=op://Sealwax/Item/field' -- scripts/release.sh
```

Repeat `--secret` to use several secrets with one approval. The command gets a small fixed environment, not the caller's.
`--env NAME` or `--env NAME=value` adds a variable, and the approval shows it.

For a tool that can read its secret from standard input, use `--stdin`. Other programs can't read it there:

```
sealwax run --stdin 'op://Sealwax/GitHub/token' -- gh auth login --with-token
```

## Install

You need an Apple silicon Mac with macOS 27, an iPhone with iOS 27 on the same Apple account, and 1Password.

1. Download the DMG from [Releases](https://github.com/eliottwantz/Sealwax/releases) and drag Sealwax to Applications.
   The iPhone app is in a private TestFlight for now.
2. Open Sealwax on the Mac and scan its code with the iPhone. Check that both show the same number.
3. In 1Password, create a vault named exactly `Sealwax` and a service account that can only read that vault. Give its
   token to the Mac app.

This is an early version. An AI reviewer has looked for ways around it, but no human security expert has yet.

## How it works

- Secrets stay in the `Sealwax` vault in 1Password. A service account token can read that vault.
- The Mac keeps the token encrypted to two approval keys: one in the iPhone's Secure Enclave that needs Face ID,
  and one in the Mac's that needs Touch ID. Nothing can open the token without one of them.
- `sealwax run` sends the Mac app a request. The app seals it for the iPhone and leaves it in your private iCloud
  database. iCloud can't read it. The notification is decrypted on the iPhone.
  While you're using the Mac, it asks there first and the iPhone 10 seconds later. After an
  answer on the Mac, the notification extension removes the iPhone's notification, even if the app was swiped away.
- The first device to answer wins. When you approve on the iPhone, it sends back a key that opens only for that one request.
- The Mac app then hands the token to a helper inside the app, through a pipe and only after macOS confirms the running
  helper's signature. The helper reads the secret with 1Password's SDK. 1Password's `op` isn't used, because it takes the
  token from an environment variable, which other programs can read.
- The Mac app runs the command itself. The CLI gets only the command's output, with the
  secret hidden.

## Encryption

Messages use HPKE with P-256, and an ML-KEM-768 secret as HPKE's pre-shared key. Someone who records them today must
break both later, so a quantum computer alone isn't enough. Every private key is in a Secure Enclave. Face ID and Touch
ID guard the P-256 approval keys.

Proof of who sent a message is P-256 only, because forging it would need a quantum computer at that moment. Commit
signatures are P-256 as well: GitHub doesn't accept post-quantum signing keys yet.

## Signing commits

`sealwax-sign` signs Git and jj commits with a key made in this Mac's Secure Enclave. The key can't be copied to another
Mac, and signs without asking, also while the Mac is locked and when the app isn't running. Any program running as you can
use it, and one that skips `sealwax-sign` can sign other data than Git's. So add it to GitHub as a signing key only, never
as an authentication key or in `authorized_keys`.

```
sealwax-sign --create-key    # once, then add the line to GitHub as a signing key
git config --global gpg.ssh.program /Applications/Sealwax.app/Contents/Helpers/sealwax-sign
git config --global user.signingkey "key::$(sealwax-sign --public-key)"
```

jj uses `signing.backends.ssh.program` and `signing.key` the same way.

## Updates

The Mac app checks GitHub once a day for a new version, using [Sparkle](https://sparkle-project.org). The update and the
list of updates must be signed. Installing one restarts Sealwax, so it waits until no request or command is active.

## Secrets only

Sealwax has no plain items. A value that needs no approval belongs in the project, such as in `.env` or `mise.toml`.
Reading one from 1Password without approval would need a token that works without approval.

## Known limits

Sealwax protects secrets from an agent that you don't fully trust, but not from everything that runs as you.

- An approved command has its secret. It can disguise it in its output or send it elsewhere, and another program running as
  you can read it from the command's environment while it runs. macOS prevents that only for its own programs. `--stdin`
  avoids that, though a debugger may still read the memory of a program that allows it.
- The program, and files that its arguments or added variables name, are checked just before it starts. The request lists
  them under "Locked files". Not covered: folders, files that those load in turn (such as `~/.zshenv` for a zsh script), and
  names that a script puts together itself, such as with `cd` or `$VARIABLE`.
- That check stops mistakes and simple tricks. A program that is quick enough can change a file between the check and the
  moment the command opens it, or change a script while it runs, because shells read scripts as they go.
- Tools outside macOS's own folders, such as Homebrew's, can be replaced by other programs. That includes Xcode's `git`,
  `python3` and `make`, which the programs with those names in `/usr/bin` start.
- `--env PATH` lets the caller choose which tools the command finds.
- Another app can draw over the request on the Mac. The iPhone doesn't have that problem.
- An approval opens the 1Password token inside the Mac app, not just the one secret.

## Layout

- `Packages/SealwaxKit`: encryption, pairing, requests and iCloud. Test it with `swift test`.
- `Mac`, `iPhone`, `CLI`, `Sign`: the four programs, built from `Sealwax.xcodeproj`.
- `Helper`: the Go program that reads secrets from 1Password. Building the Mac app needs Go.
- `Notifications`: the iPhone extension that decrypts notifications.
- `Shared`: the request layout, buttons and sample data that both apps use.
- `skills/sealwax`: tells AI agents how to use the CLI. Link it into `~/.claude/skills` and `~/.agents/skills`.
- The Mac app keeps its history and a log in `~/Library/Application Support/Sealwax`. Neither ever holds a secret, but
  both hold the commands, and the history holds variables added with `--env`. Never pass a secret that way.

## Development

`mise tasks` lists everything. The ones used most:

```
mise run test                # unit tests
mise run demo:mac long       # look at a screen with made-up data
mise run install             # put a release build on this Mac and the iPhone
mise run request             # try an approval with the dummy secret
```

Debug builds are a separate app, `com.develiott.Sealwax.dev`, with their own keys, iCloud container and folder. They never
see the real app's data.

Release builds use iCloud's production environment. Update them together: a request made by one version may not open in
another. TestFlight builds stop working after 90 days. `install:iphone` uses an Ad Hoc profile, which expires on the date
in `embedded.mobileprovision`.

## Releasing

1. `mise run version minor` when the version changes (or `major`, `patch`, `1.2.0`), then commit.
2. Push the commit, then run `mise run release:testflight`. It checks that the commit is on GitHub, runs the tests,
   uploads the iPhone app, then tags the commit `v<version>+<build>` and pushes the tag. Builds count from 1 for
   every version. In the Mac app's `Info.plist` the version comes first, such as `400.1` for 0.4.0 (1), because the updater
   compares only that number.
3. Run `mise run release:testers`. Claude (Sonnet) writes What to Test from the changes since the previous tag, then
   Sealwax asks you to approve the App Store Connect key. `--group <name>` also gives the build to that group of testers,
   `--notes "<text>"` replaces the text, and `--dry-run` changes nothing.

4. Run `mise run release:mac --publish --notes "<what's new>"`. It builds the Mac app from the same tag, has Apple
   notarize it, asks you to approve the update key, and puts the DMG in a GitHub release. Installed copies find it there.
   Without `--publish` it only makes the DMG.

The update key is in the Sealwax vault as "Sealwax update key", in the field `password`. Installed copies accept only
updates signed with it, so losing it means that everyone has to download the app again.

The App Store Connect key needs the App Manager role. It's in the Sealwax vault as "App Store Connect Key", with the fields `keyid`,
`issuer_id` and `private_key`, which holds the whole text of the `.p8` file.

## License

[MIT](LICENSE)
