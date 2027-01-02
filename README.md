# Sealwax

A Mac and iPhone app that lets AI agents use your secrets without ever seeing them. You approve each use with Face ID on
the iPhone or Touch ID on the Mac, also while the Mac is locked and you're away.

```
sealwax run --stdin 'Update key' --file build/App.zip --result build/signed/ --site example.com -- sign-tool build/App.zip
```

The command runs in a sealed room: a separate hidden user that finds only macOS's own programs and what you list. It can't
reach your files, your other programs or any other website. The approval shows the whole list.

```
sealwax sign 'Release key' build/App.zip
```

Signs a file with an Ed25519 key that never leaves Sealwax. `sealwax --help` explains every option.

## Install

You need an Apple silicon Mac with macOS 27 and an iPhone with iOS 27 on the same Apple account.

1. Download the DMG from [Releases](https://github.com/eliottwantz/Sealwax/releases) and drag Sealwax to Applications.
   The iPhone app is in a private TestFlight for now.
2. Open Sealwax on the Mac and create your vault. It shows a recovery key once. Keep it offline, such as on paper: it opens
   everything without Face ID, and it's the only way back if you lose both devices.
3. Scan the Mac's code with the iPhone. Check that both show the same number.
4. Turn on the sealed room. macOS asks you to allow its background service in System Settings.
5. Add your secrets. Sealwax never shows them again.

This is an early version. AI reviewers have looked for ways around it, but no human security expert has yet.

## How it works

- Each secret is encrypted with a key of its own. That key is sealed for the iPhone's Face ID key, for the Mac's Touch ID key
  and for the recovery key. An approval opens only the secrets that the request names, once.
- Both devices keep the vault, and it travels between them through your private iCloud database. iCloud can't read it.
- `sealwax run` sends the Mac app a request. The request holds a fingerprint of every listed file. After your
  approval the files are copied in, and if one changed in between, nothing runs.
- While you're using the Mac, it asks there first and the iPhone 10 seconds later. The first device to answer wins. An answer
  from the iPhone opens only that one request.
- A small background service with administrator rights starts the command as the hidden user "Sealwax". When the command
  ends, everything that it started is stopped and its folder is deleted.
- The only way out is a proxy inside Sealwax. It passes on encrypted connections to the sites you approved, without
  opening them.
- The caller gets the command's output with the secret hidden, and the listed results, unless one contains the secret.
- Turning the sealed room off removes the service. The hidden user stays, because macOS doesn't let apps delete users. It
  can't log in and owns nothing.
- `--outside` runs a command as you, with all of the Mac. That's refused unless you allowed it for that secret in Sealwax.

## Encryption

Messages use HPKE with P-256, and an ML-KEM-768 secret as HPKE's pre-shared key. Someone who records them today must
break both later, so a quantum computer alone isn't enough. The private keys for this are in the Secure Enclaves. Face ID and Touch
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

Sealwax has no plain items, and no command, button or setting that shows a secret. A value that needs no approval belongs in
the project, such as in `.env` or `mise.toml`.

## Known limits

Sealwax protects secrets from an agent that you don't fully trust, but not from everything.

- An approved program has its secret. It can disguise it in its output or a result, or send it to a site you approved. So
  approve only programs and scripts that you trust. Sealwax shows which ones run, but can't tell what they do. With
  `sealwax sign`, no program gets the key.
- Programs that start with a secret as an argument show it to every other program. The approval warns when a script could
  do that. `--stdin` is the safest.
- Someone with administrator control of the Mac can get around Sealwax.
- The sealed room can see some facts about the Mac, such as its serial number.
- With `--outside`, other programs running as you may read the secret, and can replace tools and files that the command uses.
- Another app can draw over the request on the Mac. The iPhone doesn't have that problem.

## Layout

- `Packages/SealwaxKit`: encryption, pairing, requests and iCloud. Test it with `swift test`.
- `Mac`, `iPhone`, `CLI`, `Sign`: the four main programs, built from `Sealwax.xcodeproj`.
- `Room`, `RoomLink`: the background service of the sealed room, and what it shares with the Mac app.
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
mise run request             # try an approval with a made-up secret named Dummy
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

4. Run `mise run release:mac --publish --notes="<what's new>"`. It builds the Mac app from the same tag, has Apple
   notarize it, asks you to approve signing the update, and puts the DMG in a GitHub release. Installed copies find it there.
   Without `--publish` it only makes the DMG.

The update key is in Sealwax as "Sealwax update key". Installed copies accept only updates signed with it, so losing it
means that everyone has to download the app again.

`release:testers` needs an App Store Connect key with the App Manager role, as three secrets: "App Store Connect key" (the
whole text of the `.p8` file), "App Store Connect key ID" and "App Store Connect issuer ID".

## License

[MIT](LICENSE)
