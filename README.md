# Sealwax

A Mac and iPhone app that lets AI agents use your secrets without ever seeing them. You approve each use
with Face ID on the iPhone. Touch ID on the Mac comes next.

```
sealwax run --secret 'API_KEY=op://Sealwax/Item/field' -- scripts/release.sh
```

This is a first test version, for made-up secrets only.

## How it works

- Secrets stay in the `Sealwax` vault in 1Password. A service account token can read that vault.
- The Mac keeps the token encrypted to the iPhone's approval key. That key is in the iPhone's Secure Enclave and
  needs Face ID, so the Mac can't use the token alone.
- `sealwax run` sends the Mac app a request. The app seals it for the iPhone and leaves it in your private iCloud
  database. iCloud can't read it.
- When you approve, the iPhone sends back a key that opens only for that one request.
- The Mac app then reads the secret and runs the command itself. The CLI gets only the command's output, with the
  secret hidden.

## Known limits

- An approved command has the secret. It can disguise it in its output or send it elsewhere.
- Files the command reads can change between your approval and the run. Nothing checks them yet.
- Another program running as you may be able to read the environment of `op` or of the approved command.
- An approval unlocks the 1Password token inside the Mac app, not just the one secret.

## Layout

- `Packages/SealwaxKit`: encryption, pairing, requests and iCloud. Test it with `swift test`.
- `Mac`, `iPhone`, `CLI`: the three programs, built from `Sealwax.xcodeproj`.
- The Mac app logs what happened, never secrets, to `~/Library/Application Support/Sealwax/events.log`.
