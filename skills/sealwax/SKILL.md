---
name: sealwax
description: Run commands that need a secret (API key, token, signing key, password) with the sealwax CLI, or sign files with a key, after the user approves on their iPhone or Mac. It never shows the secret. Use whenever a command, script or release needs a secret, when you would run `op read`, `op run` or `op item get`, when something must be signed with a private key, or when a sealwax command fails.
---

# Sealwax

Sealwax runs one command with the user's secrets, in a sealed room. You never receive the secret. The user approves each run
with Face ID on their iPhone or Touch ID on their Mac, even while the Mac is locked and they are away.

```sh
sealwax run --stdin 'Update key' --file build/App.zip --result build/signed/ --site api.example.com -- scripts/sign.sh build/App.zip build/signed
```

Secrets go by their name in Sealwax. If you don't know the name, ask the user.

## The sealed room

The command finds only macOS's own programs and what you list. It has no access to your files, environment, keychain, logins
or network. List exactly what it needs, because the user reads the list:

- `--file PATH`: a file or folder of the current folder, copied in under the same path and read-only. Use paths from the
  current folder, in the command too. The command's own script counts as listed.
- `--tool NAME`: another program that the command starts, by name or full path. Only single-file programs work.
- `--result PATH`: a file it makes, put back afterwards. With a slash at the end, a folder. It must not hold a `--file`.
- `--site HOST`: a website it may reach, over HTTPS. Blocked ones are named afterwards.
- `--env NAME` or `--env NAME=value`: a variable. Never a secret: values are shown and kept in the history.

`$HOME` there is empty and writable. What isn't listed looks as if it didn't exist. Xcode's tools, `gh` logins and the
project's repository aren't there, so split a release: build outside, sign in the room, upload outside.

Prefer a command that needs no site at all. Programs that ask macOS whether a website's certificate is good can't connect from
the room, even with `--site`, because that service is blocked. packslip is one, when it writes to its public log. `curl`, `git`
and others that read `$SSL_CERT_FILE` work. For the rest, do the online part outside, if it doesn't need the secret.

`--outside` runs the command as the user instead. It's refused unless the user allowed it for that secret in Sealwax. Use it
only when the room can't work, and say why.

## Giving the secret

- **Prefer `--stdin`** for a tool or script that can read the secret from standard input, such as
  `sealwax run --stdin 'GitHub token' ... -- some-tool --token-file /dev/stdin`. Only one secret can go there.
- `--secret 'API_KEY=Example API key'` puts it in the variable `$API_KEY`. Repeat it for more secrets. One approval covers
  them all, so ask for everything in one run.
- **Never pass a secret as an argument of a program**, as in `curl -H "Bearer $TOKEN"`. Every program can see arguments. Write
  a file in the room's `$HOME` instead, such as a curl config for `curl --config`.

## Signing

```sh
sealwax sign 'Release key' build/App.zip --format base64
```

Signs with an Ed25519 signing key that no program ever gets, so prefer it whenever a tool accepts a finished signature. It
prints the signature, or writes it with `--output FILE`. Formats: `base64`, `base64url`, `hex`, `raw` and `ssh`. Several files
need one approval. Signing keys can't be used with `run`.

## Rules

- **Never try to see a secret.** Don't print, encode, split or copy it, or put it in a result, a URL or a log. Output is
  masked, but masking only catches accidents.
- **Make the request easy to approve.** The user reads the exact command on a phone. Prefer a short script in the
  project over a long `sh -c '...'`, and say in your message what you are about to run and why.
- **Do everything else first.** Build, test and check outside Sealwax, and run only the step that needs the secret.
- **If the user denies, stop and ask.** Don't send the same request again, or work around it.

Values that aren't secret don't belong in Sealwax. Keep them in the project, such as in `.env` or `mise.toml`.

## Waiting

A request waits up to an hour. Run it in the background or with a timeout over an hour, and tell the user that it is
waiting for them. Don't start a second request for the same thing: each one notifies them. Stopping `sealwax` withdraws
the request, or stops the command if it already runs.

Without `--stdin`, commands get no input, so use flags such as `--yes` where a tool would ask.

## When it fails

`sealwax` reports its own messages on stderr, starting with `sealwax:`. If the command ran, the exit code is the command's.

| Message | What to do |
|---|---|
| `Sealwax isn't running` | Run `open -a Sealwax`, wait a few seconds and try once more |
| `The request was denied` | Stop, and ask the user what they want |
| `The request expired` | Nobody answered for an hour. Tell the user, and ask before trying again |
| `There is no secret named ...` | Ask the user for the right name, or to add it in Sealwax. Never ask for the value |
| `This device can't open ... yet` | The user opens Sealwax on their other device once |
| `Not run: ... changed after the request` | Don't change listed files while a request waits. Check why it changed, then ask again |
| A file or program isn't found in the room | List it with `--file` or `--tool` |
| `... won't be in the sealed room` | If the command reads that file, stop it and add `--file` before the user approves |
| `the sealed room blocked ...` | Add `--site` only if the command really needs it |
| A certificate error for a site you listed | The program asks macOS about certificates. See [The sealed room](#the-sealed-room) |
| `The sealed room is off` | Ask the user to choose Turn On next to Sealed room in Sealwax. Only they can |
| `... can only be used in the sealed room` | Leave out `--outside`. Ask the user if it really can't work in the room |
| `waiting for another command in the sealed room` | Nothing. It runs one command at a time |
| `... isn't set` | You passed `--env NAME` for a variable you don't have |
| `Sealwax isn't set up yet` | Only the user can set it up, in the Sealwax app |
| `sealwax: command not found` | Use `/Applications/Sealwax.app/Contents/Helpers/sealwax` |
