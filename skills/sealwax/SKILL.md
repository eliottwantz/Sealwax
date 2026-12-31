---
name: sealwax
description: Run commands that need a secret (API key, token, signing key, password) with the sealwax CLI, which asks the user to approve on their iPhone or Mac and never shows the secret. Use whenever a command, script or release needs a secret from 1Password, when you would run `op read`, `op run` or `op item get`, when a reference starts with op://Sealwax/, or when a sealwax command fails.
---

# Sealwax

Sealwax runs one command with the user's secrets in its environment. You never receive the secret. The user approves
each run with Face ID on their iPhone or Touch ID on their Mac, even while the Mac is locked and they are away.

```sh
sealwax run --secret 'API_KEY=op://Sealwax/Item/field' -- ./scripts/release.sh --version 1.2
```

- The command reads the secret from its variable, here `$API_KEY`.
- **Prefer `--stdin` when the tool can read a secret from standard input.** Other programs can read a running tool's
  environment, but not its input. One secret can go there, exactly as stored, and others can still use `--secret`:
  `sealwax run --stdin 'op://Sealwax/GitHub/token' -- gh auth login --with-token`
- Repeat `--secret` for more secrets. One approval covers them all, so ask for everything in one run.
- Quote the reference: item names can contain spaces.
- Only the `Sealwax` vault works.
- The command does **not** get your environment, only `HOME`, `USER`, `LOGNAME`, `SHELL`, `TMPDIR`, `LANG` and a standard `PATH`. Add
  what it needs with `--env NAME` (your current value) or `--env NAME=value`. The user sees each one, so add only what is
  needed, and never a secret: the values are shown and kept in the history. If a tool isn't found, such as one from mise or npm, use
  its full path, or add `--env PATH` when the script starts it itself.
- Use it instead of `op read`, `op run` and `op item get`. Those prompt on the Mac, where nobody may be.

Values that aren't secret don't belong in Sealwax. Keep them in the project, such as in `.env` or `mise.toml`.

## Rules

- **Never try to see a secret.** Don't print, encode, split, copy or write it to a file, and don't put it in an
  argument, a URL or a log. Output is masked, but masking only catches accidents.
- **Don't use `op` to look for references or values.** If you don't know a reference, ask the user for it.
- **Make the request easy to approve.** The user reads the exact command on a phone. Prefer a short script in the
  project over a long `sh -c '...'`, and say in your message what you are about to run and why.
- **Do everything else first.** Build, test and check outside Sealwax, and run only the step that needs the secret.
- **Don't change the script after asking.** Sealwax refuses to run if the program, or a file named in the arguments
  or in an added variable, changed or appeared since the request. It refuses pipes and devices too.
- **If the user denies, stop and ask.** Don't send the same request again, or work around it.

## Waiting

A request waits up to an hour. Run it in the background or with a timeout over an hour, and tell the user that it is
waiting for them. Don't start a second request for the same thing: each one notifies them. Stopping `sealwax` withdraws
the request, or stops the command if it already runs.

Without `--stdin`, commands get no input, so use flags such as `--yes` where a tool would ask.

## Changing a script that calls `op read`

Let the script take the variable, and pass it from outside:

```sh
# Before, in release.sh
KEY=$(op read "op://Sealwax/Update key/password")

# After, in release.sh
: "${UPDATE_KEY:?Run this through sealwax}"

# Run it
sealwax run --secret 'UPDATE_KEY=op://Sealwax/Update key/password' -- ./release.sh
```

A tool that needs a file can read the variable from a pipe, such as `tool --key-file <(printf %s "$UPDATE_KEY")` in
bash. Don't write the secret to disk.

## When it fails

`sealwax` reports its own messages on stderr, starting with `sealwax:`. If the command ran, the exit code is the
command's.

| Message | What to do |
|---|---|
| `Sealwax isn't running` | Run `open -a Sealwax`, wait a few seconds and try once more |
| `The request was denied` | Stop, and ask the user what they want |
| `The request expired` | Nobody answered for an hour. Tell the user, and ask before trying again |
| `Not run: ... changed after the request` | A file changed. Check why, then ask again |
| `Not run: ... is a pipe or a device` | Use a regular file |
| `Not a secret in the Sealwax vault` | Ask the user for the right reference |
| `1Password didn't return the secret` | Usually a wrong item or field name. Ask the user |
| `... isn't set` | You passed `--env NAME` for a variable you don't have |
| `1Password isn't connected yet` | Only the user can connect it, in the Sealwax app |
| `sealwax: command not found` | Use `/Applications/Sealwax.app/Contents/Helpers/sealwax` |
