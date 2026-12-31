#!/bin/bash
# Runs a command with the App Store Connect key on its standard input: the key ID, the issuer ID, then the private key.
# Other programs can read the environment of a running program, unless it's one of macOS's own, such as this shell.
set -euo pipefail
printf '%s\n%s\n%s\n' "$ASC_KEY_ID" "$ASC_ISSUER_ID" "$ASC_PRIVATE_KEY" |
  /usr/bin/env -u ASC_KEY_ID -u ASC_ISSUER_ID -u ASC_PRIVATE_KEY "$@"
