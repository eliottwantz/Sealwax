#!/usr/bin/env bash
# Signs a DMG and writes the update list that installed copies read. Runs through `sealwax run`, which sets SPARKLE_KEY.
# Usage: appcast.sh <generate_appcast> <folder with the DMG> <download URL prefix>
set -euo pipefail
: "${SPARKLE_KEY:?Run this through sealwax}"
printf %s "$SPARKLE_KEY" | "$1" --ed-key-file - --embed-release-notes --download-url-prefix "$3" "$2"
