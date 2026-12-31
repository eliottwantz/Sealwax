#!/bin/bash
# Signs a DMG and writes the update list that installed copies read. Runs through `sealwax run`, which sets SPARKLE_KEY.
# Usage: appcast.sh <generate_appcast> <DMG> <SHA-256 of the DMG> <release notes> <download URL prefix> <appcast to write>
set -euo pipefail
: "${SPARKLE_KEY:?Run this through sealwax}"
# Out of the environment, where other programs could read it while the signing tool runs.
key="$SPARKLE_KEY"
unset SPARKLE_KEY
tool="$1" dmg="$2" hash="$3" notes="$4" prefix="$5" appcast="$6"
# A copy that only this script knows about, checked after copying. The original could be replaced at any time.
folder="$(mktemp -d)"
volume="$folder.volume"
trap 'hdiutil detach -quiet -force "$volume" 2>/dev/null || true; rm -rf "$folder"; rmdir "$volume" 2>/dev/null || true' EXIT
copy="$folder/$(basename "$dmg")"
cp "$dmg" "$copy"
echo "$hash  $copy" | shasum -a 256 --check --quiet
codesign --verify -R '=anchor apple generic and certificate leaf[subject.OU] = "TU3N92HFXF"' "$copy"
# Only an app that Apple has notarized. A signature alone needs no approval on this Mac.
mkdir "$volume"
hdiutil attach -quiet -readonly -nobrowse -mountpoint "$volume" "$copy"
codesign --verify --deep --strict -R '=identifier "com.develiott.Sealwax" and certificate leaf[subject.OU] = "TU3N92HFXF"' "$volume/Sealwax.app"
spctl --assess --type execute "$volume/Sealwax.app"
hdiutil detach -quiet "$volume"
printf '%s\n' "$notes" > "${copy%.dmg}.md"
printf %s "$key" | "$tool" --ed-key-file - --embed-release-notes --download-url-prefix "$prefix" "$folder"
echo "$hash  $copy" | shasum -a 256 --check --quiet
cp "$folder/appcast.xml" "$appcast"
