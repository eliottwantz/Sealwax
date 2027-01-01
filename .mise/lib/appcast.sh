#!/bin/bash
# Signs a DMG and the update list that installed copies read. Runs in the sealed room, with the key on standard input:
# it gets nothing but these files and Sparkle's sign_update, and only the finished list comes out.
# Usage: appcast.sh <DMG> <update list without signatures> <folder for the signed one>
set -euo pipefail
dmg="$1" draft="$2" output="$3"
key="$(cat)"
[ -n "$key" ] || { echo "No key on standard input. Run this through sealwax." >&2; exit 1; }
signature="$(printf %s "$key" | sign_update --ed-key-file - -p "$dmg")"
[[ "$signature" =~ ^[A-Za-z0-9+/]{86}==$ ]] || { echo "The DMG wasn't signed." >&2; exit 1; }
text="$(<"$draft")"
printf '%s\n' "${text/@SIGNATURE@/$signature}" > "$output/appcast.xml"
printf %s "$key" | sign_update --ed-key-file - "$output/appcast.xml"
printf %s "$key" | sign_update --ed-key-file - --verify "$output/appcast.xml"
