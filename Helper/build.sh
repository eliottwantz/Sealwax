#!/bin/bash
# Builds and signs the helper into the app. Runs as a build phase of the Mac app.
set -euo pipefail
# Xcode doesn't have the shell's PATH.
export PATH="$PATH:$HOME/.local/share/mise/shims:/opt/homebrew/bin:/usr/local/go/bin:/usr/local/bin"
command -v go >/dev/null || { echo "error: Go is needed to build Helper. Install it with 'mise install'." >&2; exit 1; }
output="$TARGET_BUILD_DIR/$CONTENTS_FOLDER_PATH/Helpers/sealwax-secrets"
mkdir -p "$(dirname "$output")"
cd "$SRCROOT/Helper"
# Only the variables Go needs: Xcode's own, such as SDKROOT, would change the build.
env -i HOME="$HOME" PATH="$PATH" GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 GOFLAGS=-mod=readonly \
  go build -trimpath -ldflags "-s -w" -o "$output" .
if [ "${CODE_SIGNING_ALLOWED:-YES}" = YES ] && [ -n "${EXPANDED_CODE_SIGN_IDENTITY:-}" ]; then
  # `restrict` hides its environment from other programs. The app refuses a helper that isn't signed by its own team.
  /usr/bin/codesign --force --sign "$EXPANDED_CODE_SIGN_IDENTITY" --identifier "$SEALWAX_ID.secrets" \
    --options runtime,restrict --entitlements Helper.entitlements --timestamp=none "$output"
fi
