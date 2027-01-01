#!/bin/sh
# Tells macOS how to start the sealed room's service. Debug builds have another name, so this can't be a fixed file.
set -eu
folder="$TARGET_BUILD_DIR/$CONTENTS_FOLDER_PATH/Library/LaunchDaemons"
mkdir -p "$folder"
cat > "$folder/$SEALWAX_ID.room.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>$SEALWAX_ID.room</string>
	<key>BundleProgram</key>
	<string>Contents/Helpers/sealwax-room</string>
	<key>MachServices</key>
	<dict>
		<key>$SEALWAX_ID.room</key>
		<true/>
	</dict>
	<key>KeepAlive</key>
	<dict>
		<key>Crashed</key>
		<true/>
	</dict>
	<key>AssociatedBundleIdentifiers</key>
	<array>
		<string>$SEALWAX_ID</string>
	</array>
</dict>
</plist>
P
