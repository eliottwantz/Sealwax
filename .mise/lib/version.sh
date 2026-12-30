# Sourced by the release tasks. The build number goes up by one with every upload, across versions. Each upload is
# tagged v<version>+<build>, so the next one is the highest tagged build plus one.
project=Sealwax.xcodeproj/project.xcproj
version="$(sed -nE 's/.*"MARKETING_VERSION": "([^"]+)".*/\1/p' "$project")"
last_build="$(jj tag list -T 'name ++ "\n"' 'glob:v*+*' | sed 's/.*+//' | grep -E '^[0-9]+$' | sort -n | tail -1 || true)"
build=$((${last_build:-0} + 1))
