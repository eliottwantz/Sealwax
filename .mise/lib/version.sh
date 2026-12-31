# Sourced by the release tasks. Each upload is tagged v<version>+<build>. Builds count from 1 for every version, so the
# next one is the highest tagged build of this version plus one.
project=Sealwax.xcodeproj/project.xcproj
version="$(sed -nE 's/.*"MARKETING_VERSION": "([^"]+)".*/\1/p' "$project")"
last_tag="$(jj tag list -T 'name ++ "\n"' 'glob:v*+*' | sort -V | tail -1)"
last_build="$(jj tag list -T 'name ++ "\n"' "glob:v$version+*" | sed 's/.*+//' | grep -E '^[0-9]+$' | sort -n | tail -1 || true)"
last_build="${last_build:-0}"
build=$((last_build + 1))

# The Mac app's CFBundleVersion for a version and a build. The updater compares nothing else, so it has to grow with every
# release: 0.4.0 (1) is 400.1 and 1.0.0 (2) is 10000.2. The first ones were 11, 12 and 13.
mac_build() {
  local major minor patch
  IFS=. read -r major minor patch <<<"$1"
  echo "$((major * 10000 + minor * 100 + patch)).$2"
}
