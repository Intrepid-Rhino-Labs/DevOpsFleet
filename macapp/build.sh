#!/bin/bash
# Builds Fleet.app (universal, macOS 13+) around a fleet-agent binary and signs it.
#   build.sh <version> <fleet-agent binary> <output dir> <signing identity hash> [--release]
# --release signs with a secure timestamp (needed for notarization); otherwise --timestamp=none
# for quick local builds. Pass the identity's SHA-1 hash (from `security find-identity`).
# FLEET_RELAY_HOST, if set, is the fleet a copy opened without the join command joins (FleetRelay in
# Info.plist); without it, the app learns its fleet only from the join command.
set -euo pipefail
cd "$(dirname "$0")"
version="$1" agent="$2" out="$3" identity="$4" release="${5:-}"
app="$out/Fleet.app"
relay_key=""
if [[ -n "${FLEET_RELAY_HOST:-}" ]]; then
  [[ "$FLEET_RELAY_HOST" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && "$FLEET_RELAY_HOST" != *..* ]] \
    || { echo "build.sh: FLEET_RELAY_HOST must be a DNS name" >&2; exit 1; }
  relay_key="<key>FleetRelay</key><string>https://$FLEET_RELAY_HOST</string>"
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for arch in arm64 x86_64; do
  swiftc -O -parse-as-library -swift-version 5 -target "$arch-apple-macos13.0" \
    -o "$work/Fleet-$arch" Sources/*.swift
done

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Library/LaunchAgents" "$app/Contents/Resources"
lipo -create -output "$app/Contents/MacOS/Fleet" "$work/Fleet-arm64" "$work/Fleet-x86_64"
cp "$agent" "$app/Contents/MacOS/fleet-agent"
cp Resources/dev.intrepidrhino.fleet-agent.plist "$app/Contents/Library/LaunchAgents/"
cp Resources/fleet-slot-boundary.sh "$app/Contents/Resources/"
cp ../LICENSE ../NOTICE "$app/Contents/Resources/"
../release/notices.sh >"$app/Contents/Resources/ThirdPartyNotices.txt"
# offload, exactly as committed, for setup's own steps. fleet-agent installs it only if it's the tree it expects.
want="$(sed -n 's/^const OffloadTree = "\([0-9a-f]*\)"$/\1/p' ../agent/internal/offload/fleetsteps.go)"
[[ -n "$want" && "$(git -C .. rev-parse HEAD:offload)" == "$want" ]] || { echo "build.sh: offload/ isn't the tree fleet-agent expects" >&2; exit 1; }
mkdir "$app/Contents/Resources/offload"
git -C .. archive HEAD:offload | tar -x -C "$app/Contents/Resources/offload"
cat >"$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>dev.intrepidrhino.fleet</string>
  <key>CFBundleName</key><string>Fleet</string>
  <key>CFBundleDisplayName</key><string>Fleet</string>
  <key>CFBundleExecutable</key><string>Fleet</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHumanReadableCopyright</key><string>IntrepidRhino</string>
  $relay_key
</dict>
</plist>
PLIST

ts=(--timestamp=none)
[[ "$release" == "--release" ]] && ts=(--timestamp)
# Inner code first, then the bundle; hardened runtime is required for notarization.
codesign --force --options runtime "${ts[@]}" --identifier dev.intrepidrhino.fleet-agent -s "$identity" "$app/Contents/MacOS/fleet-agent"
codesign --force --options runtime "${ts[@]}" -s "$identity" "$app"
codesign --verify --deep --strict "$app"
echo "$app"
