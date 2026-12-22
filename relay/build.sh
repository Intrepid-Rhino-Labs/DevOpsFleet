#!/bin/sh
# Builds the relay's release tarballs: the dashboard built into the binary, for linux amd64 and arm64.
#
#   relay/build.sh VERSION      writes dist/relay/VERSION/fleet-relay_VERSION_linux_{amd64,arm64}.tar.gz
set -eu
version="${1:?usage: relay/build.sh VERSION}"
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/dist/relay/$version"
ui="$root/agent/cmd/fleet-relay/ui"

(cd "$root/web/ui" && npm ci --silent && FLEET_UI_VERSION="$version" npx vite build --emptyOutDir)
find "$ui" -mindepth 1 ! -name .gitkeep -exec rm -rf {} +
cp -R "$root/web/ui/dist/." "$ui/"
notices="$(mktemp)"
"$root/release/notices.sh" fleet-relay >"$notices"
cp "$notices" "$ui/third-party-notices.txt"
trap 'find "$ui" -mindepth 1 ! -name .gitkeep -exec rm -rf {} +' EXIT

rm -rf "$out"
mkdir -p "$out"
for arch in amd64 arm64; do
  stage="$(mktemp -d)"
  name="fleet-relay_${version}_linux_${arch}"
  mkdir -p "$stage/$name/systemd"
  (cd "$root/agent" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X main.version=$version" -o "$stage/$name/fleet-relay" ./cmd/fleet-relay)
  cp "$root/relay/install.sh" "$stage/$name/"
  cp "$root/relay/systemd/"fleet-relay*.service "$root/relay/systemd/"fleet-relay*.path "$stage/$name/systemd/"
  for f in LICENSE NOTICE; do [ ! -f "$root/$f" ] || cp "$root/$f" "$stage/$name/"; done
  cp "$notices" "$stage/$name/ThirdPartyNotices.txt"
  COPYFILE_DISABLE=1 tar -C "$stage" -czf "$out/$name.tar.gz" "$name" # no macOS file attributes
  rm -rf "$stage"
done
rm -f "$notices"
(cd "$out" && shasum -a 256 ./*.tar.gz > SHA256SUMS)
cat "$out/SHA256SUMS"
