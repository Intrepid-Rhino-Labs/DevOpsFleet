#!/bin/bash
# Makes a signed, notarized Fleet release and publishes it, with the join script that installs it, on
# your relay.
#   FLEET_RELAY_HOST=fleet.example.com FLEET_RELAY_SSH=ubuntu@fleet.example.com:2200 \
#     release/release.sh <version> [--build-only | --publish-built]      e.g. 0.1.0
# FLEET_RELAY_HOST is the relay's DNS name, as Macs reach it. FLEET_RELAY_SSH is a login on the relay's
# host with sudo, for putting the files in the relay's data folder (/var/lib/fleet-relay/release, served
# at /release.json, /join.sh and /download/); it uses your own ssh settings and keys. FLEET_TEAM, if set,
# is the Apple team ID the build must be signed by.
# Needs: a Developer ID Application certificate in the keychain, and notarization credentials
# stored once with `xcrun notarytool store-credentials fleet-notary`. The release goes live as soon as
# release.json is on the relay: the zip goes first and is checked as served, join.sh next.
# --build-only stops after notarizing, with nothing uploaded or written. --publish-built then
# publishes that build without building and notarizing again, after checking it is still stapled
# and accepted, and that agent/ and macapp/ haven't changed since it was built.
set -euo pipefail

usage="usage: release.sh <version> [--build-only | --publish-built]"
version="${1:?$usage}"
mode="${2:-all}"
[[ "$mode" == all || "$mode" == --build-only || "$mode" == --publish-built ]] || { echo "$usage" >&2; exit 2; }
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must look like 1.2.3" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
host="${FLEET_RELAY_HOST:-}"
[[ "$host" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && "$host" != *..* ]] \
  || { echo "set FLEET_RELAY_HOST to the relay's DNS name, e.g. fleet.example.com" >&2; exit 1; }
RELAY="https://$host"
zip="Fleet-$version.zip"
PUBLISHED=/var/lib/fleet-relay/release
if [[ "$mode" != --build-only ]]; then
  login="${FLEET_RELAY_SSH:-}"
  [[ "$login" =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+(:[0-9]+)?$ ]] \
    || { echo "set FLEET_RELAY_SSH to a sudo login on the relay's host, e.g. ubuntu@$host:2200" >&2; exit 1; }
  SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10)
  [[ "$login" == *:* ]] && SSH+=(-p "${login##*:}")
  SSH+=("${login%:*}")
  "${SSH[@]}" "sudo test -s /var/lib/fleet-relay/relay.json" \
    || { echo "${login%:*} has no Fleet relay in /var/lib/fleet-relay, or no sudo without a password" >&2; exit 1; }
fi

[[ -z "$(git -C "$REPO" status --porcelain)" ]] || { echo "commit or stash changes first" >&2; exit 1; }
identity="$(security find-identity -v -p codesigning | awk '/Developer ID Application/ {print $2; exit}')"
[[ -n "$identity" ]] || { echo "no Developer ID Application certificate in the keychain" >&2; exit 1; }
xcrun notarytool history --keychain-profile fleet-notary >/dev/null 2>&1 \
  || { echo "notarization credentials missing: xcrun notarytool store-credentials fleet-notary" >&2; exit 1; }

out="$REPO/release/out/$version"
if [[ "$mode" == --publish-built ]]; then
  [[ -f "$out/$zip" && -f "$out/commit" ]] || { echo "no build of $version in $out: run --build-only first" >&2; exit 1; }
  built="$(cat "$out/commit")"
  git -C "$REPO" diff --quiet "$built" HEAD -- agent macapp \
    || { echo "agent/ or macapp/ changed since $version was built at $built: build again" >&2; exit 1; }
  echo "== checking the build of $version made at $built"
  xcrun stapler validate "$out/Fleet.app"
  spctl --assess --type execute -vv "$out/Fleet.app"
else
rm -rf "$out"
mkdir -p "$out"
git -C "$REPO" rev-parse --short HEAD >"$out/commit"

echo "== tests"
(cd "$REPO/agent" && go vet ./... && go test ./...)

echo "== build"
"$REPO/agent/build.sh" "$version" "$out/fleet-agent"
"$REPO/macapp/build.sh" "$version" "$out/fleet-agent" "$out" "$identity" --release >/dev/null

echo "== notarize"
ditto -c -k --keepParent "$out/Fleet.app" "$out/upload.zip"
xcrun notarytool submit "$out/upload.zip" --keychain-profile fleet-notary --wait
xcrun stapler staple "$out/Fleet.app"
xcrun stapler validate "$out/Fleet.app"
spctl --assess --type execute -vv "$out/Fleet.app"
ditto -c -k --keepParent "$out/Fleet.app" "$out/$zip"
fi
sha="$(shasum -a 256 "$out/$zip" | cut -d' ' -f1)"
team="$(codesign -dv "$out/Fleet.app" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
[[ -n "$team" ]] || { echo "Fleet.app has no team identifier" >&2; exit 1; }
[[ -z "${FLEET_TEAM:-}" || "$team" == "$FLEET_TEAM" ]] || { echo "Fleet.app is signed by team $team, not $FLEET_TEAM" >&2; exit 1; }

if [[ "$mode" == --build-only ]]; then
  echo "== built and notarized: $out/$zip (SHA-256 $sha); nothing uploaded"
  exit 0
fi

# put <local file> <name under release/>: into the relay's published files, as the relay's own, by way
# of a temporary name and a rename, so the relay never serves half a file.
put() {
  "${SSH[@]}" "set -e; d=$PUBLISHED; sudo install -d -o fleet-relay -g fleet-relay -m 0700 \$d \$d/download
    t=\$(sudo mktemp \$d/.upload.XXXXXX); sudo tee \$t >/dev/null; sudo chown fleet-relay:fleet-relay \$t
    sudo chmod 600 \$t; sudo mv \$t \$d/$2" <"$1"
}

echo "== upload $zip to the relay"
url="$RELAY/download/$zip"
"${SSH[@]}" "sudo test ! -e $PUBLISHED/download/$zip" \
  || { echo "$zip is already on the relay; release a new version instead of replacing it" >&2; exit 1; }
put "$out/$zip" "download/$zip"
served="$(curl -fsSL "$url" | shasum -a 256 | cut -d' ' -f1)"
[[ "$served" == "$sha" ]] || { echo "the relay serves $url with SHA-256 $served, not $sha" >&2; exit 1; }

echo "== publish $version"
sed -e "s|@@VERSION@@|$version|g" -e "s|@@URL@@|$url|g" -e "s|@@SHA256@@|$sha|g" \
    -e "s|@@TEAM@@|$team|g" -e "s|@@RELAY@@|$RELAY|g" "$HERE/join.sh.tmpl" >"$out/join.sh"
cat >"$out/release.json" <<JSON
{"version": "$version", "url": "$url", "sha256": "$sha", "team": "$team", "relay": "$RELAY"}
JSON
put "$out/join.sh" join.sh
put "$out/release.json" release.json
for f in join.sh release.json; do
  curl -fsSL "$RELAY/$f" | cmp -s - "$out/$f" || { echo "the relay doesn't serve the new $f" >&2; exit 1; }
done
echo "== done: $RELAY offers Fleet $version"
