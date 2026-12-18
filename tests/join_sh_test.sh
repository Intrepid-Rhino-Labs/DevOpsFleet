#!/bin/bash
# join.sh installs only a release whose checksum, signing team and notarization all check out.
# Everything Apple-side is stubbed; installs go to a temp folder (FLEET_INSTALL_DIR).
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/rel/Fleet.app/Contents"
echo '<plist/>' >"$WORK/rel/Fleet.app/Contents/Info.plist"
(cd "$WORK/rel" && ditto -c -k --keepParent Fleet.app "$WORK/Fleet.zip")
SHA=$(shasum -a 256 "$WORK/Fleet.zip" | cut -d' ' -f1)

stub() { printf '#!/bin/bash\n%s\n' "$2" >"$WORK/bin/$1"; chmod +x "$WORK/bin/$1"; }
stub codesign 'if [[ "$1" == -dv ]]; then echo "TeamIdentifier=${STUB_TEAM:-ABCDE12345}" >&2; fi; exit "${STUB_CODESIGN_RC:-0}"'
stub spctl 'exit "${STUB_SPCTL_RC:-0}"'
stub open 'echo "$*" >"$STUB_OPENED"'
stub osascript 'exit 0'
stub sw_vers 'echo "${STUB_OS:-15.1}"'

render() { # sha
  sed -e "s|@@VERSION@@|9.9.9|g" -e "s|@@URL@@|file://$WORK/Fleet.zip|g" -e "s|@@SHA256@@|$1|g" \
      -e "s|@@TEAM@@|ABCDE12345|g" -e "s|@@RELAY@@|https://fleet.example|g" "$REPO/release/join.sh.tmpl" >"$WORK/join.sh"
}

PASS=0 FAIL=0
# case <name> <expected rc> <installed: yes|no> [VAR=value ...]
case_() {
  local name="$1" want_rc="$2" want_installed="$3"; shift 3
  rm -rf "$WORK/apps" "$WORK/opened"; mkdir -p "$WORK/apps"
  env PATH="$WORK/bin:$PATH" FLEET_INSTALL_DIR="$WORK/apps" STUB_OPENED="$WORK/opened" "$@" bash "$WORK/join.sh" >"$WORK/out" 2>&1
  local rc=$? installed=no
  [[ -f "$WORK/apps/Fleet.app/Contents/Info.plist" ]] && installed=yes
  if [[ $rc == "$want_rc" && $installed == "$want_installed" ]]; then PASS=$((PASS + 1)); echo "ok   $name"
  else FAIL=$((FAIL + 1)); echo "FAIL $name (rc=$rc installed=$installed)"; sed 's/^/     /' "$WORK/out"; fi
}

render "$SHA"
case_ installs_and_opens 0 yes
if grep -q -- "--relay https://fleet.example" "$WORK/opened" 2>/dev/null; then PASS=$((PASS + 1)); echo "ok   opens_app_for_this_relay"; else FAIL=$((FAIL + 1)); echo "FAIL opens_app_for_this_relay"; fi
case_ wrong_team 1 no STUB_TEAM=EVIL000000
case_ not_notarized 1 no STUB_SPCTL_RC=3
case_ broken_signature 1 no STUB_CODESIGN_RC=1
case_ old_macos 1 no STUB_OS=12.7
render "$(printf '0%.0s' {1..64})"
case_ checksum_mismatch 1 no

# A download cut off mid-way must run nothing: everything is inside main, called on the last line.
render "$SHA"
head -n "$(( $(wc -l <"$WORK/join.sh") - 2 ))" "$WORK/join.sh" >"$WORK/cut.sh"
mv "$WORK/cut.sh" "$WORK/join.sh"
case_ truncated_download_does_nothing 0 no

echo ""
echo "$PASS passed, $FAIL failed"
[[ $FAIL == 0 ]]
