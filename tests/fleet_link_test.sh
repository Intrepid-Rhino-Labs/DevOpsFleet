#!/bin/bash
# fleet-link accepts only fleet://screen/<known machine> and passes it to `fleet screen <id>`.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

printf '# id relay user ssh vnc\nmbp 1.2.3.4 ada 2222 5901\n#ghost 1.2.3.4 x 1 2\n' >"$WORK/hosts"
cat >"$WORK/fleet" <<STUB
#!/bin/bash
echo "\$*" >"$WORK/called"
STUB
chmod +x "$WORK/fleet"

PASS=0 FAIL=0
check() { # name expected-rc expected-call url
  rm -f "$WORK/called"
  FLEET_DIR="$WORK" FLEET_BIN="$WORK/fleet" bash "$REPO/fleet/fleet-link" "$4" >/dev/null 2>&1
  local rc=$? called=""
  [[ -f "$WORK/called" ]] && called=$(<"$WORK/called")
  if [[ "$rc" == "$2" && "$called" == "$3" ]]; then PASS=$((PASS + 1)); echo "ok   $1"
  else FAIL=$((FAIL + 1)); echo "FAIL $1 (rc=$rc called='$called')"; fi
}

check known 0 "screen mbp" "fleet://screen/mbp"
check trailing_slash 0 "screen mbp" "fleet://screen/mbp/"
check unknown 3 "" "fleet://screen/other"
check commented_out 3 "" "fleet://screen/ghost"
check other_action 2 "" "fleet://terminal/mbp"
check injection 2 "" 'fleet://screen/mbp;open -a Calculator'
check subshell 2 "" 'fleet://screen/$(id)'
check uppercase 2 "" "fleet://screen/MBP"
check empty 2 "" ""

echo ""
echo "$PASS passed, $FAIL failed"
[[ $FAIL == 0 ]]
