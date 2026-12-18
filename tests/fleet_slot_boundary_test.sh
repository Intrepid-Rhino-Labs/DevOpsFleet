#!/bin/bash
# fleet-slot-boundary.sh's pf rules, and its refusals when not root. Loading them needs root, so
# pfctl -n only parses them here, with the caller's group standing in for the slot group.
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$REPO/macapp/Resources/fleet-slot-boundary.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0 FAIL=0
check() { if eval "$2"; then PASS=$((PASS + 1)); echo "ok   $1"; else FAIL=$((FAIL + 1)); echo "FAIL $1"; fi; }

rules=$(sh "$SCRIPT" rules staff 128.84.0.0/16 2001:500:88::1/64 2>"$WORK/err")
check prints_rules 'test -n "$rules"'
table=$(grep "^table <fleet-slot-private>" <<<"$rules")
for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4 ::1/128 fc00::/7 fe80::/10 64:ff9b:1::/48; do
  check "private_$net" 'grep -qw -- "$net" <<<"$table"'
done
check connected_walled 'grep -qx "table <fleet-slot-local> const { 128.84.0.0/16 2001:500:88::1/64 }" <<<"$rules"'
check tcp_off_loopback_refused_whole 'grep -qx "block return out quick on ! lo0 proto tcp from any to { <fleet-slot-private> <fleet-slot-local> self } group staff flags any" <<<"$rules"'
check tcp_loopback_opens_refused 'grep -qx "block return out quick on lo0 proto tcp from any to any group staff flags S/SA" <<<"$rules"'
check udp_refused 'grep -qx "block return out quick proto udp from any to { <fleet-slot-private> <fleet-slot-local> self } group staff" <<<"$rules"'
check nothing_else 'test "$(grep -cv "^table" <<<"$rules")" = 3 && ! grep -q "^pass" <<<"$rules"'
nets=$(sh "$SCRIPT" connected)
check connected_lists_loopback 'grep -qx "127.0.0.1/8" <<<"$nets" && grep -qx "::1/128" <<<"$nets"'
lan=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
[ -n "$lan" ] && check connected_lists_the_lan 'ifconfig "$lan" | awk "/inet /{print \$2}" | while read -r a; do grep -q "^$a/" <<<"$nets" || exit 1; done'
if command -v pfctl >/dev/null; then
  sh "$SCRIPT" rules staff $nets >"$WORK/rules.pf"
  check pf_parses 'pfctl -nf "$WORK/rules.pf" 2>"$WORK/pf.err" || { cat "$WORK/pf.err"; false; }'
fi
if [ "$(id -u)" != 0 ]; then
  for verb in apply uninstall "install /nowhere 2.2.1 /nowhere/fleet-agent"; do
    check "needs_root_$verb" '! sh "$SCRIPT" $verb 2>"$WORK/err" && grep -q "run as root" "$WORK/err"'
  done
fi
check bad_use '! sh "$SCRIPT" 2>/dev/null && ! sh "$SCRIPT" rules 2>/dev/null'

echo ""
echo "$PASS passed, $FAIL failed"
[[ $FAIL == 0 ]]
