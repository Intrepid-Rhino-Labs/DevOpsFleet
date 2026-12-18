#!/bin/bash
# fleet slots ssh-config, with curl stubbed to answer as the relay's /api/slots would.
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"
cat >"$WORK/bin/curl" <<'STUB'
#!/bin/bash
printf '%s\n' "$*" >"$STUB_ARGS"
cat >"$STUB_CONFIG"
[[ "${STUB_CURL_RC:-0}" != 0 ]] && exit "$STUB_CURL_RC"
printf '%s\n' "$STUB_OUT"
STUB
chmod +x "$WORK/bin/curl"
CKEY=$(printf 'k%.0s' {1..42})_
printf '%s\n' "$CKEY" >"$WORK/consumer.key"
HK=ssh-ed25519\ AAAAC3NzaC1lZDI1NTE5AAAAIKKKK
OUT='{"relay": {"host": "fleet.example.dev", "port": 22, "user": "slots", "host_key": "ssh-ed25519 AAAArelay root@relay"},
 "offers": [],
 "leases": [
  {"id": "aaaaaaaaaaaaaaaa", "kind": "linux", "state": "ready", "ssh_port": 4401, "host_key": "'"$HK"'"},
  {"id": "9999999999999999", "kind": "macos", "state": "ready", "ssh_port": 4407, "host_key": "ssh-ed25519 AAAA9999"},
  {"id": "bbbbbbbbbbbbbbbb", "state": "ending", "ssh_port": 4402, "host_key": "ssh-ed25519 AAAAbbbb"},
  {"id": "cccccccccccccccc", "state": "starting", "ssh_port": 4403, "host_key": null},
  {"id": "dddddddddddddddd", "state": "ended", "ssh_port": 4404, "host_key": "ssh-ed25519 AAAAdddd"},
  {"id": "eeeeeeeeeeeeeeee", "state": "ready", "ssh_port": 4405, "host_key": "ssh-ed25519 AAAA\nHost evil"},
  {"id": "../ffffffffffff", "state": "ready", "ssh_port": 4406, "host_key": "ssh-ed25519 AAAAffff"},
  {"id": "1111111111111111", "state": "ready", "ssh_port": 22, "host_key": "ssh-ed25519 AAAA1111"}
 ]}'

PASS=0 FAIL=0
check() { if eval "$2"; then PASS=$((PASS + 1)); echo "ok   $1"; else FAIL=$((FAIL + 1)); echo "FAIL $1"; fi; }
run() { (cd "$WORK" && PATH="$WORK/bin:$PATH" FLEET_DIR="$WORK/cfg" STUB_OUT="$OUT" STUB_ARGS="$WORK/args" STUB_CONFIG="$WORK/config" "$@" \
  bash "$REPO/fleet/fleet" slots ssh-config "$WORK/consumer.key" /keys/slots https://fleet.example.dev/ 2>"$WORK/err"); }
block() { awk -v h="Host $1" '$0 == h {on = 1; print; next} /^Host / {on = 0} on' <<<"$cfg"; }

cfg=$(run)
check relay_host 'block fleet-slot-relay | grep -q "  User slots" && block fleet-slot-relay | grep -q "  HostName fleet.example.dev" && block fleet-slot-relay | grep -q "  IdentityFile /keys/slots"'
check ready_slot 'block fleet-slot-aaaaaaaaaaaaaaaa | grep -q "  Port 4401" && block fleet-slot-aaaaaaaaaaaaaaaa | grep -q "  ProxyJump fleet-slot-relay" && block fleet-slot-aaaaaaaaaaaaaaaa | grep -q "  User ubuntu"'
check macos_slot_as_runner 'block fleet-slot-9999999999999999 | grep -q "  User runner" && block fleet-slot-9999999999999999 | grep -q "  Port 4407" && grep -qx "fleet-slot-9999999999999999 ssh-ed25519 AAAA9999" "$WORK/fleet_slots_known_hosts"'
check ending_slot_noted 'block fleet-slot-bbbbbbbbbbbbbbbb | grep -q "# ending" && block fleet-slot-bbbbbbbbbbbbbbbb | grep -q "  Port 4402"'
check unreachable_left_out '! grep -qE "fleet-slot-(cccc|dddd)" <<<"$cfg" && ! grep -qE "fleet-slot-(cccc|dddd)" "$WORK/fleet_slots_known_hosts"'
check malformed_left_out '! grep -qE "eeee|ffff|1111|evil" <<<"$cfg" && ! grep -qE "eeee|ffff|1111|evil" "$WORK/fleet_slots_known_hosts"'
check pinned_keys 'grep -qx "fleet-slot-aaaaaaaaaaaaaaaa $HK" "$WORK/fleet_slots_known_hosts" && grep -qx "fleet.example.dev ssh-ed25519 AAAArelay" "$WORK/fleet_slots_known_hosts"'
check strict 'test "$(grep -c "StrictHostKeyChecking yes" <<<"$cfg")" = 4'
check key_off_the_command_line '! grep -q "$CKEY" "$WORK/args" && grep -qx "header = \"Authorization: Bearer $CKEY\"" "$WORK/config" && grep -q "https://fleet.example.dev/api/slots" "$WORK/args"'
cp "$WORK/fleet_slots_known_hosts" "$WORK/before"
STUB_CURL_RC=22 run >/dev/null; rc=$?
check unreachable_fails 'test $rc != 0 && cmp -s "$WORK/before" "$WORK/fleet_slots_known_hosts"'
printf 'not a key\n' >"$WORK/consumer.key"
run >/dev/null; rc=$?
check bad_key_refused 'test $rc != 0 && grep -q "doesn.t hold a consumer key" "$WORK/err"'

echo ""
echo "$PASS passed, $FAIL failed"
[[ $FAIL == 0 ]]
