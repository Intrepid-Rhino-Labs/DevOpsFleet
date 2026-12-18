#!/bin/bash
# fleet compute ssh-config, with ssh stubbed to answer as the relay's admin login does (compute-hosts).
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"
touch "$WORK/admin-key"
cat >"$WORK/bin/ssh" <<'STUB'
#!/bin/bash
[[ "${STUB_SSH_RC:-0}" != 0 ]] && exit "$STUB_SSH_RC"
printf '%s\n' "$*" >>"$STUB_LOG"
printf '%s\n' "$STUB_OUT"
STUB
chmod +x "$WORK/bin/ssh"
OUT='{"relay":"fleet.example.dev","relay_user":"agents","relay_port":22,"api_port":7700,"host_key":"ssh-ed25519 AAAArelay","hosts":[{"id":"lender","vmssh_port":3223,"vm_host_key":"ssh-ed25519 AAAAvm1"},{"id":"fresh","vmssh_port":3224,"vm_host_key":""},{"id":"../bad","vmssh_port":3225}]}'

PASS=0 FAIL=0
check() { if eval "$2"; then PASS=$((PASS + 1)); echo "ok   $1"; else FAIL=$((FAIL + 1)); echo "FAIL $1"; fi; }
run() { (cd "$WORK" && PATH="$WORK/bin:$PATH" FLEET_DIR="$WORK/cfg" FLEET_KEY="$WORK/admin-key" STUB_LOG="$WORK/ssh.log" STUB_OUT="${STUB_OUT:-$OUT}" env "$@" \
  bash "$REPO/fleet/fleet" compute ssh-config fleet.example.dev /keys/agents 10.0.0.5:7700 2>"$WORK/err"); }

cfg=$(run)
check relay_host 'grep -q "^Host fleet-relay$" <<<"$cfg" && grep -q "  User agents" <<<"$cfg" && grep -q "  HostName fleet.example.dev" <<<"$cfg"'
check vm_host 'grep -A9 "^Host fleet-lender$" <<<"$cfg" | grep -q "  Port 3223" && grep -A9 "^Host fleet-lender$" <<<"$cfg" | grep -q "  ProxyJump fleet-relay"'
check pinned_keys 'grep -qx "fleet-lender ssh-ed25519 AAAAvm1" "$WORK/fleet_known_hosts" && grep -qx "fleet.example.dev ssh-ed25519 AAAArelay" "$WORK/fleet_known_hosts"'
check strict 'test "$(grep -c "StrictHostKeyChecking yes" <<<"$cfg")" = 3'
check vm_without_key_noted 'grep -A10 "^Host fresh\|^Host fleet-fresh$" <<<"$cfg" | grep -q "no VM host key" && ! grep -q "fleet-fresh" "$WORK/fleet_known_hosts"'
check asks_the_admin_login 'grep -q -- "-p 22 admin@fleet.example.dev compute-hosts" "$WORK/ssh.log" && grep -q -- "-i $WORK/admin-key" "$WORK/ssh.log"'
check bad_id_skipped '! grep -q "bad" <<<"$cfg"'
check api_forward_hint 'grep -q "R localhost:7700:10.0.0.5:7700 fleet-relay" <<<"$cfg"'
cp "$WORK/fleet_known_hosts" "$WORK/before"
STUB_SSH_RC=255 run >/dev/null; rc=$?
check unreachable_fails 'test $rc != 0 && cmp -s "$WORK/before" "$WORK/fleet_known_hosts"'
STUB_OUT='{"relay":"fleet.example.dev","relay_user":"root","relay_port":22,"api_port":7700,"host_key":"ssh-ed25519 AAAA","hosts":[]}' run >/dev/null; rc=$?
check malformed_refused 'test $rc != 0 && cmp -s "$WORK/before" "$WORK/fleet_known_hosts"'
cfg=$(STUB_OUT="${OUT/\"relay_port\":22/\"relay_port\":2022}" run)
check other_port 'grep -A3 "^Host fleet-relay$" <<<"$cfg" | grep -q "  Port 2022" && grep -qx "\[fleet.example.dev\]:2022 ssh-ed25519 AAAArelay" "$WORK/fleet_known_hosts"'

run FLEET_KEY=/no/such/key >/dev/null; rc=$?
check no_key_said_once 'test $rc != 0 && grep -q "no key at /no/such/key" "$WORK/err" && ! grep -q "Traceback\|couldn.t read" "$WORK/err"'

echo ""
echo "$PASS passed, $FAIL failed"
[[ $FAIL == 0 ]]
