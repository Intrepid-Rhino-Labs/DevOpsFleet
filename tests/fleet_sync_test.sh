#!/bin/bash
# fleet sync rebuilds the hosts list from the relay's admin login (ssh stubbed) and keeps the old one;
# terminal and screen hop through admin@relay with the relay's pinned host key.
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/cfg"
cat >"$WORK/bin/ssh" <<'STUB'
#!/bin/bash
echo "$*" >>"$STUB_LOG"
[[ "${STUB_SSH_RC:-0}" != 0 ]] && exit "$STUB_SSH_RC"
printf '%s\n' "$STUB_REPLY"
STUB
chmod +x "$WORK/bin/ssh"
printf '#!/bin/bash\nexit 0\n' >"$WORK/bin/open"
chmod +x "$WORK/bin/open"
touch "$WORK/key"
printf '# old\nmbp    203.0.113.10   ada   2222      5901\n' >"$WORK/cfg/hosts"

PASS=0 FAIL=0
check() { if eval "$2"; then PASS=$((PASS + 1)); echo "ok   $1"; else FAIL=$((FAIL + 1)); echo "FAIL $1"; fi; }
fleet() { PATH="$WORK/bin:$PATH" FLEET_DIR="$WORK/cfg" FLEET_KEY="$WORK/key" STUB_LOG="$WORK/log" bash "$REPO/fleet/fleet" "$@" >"$WORK/out" 2>&1; }
reply() { printf '{"relay":"fleet.example.com","relay_port":2022,"host_key":"ssh-ed25519 AAAA","machines":[%s]}' "$1"; }
two='{"id":"mbp","mac_user":"ada","ssh_port":2222,"vnc_port":5901},{"id":"studio","mac_user":"studio","ssh_port":2223,"vnc_port":5902}'

# An old list (from before the relay's own logins) is refused with what to do.
: >"$WORK/log"
fleet terminal mbp; check old_list_says_sync 'grep -q "run fleet sync" "$WORK/out"'

STUB_REPLY="$(reply "$two")" fleet sync fleet.example.com:2022
check writes_every_machine 'grep -q "^studio *fleet.example.com *2022 *studio *2223 *5902$" "$WORK/cfg/hosts" && grep -q "^mbp " "$WORK/cfg/hosts"'
check keeps_previous 'grep -q "^# old" "$WORK/cfg/hosts.bak"'
check sync_asks_admin_login 'grep -q -- "-p 2022 admin@fleet.example.com machines$" "$WORK/log"'
check first_sync_pins_the_key 'grep -q "StrictHostKeyChecking=accept-new" "$WORK/log" && grep -q "UserKnownHostsFile=$WORK/cfg/known_hosts" "$WORK/log"'
check link_helper_accepts_new_machine 'printf "#!/bin/bash\necho \"\$*\" > $WORK/called\n" > "$WORK/bin/fleetstub"; chmod +x "$WORK/bin/fleetstub"; FLEET_DIR="$WORK/cfg" FLEET_BIN="$WORK/bin/fleetstub" bash "$REPO/fleet/fleet-link" fleet://screen/studio && grep -q "screen studio" "$WORK/called"'

: >"$WORK/log"
STUB_REPLY="" fleet terminal studio
check terminal_hops_through_admin 'grep -q "ProxyCommand=ssh -i $WORK/key -o IdentitiesOnly=yes -o UserKnownHostsFile=$WORK/cfg/known_hosts -o StrictHostKeyChecking=yes -p 2022 -W %h:%p admin@fleet.example.com" "$WORK/log" && grep -q -- "-p 2223 studio@localhost" "$WORK/log"'
check host_key_kept_by_name 'grep -q -- "-o HostKeyAlias=fleet-studio.fleet.example.com .*-p 2223 studio@localhost" "$WORK/log" && ! grep -q "ProxyCommand=[^@]*HostKeyAlias" "$WORK/log"'
: >"$WORK/log"
STUB_REPLY="" fleet screen mbp
check screen_forwards_and_waits 'grep -q -- "StrictHostKeyChecking=yes -f -o ExitOnForwardFailure=yes -p 2022 -L 127.0.0.1:5901:localhost:5901 admin@fleet.example.com wait 20" "$WORK/log"'

cp "$WORK/cfg/hosts" "$WORK/before"
STUB_REPLY="$(reply "")" fleet sync; check empty_list_keeps_list 'cmp -s "$WORK/before" "$WORK/cfg/hosts"'
STUB_REPLY="$(reply '{"id":"bad id; rm","mac_user":"x","ssh_port":1,"vnc_port":2}')" fleet sync; check odd_entries_are_skipped 'cmp -s "$WORK/before" "$WORK/cfg/hosts"'
STUB_SSH_RC=255 STUB_REPLY="x" fleet sync; check unreachable_keeps_list 'cmp -s "$WORK/before" "$WORK/cfg/hosts"'
check later_syncs_use_the_listed_relay 'grep -q -- "-p 2022 admin@fleet.example.com machines$" "$WORK/log"'

echo ""
echo "$PASS passed, $FAIL failed"
[[ $FAIL == 0 ]]
