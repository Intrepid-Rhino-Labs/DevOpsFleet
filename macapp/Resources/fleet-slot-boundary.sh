#!/bin/sh
# fleet-slot-boundary.sh: the Mac-side wall that keeps Fleet's slot VMs off the Mac's networks.
#
# A slot VM's holder is root in it, so the VM's own firewall stops nothing they don't want stopped.
# Every packet a slot VM sends leaves the Mac from Lima's hostagent: Lima 2.2.1 always gives a vz VM
# a user-mode network (gvisor) that the hostagent runs, and its gateway leads to the Mac's
# loopback. So the wall is a pf rule on the hostagent's sockets: slot VMs run from a copy of Lima
# whose limactl is setgid to the group below, which grants nothing, and pf refuses every connection
# a process of that group opens to the private, link-local, CGNAT and other special ranges and the
# networks the Mac is on. Names resolve through the Mac's mDNSResponder, which isn't in the group,
# so the rule needs no DNS hole.
#
# What it doesn't do: macOS skips lo0 in pf (`pfctl -s Interfaces -vv` shows `lo0 (skip)`), and the
# Mac's traffic to its own addresses goes over lo0 too, so pf never evaluates a connection the
# hostagent makes to the loopback or to the Mac's own addresses. A slot VM reaches the Mac's own
# services, proven on a Mac on 2026-11-28; the rules below that name lo0, `self` and loopback ranges
# stay inert until something else carries that traffic.
#
# Fleet.app runs `install` once with the owner's admin password. It installs a launchd daemon that
# runs `apply` at boot and every minute, which loads the rule again (the Mac's own addresses change)
# and keeps pf enabled.
#
#   fleet-slot-boundary.sh rules <group> [cidr...]           print the pf rules, walling the cidrs too
#   fleet-slot-boundary.sh connected                         the networks the Mac is on
#   fleet-slot-boundary.sh install <lima folder> <version> <fleet-agent>
#                                                            as root: install the wall
#   fleet-slot-boundary.sh apply                             as root: load the rules, enable pf
#   fleet-slot-boundary.sh uninstall                         as root: take it all away
set -eu

GROUP=_fleetslot
DIR="/Library/Application Support/Fleet/slot-boundary"
LABEL=dev.intrepidrhino.fleet-slot-boundary
PLIST="/Library/LaunchDaemons/$LABEL.plist"
ANCHOR=com.apple/fleet-slot-boundary
# Not globally reachable, as IANA's special-purpose registries list them.
PRIVATE="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24
192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4
240.0.0.0/4 ::/128 ::1/128 ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001:db8::/32
fc00::/7 fe80::/10 ff00::/8"

die() {
  echo "fleet-slot-boundary: $*" >&2
  exit 1
}

root() { [ "$(id -u)" = 0 ] || die "run as root"; }

# The networks the Mac's interfaces are on, as CIDRs, so a LAN on public addresses is walled too.
connected() {
  ifconfig -a | awk '
    $1 == "inet" {
      for (i = 3; i < NF; i++) if ($i == "netmask") m = $(i + 1)
      sub(/^0x/, "", m); n = 0
      for (i = 1; i <= length(m); i++) { d = index("0123456789abcdef", substr(m, i, 1)) - 1; while (d > 0) { n += d % 2; d = int(d / 2) } }
      print $2 "/" n
    }
    $1 == "inet6" {
      a = $2; sub(/%.*/, "", a)
      for (i = 3; i < NF; i++) if ($i == "prefixlen") print a "/" $(i + 1)
    }'
}

# Off the loopback the group may send nothing to those networks, so a connection made while the
# wall was down dies with it back up. The lo0 rule and `self` would keep it from the Mac itself, but
# pf skips lo0, so they never match (see the top of this file).
rules() {
  group=$1
  shift
  echo "table <fleet-slot-private> const {" $PRIVATE "}"
  echo "table <fleet-slot-local> const {" "$@" "}"
  echo "block return out quick on ! lo0 proto tcp from any to { <fleet-slot-private> <fleet-slot-local> self } group $group flags any"
  echo "block return out quick on lo0 proto tcp from any to any group $group flags S/SA"
  echo "block return out quick proto udp from any to { <fleet-slot-private> <fleet-slot-local> self } group $group"
}

apply() {
  root
  # shellcheck disable=SC2046
  rules "$GROUP" $(connected) | pfctl -q -a "$ANCHOR" -f -
  pfctl -s info 2>/dev/null | grep -q '^Status: Enabled' || pfctl -q -E
}

install_() {
  root
  src=$1 want=$2 agent=$3
  [ -x "$src/bin/limactl" ] || die "no Lima in $src"
  [ -x "$agent" ] || die "no fleet-agent at $agent"
  # Lima refuses to run as root, so its version is read as the account that owns it, which works
  # under sudo and under Fleet.app's administrator prompt alike.
  owner=$(stat -f %Su "$src/bin/limactl")
  [ "$owner" != root ] || die "Lima in $src is owned by root; install from the owner's own Lima"
  got=$(sudo -u "$owner" "$src/bin/limactl" --version 2>/dev/null | awk '{print $NF}')
  [ "$got" = "$want" ] || die "Lima in $src is $got, not $want"
  dscl . -read "/Groups/$GROUP" >/dev/null 2>&1 || dseditgroup -o create -r "Fleet slot VMs" "$GROUP"
  new="$DIR.new"
  rm -rf "$new"
  mkdir -p "$new"
  ditto "$src" "$new/lima"
  cp "$agent" "$new/probe" # its probe command tries a port as the group; macOS won't run a copied nc
  cp "$0" "$new/fleet-slot-boundary.sh"
  chown -R root:wheel "$new"
  chmod -R go-w "$new"
  chgrp "$GROUP" "$new/lima/bin/limactl" "$new/probe"
  chmod 2755 "$new/lima/bin/limactl" "$new/probe"
  rm -rf "$DIR.old"
  if [ -d "$DIR" ]; then mv "$DIR" "$DIR.old"; fi
  mv "$new" "$DIR"
  rm -rf "$DIR.old"
  cat >"$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>/bin/sh</string><string>$DIR/fleet-slot-boundary.sh</string><string>apply</string></array>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>60</integer>
</dict>
</plist>
PLIST
  chown root:wheel "$PLIST"
  chmod 644 "$PLIST"
  launchctl bootout "system/$LABEL" 2>/dev/null || true
  launchctl bootstrap system "$PLIST"
  apply
}

uninstall() {
  root
  launchctl bootout "system/$LABEL" 2>/dev/null || true
  rm -f "$PLIST"
  pfctl -q -a "$ANCHOR" -F all 2>/dev/null || true
  rm -rf "$DIR"
  if dscl . -read "/Groups/$GROUP" >/dev/null 2>&1; then dseditgroup -o delete "$GROUP"; fi
}

case "${1:-}" in
rules) [ $# -ge 2 ] || die "usage: rules <group> [cidr...]"; shift; rules "$@" ;;
connected) connected ;;
install) [ $# = 4 ] || die "usage: install <lima folder> <version> <fleet-agent>"; install_ "$2" "$3" "$4" ;;
apply) apply ;;
uninstall) uninstall ;;
*) die "usage: rules <group> [cidr...] | connected | install <lima folder> <version> <fleet-agent> | apply | uninstall" ;;
esac
