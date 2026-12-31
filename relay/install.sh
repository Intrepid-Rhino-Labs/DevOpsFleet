#!/bin/sh
# Installs the Fleet relay from an unpacked release tarball onto a systemd Linux host, as root.
#
#   install.sh --host fleet.example.com [--ssh-port N] [--email you@example.com] [--listen ADDR]
#   install.sh --only-terminals --host terminals.example.com [the same options]
#   install.sh --from-tunnelkit
#   add to either: --admin-ssh-port N --admin-allow IP [--admin-allow IP ...]
#
#   --host       the relay's DNS name, already pointing at this host (Let's Encrypt checks it)
#   --ssh-port   where Macs tunnel to: 22 when nothing else listens there, else 2022
#   --email      for Let's Encrypt's expiry notices (optional)
#   --listen     plain HTTP on this address instead of HTTPS on :443, for a relay behind a TLS proxy on
#                this host that serves https://HOST and sets X-Forwarded-For
#   --only-terminals  a relay for Fleet Terminal (a Mac app) and nothing else: people add Macs, use their
#                terminals in a browser, and share them. No shells, screens, offload or updates of Fleet.
#                Fleet Terminal's page comes from its makers' releases on GitHub, signed, and the relay looks
#                there for a newer one every day.
#   --from-tunnelkit  replace the TunnelKit relay on this host (Caddy, oauth2-proxy, sshd's logins,
#                fleet-api, fleet-helper, websockify) in place: its state, host key, GitHub app and
#                allowlist come over, so no Mac joins again. Move the host's own sshd off port 22 first,
#                and check you can log in there. The old units are stopped and disabled, never removed,
#                and their files are only read: if the relay doesn't start, they are started again.
#   --admin-ssh-port  this host's own SSH (where you log in to run this), to be reached only from allowed
#                addresses: those given here, always, and those admins allow in the web app, with a passkey,
#                for a time or always. The relay never touches the firewall: a root unit
#                (fleet-relay-firewall) applies the lists to its own nftables table. Needs nft.
#   --admin-allow  an address always allowed to reach it, such as where you run this from. At least one,
#                so no one is shut out. Given again later, these replace the earlier ones.
#
# GitHub sign-in, optional: FLEET_GITHUB_CLIENT_ID and FLEET_GITHUB_CLIENT_SECRET in the environment (an
# OAuth app whose callback is https://HOST/auth/github/callback). The secret never goes on a command line.
# Google sign-in, optional: FLEET_GOOGLE_CLIENT_ID and FLEET_GOOGLE_CLIENT_SECRET (a web OAuth client whose
# redirect URI is https://HOST/auth/google/callback).
# Sign-in links by email, optional: FLEET_SMTP_HOST, FLEET_SMTP_FROM (a bare address), and as the server
# needs them FLEET_SMTP_PORT (587 unless set; 465 for TLS from the start), FLEET_SMTP_USER and
# FLEET_SMTP_PASSWORD. The relay sends only over TLS.
#
# Safe to run again: it replaces the binary and the unit and keeps the relay's state and settings.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
data=/var/lib/fleet-relay
host="" ssh_port="" email="" listen="" from_tunnelkit="" admin_port="" admin_allow="" only=""
while [ $# -gt 0 ]; do
  case "$1" in
    --host) host="$2"; shift 2 ;;
    --ssh-port) ssh_port="$2"; shift 2 ;;
    --email) email="$2"; shift 2 ;;
    --listen) listen="$2"; shift 2 ;;
    --only-terminals) only=terminals; shift ;;
    --from-tunnelkit) from_tunnelkit=1; shift ;;
    --admin-ssh-port) admin_port="$2"; shift 2 ;;
    --admin-allow) admin_allow="$admin_allow $2"; shift 2 ;;
    *) echo "install.sh: unknown option $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "install.sh: run it as root" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "install.sh: this host has no systemd" >&2; exit 1; }

# json_str <text>: a JSON string, for the few plain values relay.json holds.
json_str() { printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')"; }

# The TunnelKit units the relay replaces.
old_units="caddy oauth2-proxy fleet-api fleet-helper"
websockify_units() { systemctl list-units --all --plain --no-legend 'websockify@*' 2>/dev/null | awk '{print $1}'; }

# rollback: put the TunnelKit relay back as it was, after a move that didn't start.
rollback() {
  echo "install.sh: putting the TunnelKit relay back" >&2
  systemctl disable --now fleet-relay.service >/dev/null 2>&1 || true
  for u in $old_units $(cat "$data/.tunnelkit-websockify" 2>/dev/null); do
    systemctl enable --now "$u" >/dev/null 2>&1 || echo "install.sh: couldn't start $u again" >&2
  done
  # The import is set aside, so the move can be tried again once its cause is fixed.
  aside="$data.failed-$(date +%Y%m%d-%H%M%S)"
  mv "$data" "$aside" && echo "install.sh: the imported relay is kept in $aside" >&2
}

# relay_failed: the relay isn't running; show its own last log lines and stop.
relay_failed() {
  echo "the relay isn't running. Its last log lines (journalctl -u fleet-relay for more):" >&2
  journalctl -u fleet-relay.service -n 12 --no-pager -o cat >&2 || true
  [ -z "$from_tunnelkit" ] || rollback
  exit 1
}

# A move checks everything it can before it changes anything.
if [ -n "$from_tunnelkit" ]; then
  [ -z "$host$ssh_port$email$listen$only" ] || { echo "install.sh: --from-tunnelkit takes its settings from the old relay" >&2; exit 2; }
  [ ! -e "$data/relay.json" ] || { echo "install.sh: $data already has a relay; the move is done" >&2; exit 1; }
  if ss -ltnH 'sport = :22' 2>/dev/null | grep -q .; then # sshd, or systemd's ssh.socket on newer Ubuntu
    echo "install.sh: something (the host's sshd?) still listens on 22, which the relay takes for its Macs." >&2
    echo "  Move it first (Port 2200 in /etc/ssh/sshd_config, then restart ssh), and check you can log in there." >&2
    exit 1
  fi
fi

id fleet-relay >/dev/null 2>&1 || useradd --system --home-dir "$data" --no-create-home --shell /usr/sbin/nologin fleet-relay
install -d -o fleet-relay -g fleet-relay -m 0700 "$data"
install -m 0755 "$here/fleet-relay" /usr/local/bin/fleet-relay

if [ -n "$from_tunnelkit" ]; then
  if ! { /usr/local/bin/fleet-relay -data "$data" import-tunnelkit && chown -R fleet-relay:fleet-relay "$data" &&
    runuser -u fleet-relay -- /usr/local/bin/fleet-relay -data "$data" check; }; then
    # Nothing was stopped; the import is set aside so the move can be tried again.
    aside="$data.failed-$(date +%Y%m%d-%H%M%S)"
    mv "$data" "$aside" && echo "install.sh: the move stopped before changing anything; the import is kept in $aside" >&2
    exit 1
  fi
  websockify_units >"$data/.tunnelkit-websockify"
  chown fleet-relay:fleet-relay "$data/.tunnelkit-websockify"
  chmod 600 "$data/.tunnelkit-websockify"
  for u in $old_units $(cat "$data/.tunnelkit-websockify"); do
    systemctl disable --now "$u" >/dev/null 2>&1 || true
  done
fi

if [ -n "$only" ] && [ -s "$data/relay.json" ] && ! grep -q '"only": *"terminals"' "$data/relay.json"; then
  echo "install.sh: this host already has a relay for all of Fleet; one for Fleet Terminal only needs a host of its own" >&2
  exit 1
fi
if [ ! -s "$data/relay.json" ]; then
  [ -n "$host" ] || { echo "install.sh: --host is needed the first time" >&2; exit 2; }
  case "$host" in *[!a-z0-9.-]* | .* | *. | *..*) echo "install.sh: --host must be a DNS name like fleet.example.com" >&2; exit 2 ;; esac
  if [ -z "$ssh_port" ]; then
    if ss -ltnH 'sport = :22' 2>/dev/null | grep -q .; then ssh_port=2022; else ssh_port=22; fi
  fi
  case "$ssh_port" in '' | *[!0-9]*) echo "install.sh: --ssh-port must be a number" >&2; exit 2 ;; esac
  https=true
  [ -z "$listen" ] || https=false
  umask 077
  {
    printf '{\n "host": %s,\n "ssh_addr": %s,\n "https": %s' "$(json_str "$host")" "$(json_str ":$ssh_port")" "$https"
    [ -z "$only" ] || printf ',\n "only": %s' "$(json_str "$only")"
    [ -z "$listen" ] || printf ',\n "listen": %s,\n "behind_tls": true' "$(json_str "$listen")"
    [ -z "$email" ] || printf ',\n "acme_email": %s' "$(json_str "$email")"
    if [ -n "${FLEET_GITHUB_CLIENT_ID:-}" ] && [ -n "${FLEET_GITHUB_CLIENT_SECRET:-}" ]; then
      printf ',\n "github_client_id": %s,\n "github_client_secret": %s' \
        "$(json_str "$FLEET_GITHUB_CLIENT_ID")" "$(json_str "$FLEET_GITHUB_CLIENT_SECRET")"
    fi
    if [ -n "${FLEET_GOOGLE_CLIENT_ID:-}" ] && [ -n "${FLEET_GOOGLE_CLIENT_SECRET:-}" ]; then
      printf ',\n "google_client_id": %s,\n "google_client_secret": %s' \
        "$(json_str "$FLEET_GOOGLE_CLIENT_ID")" "$(json_str "$FLEET_GOOGLE_CLIENT_SECRET")"
    fi
    if [ -n "${FLEET_SMTP_HOST:-}" ]; then
      [ -n "${FLEET_SMTP_FROM:-}" ] || { echo "install.sh: FLEET_SMTP_HOST needs FLEET_SMTP_FROM" >&2; exit 2; }
      case "${FLEET_SMTP_PORT:-587}" in '' | *[!0-9]*) echo "install.sh: FLEET_SMTP_PORT must be a number" >&2; exit 2 ;; esac
      printf ',\n "smtp_host": %s,\n "smtp_port": %s,\n "smtp_from": %s' \
        "$(json_str "$FLEET_SMTP_HOST")" "${FLEET_SMTP_PORT:-587}" "$(json_str "$FLEET_SMTP_FROM")"
      [ -z "${FLEET_SMTP_USER:-}" ] || printf ',\n "smtp_user": %s,\n "smtp_password": %s' \
        "$(json_str "$FLEET_SMTP_USER")" "$(json_str "${FLEET_SMTP_PASSWORD:-}")"
    fi
    printf '\n}\n'
  } > "$data/relay.json"
  umask 022
  chown fleet-relay:fleet-relay "$data/relay.json"
elif [ -n "$host$ssh_port$email$listen" ]; then
  echo "install.sh: keeping the settings in $data/relay.json; edit it to change them" >&2
fi

# Who may reach this host's own SSH (see --admin-ssh-port). Before the relay starts, so it reads the port.
fw=/etc/fleet-relay/firewall.json
if [ -n "$admin_port$admin_allow" ]; then
  case "$admin_port" in '' | *[!0-9]*) echo "install.sh: --admin-allow needs --admin-ssh-port N" >&2; exit 2 ;; esac
  [ -n "$admin_allow" ] || { echo "install.sh: --admin-ssh-port needs at least one --admin-allow, so no one is shut out" >&2; exit 2; }
  command -v nft >/dev/null || { echo "install.sh: --admin-ssh-port needs nft (apt install nftables)" >&2; exit 1; }
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)" entries="" sep=""
  for ip in $admin_allow; do
    case "$ip" in *[!0-9a-fA-F.:]* | '') echo "install.sh: --admin-allow $ip: an IP address, without a /range" >&2; exit 2 ;; esac
    entries="$entries$sep{\"ip\": \"$ip\", \"label\": \"set at install\", \"by\": \"install\", \"at\": \"$now\"}"
    sep=", "
  done
  install -d -m 0755 /etc/fleet-relay
  printf '{"port": %s, "entries": [%s]}\n' "$admin_port" "$entries" > "$fw.new"
  chmod 0644 "$fw.new"
  mv "$fw.new" "$fw"
fi
if [ -s "$fw" ]; then
  # The same check the unit runs, here first: a bad address or an empty list stops the install.
  /usr/local/bin/fleet-relay -data "$data" firewall show >/dev/null \
    || { echo "install.sh: $fw: see above; nothing applied" >&2; exit 1; }
fi
install -m 0644 "$here/systemd/fleet-relay.service" /etc/systemd/system/fleet-relay.service
if [ -s "$fw" ]; then
  install -m 0644 "$here/systemd/fleet-relay-firewall.service" /etc/systemd/system/fleet-relay-firewall.service
  install -m 0644 "$here/systemd/fleet-relay-firewall.path" /etc/systemd/system/fleet-relay-firewall.path
fi
systemctl daemon-reload
systemctl enable fleet-relay.service >/dev/null
systemctl restart fleet-relay.service
# It fails at start, if at all: systemd then restarts it every 5 s. Ten seconds of the same process,
# active, means it started.
pid="" i=0
while [ "$i" -lt 10 ]; do
  sleep 1
  systemctl is-active --quiet fleet-relay.service || relay_failed
  now="$(systemctl show -p MainPID --value fleet-relay.service)"
  [ -z "$pid" ] || [ "$now" = "$pid" ] || relay_failed
  pid="$now" i=$((i + 1))
done

if [ -s "$fw" ]; then
  systemctl enable fleet-relay-firewall.service fleet-relay-firewall.path >/dev/null
  systemctl restart fleet-relay-firewall.path
  systemctl start fleet-relay-firewall.service || { echo "install.sh: fleet-relay-firewall didn't apply; see journalctl -u fleet-relay-firewall" >&2; exit 1; }
  echo "This host's SSH (port $(sed -n 's/.*"port": *\([0-9]*\).*/\1/p' "$fw")) is open only to allowed addresses: nft list table inet fleet_admin"
fi
h="$(sed -n 's/^ *"host": *"\(.*\)",*$/\1/p' "$data/relay.json")"
p="$(sed -n 's/^ *"ssh_addr": *":\([0-9]*\)",*$/\1/p' "$data/relay.json")"
echo "The Fleet relay is running: https://$h/ (Macs tunnel to SSH port $p; open it and 80, 443 in the firewall)."
if grep -q '"only": *"terminals"' "$data/relay.json" && [ ! -e "$data/release/fterm/index.html" ]; then
  # Not a reason to stop: the relay runs, and only the page of the terminals is missing.
  runuser -u fleet-relay -- /usr/local/bin/fleet-relay -data "$data" fterm-page ||
    echo "Without that page no terminal opens. Try again later: sudo -u fleet-relay fleet-relay fterm-page" >&2
fi
if [ -n "$from_tunnelkit" ]; then
  echo "It replaced the TunnelKit relay, whose units are stopped and disabled. To go back:"
  echo "  systemctl disable --now fleet-relay; systemctl enable --now $old_units $(tr '\n' ' ' <"$data/.tunnelkit-websockify")"
fi
if ! grep -q '"role": *"owner"' "$data/people.json" 2>/dev/null; then
  code="$(runuser -u fleet-relay -- /usr/local/bin/fleet-relay -data "$data" setup-code)"
  echo
  echo "Set it up at https://$h/setup with this one-time code (valid 24 hours):"
  echo
  echo "  $code"
  echo
  echo "Lost it? Run: sudo -u fleet-relay fleet-relay setup-code"
fi
