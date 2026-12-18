# Moving a TunnelKit relay to the Go relay

The Go relay (`fleet-relay`) replaces Caddy, oauth2-proxy, the restricted sshd logins, fleet-api, fleet-helper
and websockify on the same host. It takes over their state, the host's SSH host key and ports 22, 80 and 443, so
no Mac joins again: each one reconnects on its own within a minute.

The old relay's files are only read, and its units are stopped and disabled, never removed. Going back is
stopping one service and starting the old ones.

## Before the day

- A release tarball of `fleet-relay` for the host's architecture (`relay/build.sh`), copied to the host and
  unpacked, for example into `~/fleet-relay/`.
- The host's firewall allows TCP 2200 from where you log in. On EC2, the security group is the firewall.
- A way in that doesn't use port 22 or 2200 (EC2's Session Manager, or the provider's console), in case the
  sshd move goes wrong.
- A key for the `fleet` CLI: `~/.ssh/fleet-admin` (`ssh-keygen -t ed25519 -f ~/.ssh/fleet-admin`), or the old
  `tunnelkit-admin` key, whose `.pub` you add on the dashboard's people page after the move.

## The move

1. **Snapshot the disk** (on EC2: the instance's EBS volume), so the whole host can be put back.
2. **Move the host's own sshd to 2200**, and keep the current session open until a new login there works:

   ```
   echo 'Port 2200' | sudo tee /etc/ssh/sshd_config.d/10-fleet-relay.conf
   sudo systemctl daemon-reload
   sudo systemctl restart ssh.socket ssh.service
   ```

   Ubuntu 24.04 starts sshd from `ssh.socket`, which reads the port from sshd's config at `daemon-reload`. From
   another terminal, `ssh -p 2200 ubuntu@HOST` must work before going on. Port 22 is then closed until the
   relay takes it: Macs retry on their own.
3. **Install with the move:**

   ```
   sudo ~/fleet-relay/install.sh --from-tunnelkit
   ```

   It refuses, changing nothing, if anything still listens on 22 or a Go relay is already installed. It
   imports into `/var/lib/fleet-relay`:
   - `/var/lib/fleet`: machines, enrollments, vaults, layouts, slots, offload state and its audit logs.
   - sshd's ed25519 host key, which every Mac pins.
   - The published release (`/srv/fleet/www/release.json`, `join.sh`, `/srv/fleet/downloads`).
   - The GitHub app and its allowlist. The first login in `GITHUB_USER` becomes owner, the others admins.
     The app's callback stays `/oauth2/callback`.

   It then checks the import, stops and disables the old units, and starts the relay. If the relay doesn't
   start, it starts the old units again and sets the import aside as `/var/lib/fleet-relay.failed-…`. A retry
   then starts afresh.
4. **Close the Macs' old sessions.** Restarting sshd doesn't end the connections it already had, so each Mac
   still holds its tunnel to the old sshd and sees no reason to reconnect. List them:

   ```
   ps -eo pid=,args= | grep '^ *[0-9]* sshd: \(tunnel\|boxhost\|agents\|slots\|offload\) \[priv\]'
   ```

   and close each `[priv]` session by its PID (`sudo kill PID`), never your own `ubuntu` session. Each Mac
   reconnects, now to the relay, within seconds.
5. **Check:**
   - Every Mac shows online on the dashboard within a minute or two; `sudo ss -tn state established
     '( sport = :22 )'` lists one connection to the relay per Mac.
   - Sign in with GitHub; open a terminal and a screen.
   - Add your CLI key on the people page, then `fleet sync HOST`, `fleet terminal NAME` and `fleet screen NAME`.
   - An offload pair: `offload check` from the leader names its follower.

## Going back

The install prints the exact command. It looks like this:

```
sudo systemctl disable --now fleet-relay
sudo systemctl enable --now caddy oauth2-proxy fleet-api fleet-helper websockify@NAME.service …
```

The old relay picks up exactly where it stopped. Anything changed on the Go relay in between (a Mac approved, a
vault saved) stays only in `/var/lib/fleet-relay`. If the host itself is in doubt, restore the snapshot.

## Afterwards

Once the Go relay has run for a few days, remove the old relay: its units and their files, Caddy, oauth2-proxy,
websockify, `/srv/fleet` and `/etc/fleet`. Put sshd's port in the firewall's notes, and close 2200 to everyone
who doesn't administer the host. Releases go out with `release/release.sh`, using `FLEET_RELAY_HOST` and
`FLEET_RELAY_SSH=ubuntu@HOST:2200`.
