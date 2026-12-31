# DevOpsFleet

Remote access to your own machines, through a relay you host yourself. Add your Macs to a fleet, then reach
any of them from the `fleet` command line or from a browser: a terminal, or a screen share.

**Status: pre-release.** The code is being prepared for an open-source release under the name DevOpsFleet.

## Parts

- **`fleet-agent`** (`agent/`, Go): runs on each Mac. It enrolls with the relay, keeps a reverse tunnel
  to it, reports the machine's status, and can lend spare capacity as compute slots under rules the owner
  sets (`fleet-agent run | enroll | check | state | compute pause|resume | leave`).
- **Fleet.app** (`macapp/`, Swift): the Mac menu-bar app around the agent: join a fleet, offer slots, pause,
  and update itself from the menu or the dashboard. A Mac its owner or an admin sets to install new releases automatically (in its
  details on the dashboard) is asked by the relay for each release, once no offload job runs there; it still installs
  only a newer build, signed and notarized as its own.
- **`fleet`** (`fleet/`): the command line. `fleet sync HOST` lists the Macs you may use through the relay's
  `admin` login, then `fleet screen|terminal [machine]` reaches them through it. Its key goes on your page
  of the dashboard.
- **offload** (`offload/`, Python): runs heavy commands on another of your Macs. A leader Mac sends jobs to its
  followers over a key that can only run offload's entry script, and can share one of its loopback ports with a
  job. A follower can serve several leaders, one of them primary. Fleet links and unlinks leaders and
  followers from the dashboard, each Mac's plan approved first, and installs the copy of offload it bundles, with the Claude skill that tells sessions on the leader to work in
  parallel and send heavy commands to followers. A skill of your own named `offload` is left alone.
  When a Mac's Fleet is updated, the relay updates the offload on its links by itself: it starts the update and approves
  both plans, but only plans that change nothing except offload and its entry script, and add no skill. Anything more waits for a
  person, and it can be turned off for each leader on the dashboard. An offload Fleet didn't install, such as one from
  `offload/install` in a checkout, is never replaced unless someone asks for that.
  Claude on the leader reviews the plans: its owner picks which of the Claude accounts signed in there does, or none.
  Fleet finds those in `~/.claude` and in other settings folders (`CLAUDE_CONFIG_DIR`) with `claude` in their name, in
  the home folder or `~/.config`.
- **The relay** (`fleet-relay`: `agent/cmd/fleet-relay`, `agent/internal/relay`, Go): one binary for any
  Linux host. It takes the Macs' tunnels with its own SSH server, serves the dashboard (`web/ui`, Vue, built
  in), the web terminal and screen share, and signs people in with passkeys, GitHub, Google, email links or
  passwords, as owner, admin, contributor or member.

## Who may use a Mac

Whoever adds a Mac to the fleet, by typing the code it shows, owns it. Only they can use it until they let others in,
from the Mac's details on the dashboard: terminal, screen and offload, for everyone or per person. Someone's own
setting wins over everyone's, and taking a permission away ends what that person has open. Admins and the fleet's
owner need the Mac owner's permission too.

Fleet Terminal, a separate Mac app, can show its terminals here too, once its user allows that in the app. Only the
Mac's owner can open them, whatever they let others do. Its page isn't part of Fleet: a relay serves the copy its
operator puts in the data folder's `release/fterm/`, and the Mac only answers it with data.

Fleet Terminal can also bring a Mac here without Fleet.app, with an agent of its own (`fleet-agent enroll --mode
terminals`). Such a Mac shares those terminals with the person who added it and nothing else: no shell, screen, SSH,
slots or offload, for anyone. Everyone on the fleet still sees its name, its owner and how busy it is, as with any Mac.

Its owner can also limit when the Mac starts offload jobs, with separate limits for other people's jobs and for jobs
from their own Macs: only while they're away, during set hours, on AC power, below a share of its CPU or memory, or one
job at a time. A job that has started isn't stopped by them. Another person's link stays closed until both Macs run a
Fleet and an offload that follow these limits. They hold for people using offload as it is, and aren't a barrier: offload
gives full control of the Mac's user account.

A relay can also be for Fleet Terminal only (below). To see your Macs on such a relay in a Fleet dashboard, make a key on
its account page and paste it into the dashboard under Fleet Terminal. The dashboard then lists the Macs you own there,
for you alone, and links to them. Their terminals open at that relay and never pass through your fleet's. The key can
list those Macs and nothing else, and either side can end it.

| Role | Adds Macs | Updates and deletes anyone's Macs | Manages people |
|---|---|---|---|
| Member | no | no | no |
| Contributor | yes | no | no |
| Admin | yes | yes | invites people, and removes members and contributors |
| Owner | yes | yes | yes, roles and admins too |

Only a Mac's owner can give it to someone else. Admins can at most delete it, and then it has to join again from the
Mac itself. Someone who owns Macs can't be removed from the fleet until they give them away or the Macs are deleted.

Terminal and offload each give full control of that Mac's user account (offload can have [a user of its
own](offload/README.md#jobs-as-a-user-of-their-own)), so blocking only the screen keeps nobody
out. The relay enforces these rules: whoever has root on its host can get around them. Compute slots aren't per
person; each Mac's Fleet app controls them.

## Running a relay

On a Linux host with systemd, whose DNS name points at it, and ports 22 (or the one you choose), 80 and 443
open:

```
relay/build.sh 0.1.0                       # on your Mac: dist/relay/0.1.0/fleet-relay_0.1.0_linux_*.tar.gz
tar -xzf fleet-relay_0.1.0_linux_arm64.tar.gz && sudo fleet-relay_0.1.0_linux_arm64/install.sh --host fleet.example.com
```

The install prints a one-time code for `https://HOST/setup`, where you become the owner. `relay/install.sh`
lists its options (another SSH port, GitHub and Google sign-in, email). Macs join from the dashboard's Add a
Mac page once a Fleet.app release is published there with `release/release.sh`. Moving an older TunnelKit
relay in place: `docs/relay-move.md`.

### One for Fleet Terminal only

`install.sh --only-terminals --host terminals.example.com` sets up a relay on which people add Macs that run Fleet
Terminal, use those terminals in a browser, and share them with each other, Mac by Mac. It has no other part of Fleet.
In Fleet Terminal, choose Use in a Browser… and enter the relay's address.

Fleet Terminal's page comes from its makers' releases on GitHub. The relay takes it only with their signature, and looks
for a newer one every day. A relay for all of Fleet doesn't have the page at first: `sudo -u fleet-relay fleet-relay
fterm-page` gets it there, and keeps it up to date from then on. Whoever has root on the relay's host can see what
passes through it, these terminals included.

## Releasing Fleet.app

Each fleet's operator builds and signs its own Fleet.app: `release/release.sh` needs a Developer ID Application
certificate and notarization credentials of your own, and publishes the release on your relay
(`FLEET_RELAY_HOST`, `FLEET_RELAY_SSH`). A Mac only installs updates signed by the same Apple team as the copy it
already has, so builds from different teams never replace each other.

## Licence

Apache-2.0, in `LICENSE`. `NOTICE` names the software this project includes.
