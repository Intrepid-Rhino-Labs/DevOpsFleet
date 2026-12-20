# DevOpsFleet

Remote access to your own machines, through a relay you host yourself. Add your Macs to a fleet, then reach
any of them from the `fleet` command line or from a browser: a terminal, or a screen share.

**Status: pre-release.** The code is being prepared for an open-source release under the name DevOpsFleet.

## Parts

- **`fleet-agent`** (`agent/`, Go): runs on each Mac. It enrolls with the relay, keeps a reverse tunnel
  to it, reports the machine's status, and can lend spare capacity as compute slots under rules the owner
  sets (`fleet-agent run | enroll | check | state | compute pause|resume | leave`).
- **Fleet.app** (`macapp/`, Swift): the Mac menu-bar app around the agent: join a fleet, offer slots, pause,
  and update itself from the menu or the dashboard. A Mac an admin sets to install new releases automatically (in its
  details on the dashboard) is asked by the relay for each release, once no offload job runs there; it still installs
  only a newer build, signed and notarized as its own.
- **`fleet`** (`fleet/`): the command line. `fleet sync HOST` lists the fleet's Macs through the relay's
  `admin` login, then `fleet screen|terminal [machine]` reaches them through it. Its key goes on your page
  of the dashboard.
- **offload** (`offload/`, Python): runs heavy commands on another of your Macs. A leader Mac sends jobs to its
  followers over a key that can only run offload's entry script, and can share one of its loopback ports with a
  job. A follower can serve several leaders, one of them primary. Fleet sets up and removes leader and follower
  pairs from the dashboard, each Mac's plan approved first, and installs the copy of offload it bundles, with the Claude skill that tells sessions on the leader to work in
  parallel and send heavy commands to followers. A skill of your own named `offload` is left alone.
  When a Mac's Fleet is updated, the relay updates its pairs' offload by itself: it starts the update and approves
  both plans, but only plans that change nothing except offload and its entry script, and add no skill. Anything more waits for a
  person, and a pair can turn this off on the dashboard. An offload Fleet didn't install, such as one from
  `offload/install` in a checkout, is never replaced unless someone asks for that.
- **The relay** (`fleet-relay`: `agent/cmd/fleet-relay`, `agent/internal/relay`, Go): one binary for any
  Linux host. It takes the Macs' tunnels with its own SSH server, serves the dashboard (`web/ui`, Vue, built
  in), the web terminal and screen share, and signs people in with passkeys, GitHub, Google, email links or
  passwords, as owner, admin or member.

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

## Releasing Fleet.app

Each fleet's operator builds and signs its own Fleet.app: `release/release.sh` needs a Developer ID Application
certificate and notarization credentials of your own, and publishes the release on your relay
(`FLEET_RELAY_HOST`, `FLEET_RELAY_SSH`). A Mac only installs updates signed by the same Apple team as the copy it
already has, so builds from different teams never replace each other.

## Licence

Apache-2.0, in `LICENSE`. `NOTICE` names the software this project includes.
