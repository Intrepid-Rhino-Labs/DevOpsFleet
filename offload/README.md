# offload

Runs heavy background commands on this Mac's followers, the fleet Macs linked to it on Fleet's dashboard, when this
Mac is busy or in a quiet period. A leader may have any number of followers, and a follower any number of leaders,
one of them primary. No Mac does both. Claude sessions use it through the skill in `skill/`. Projects aren't changed:
no files, remotes, refs or hooks are added.

```
offload check                  where a heavy job should run now: here, a follower's name or wait
offload check --there          only whether a follower would take the job now: its name or refused
offload run [--on NAME] --cwd DIR -- CMD   copy the repo, run the command there and bring the results back
offload run --forward PORT ...  the job can also reach this Mac's 127.0.0.1:PORT, at the same port there
offload agent --cwd DIR --prompt-file F   run Claude there on the copy; brings back a report and a patch
offload status|logs|fetch|cancel ID   finds the job's follower by its id ([--on NAME] if it can't)
offload quiet add|list|clear   this Mac's quiet periods
offload token --on NAME        set the Claude token this Mac's agents use there (asks for it; run it yourself)
offload sync-instructions      copy CLAUDE.md and other instruction files, to every follower or --on NAME
offload setup [--check]        install the pinned tools and say what else a follower needs, on every one or --on NAME
offload docker start|stop|status [--on NAME]  offload's own Colima there; a job with --needs docker starts it itself
offload release ID             say how to unblock what a job used, on the other Mac itself
```

## Install

```
offload/install
```

This installs the **committed** code from this checkout in `~/.local/share/fleet-offload`, and links the `offload`
command (`~/.local/bin`) and the Claude skill (`~/.claude/skills`) to it. Switching Fleet branches doesn't change
what's installed. Run it again after committing a change. Old versions are kept, so commands that are already running
aren't affected. It connects only through a link set up on Fleet's dashboard, which writes its key, `hosts` and
`known_hosts`. It never uses Fleet's admin key or relay login.

## Getting a follower ready

Link the Macs on Fleet's dashboard first. Then, on the leader:

```
offload setup
```

It installs the pinned tools on each follower (Node, Go, uv and Python, Java 21, XcodeGen, Lima, Colima, a Docker
client and Claude),
all inside `~/offload/tools`, and then reports what else each one has. A row is `ready`, `installed`, `missing`
(setup couldn't install it; the row says why) or `needs you`: something only a person at that Mac can do. Each
follower gets a last line, and setup exits 0 only when every follower is `ready`:

```
offload: setup NAME ready
offload: setup NAME needs-you xcode,claude-token
offload: setup NAME missing java-21.0.13.1
```

A follower that `needs you` still takes every job that doesn't ask for those things with `--needs`.

**What needs you.** Offload never asks for a password over the link's connection. For the steps that need one,
setup prints one command to run in a terminal on that Mac:

```
/usr/bin/python3 -I "$(ls -t ~/offload/bin/worker-*.py | head -1)" setup --here [--ios] [--ui] [--workhorse]
```

It shows each step before running it, runs only the ones that Mac still needs, and `sudo` asks for the password
there. Then it prints the same report.

| Row | What `needs you` means | What to do |
| --- | --- | --- |
| `xcode` | Xcode isn't installed, selected, licensed or first-launched | Install Xcode from the App Store, then `setup --here` |
| `ios` | Xcode's iOS platform isn't downloaded | `setup --here --ios` (a large download) |
| `ui` | On-screen tests would ask for a password, or nobody is logged in at the screen | `setup --here --ui`, and stay logged in there |
| `claude token` | `offload agent` can't sign in | See "Remote agents" below |
| `docker (colima)` | Docker Desktop is running, so Colima can't start | Quit Docker Desktop there |
| `disk` | Under 20 GB free, so jobs are refused | Free some space |
| `jq` | macOS is older than 15 | Update macOS |
| `workhorse` | Something `--workhorse` turned off is on again, or a Photos library is there | `setup --here --workhorse` (see below) |

The `ui` row checks what on-screen tests are believed to need. The first one on a Mac may still ask, on its screen,
to control the computer.

**A Mac that only does offload's work.** A follower that is nobody's own Mac shouldn't index files, wake to sync
or update itself between jobs. Add `--workhorse` to the command above, on that Mac, and it:

- turns off Spotlight indexing, Power Nap and standby
- stops macOS and App Store updates from downloading or installing themselves (it still checks for them, and
  security data still updates)
- turns off Siri

Then it prints the steps that are yours, because nothing can do them for you: in System Settings turn off every
app under iCloud, Apple Intelligence and AirPlay Receiver, sign out in Messages, and move the Photos library out of
`~/Pictures`. Only a Mac where `--workhorse` was run has a `workhorse` row. An update of macOS can turn some of
this back on; then the row says `needs you`. macOS makes an empty Photos library again by itself, and that one doesn't count.

What it doesn't do:

- **Stop Apple's background helpers** (Photos analysis, suggestions and the rest). macOS 27 accepts
  `launchctl disable` for them, won't stop most of them, and has forgotten every one after a restart. Taking away
  their work, with the steps above, is what quiets them.
- **Remove the apps that come with macOS.** They are on a sealed system volume.
- **Make an iOS simulator start any lighter.** That load is the simulator's own.

`setup --here --workhorse-undo` puts back what `--workhorse` changed on that Mac, and nothing that was already off.

**Versions.** `--needs xcode` takes any Xcode. Followers can have different ones, so `check` shows each follower's
Xcode and macOS versions when a job needs Xcode, and `--needs xcode-27` takes only that major version.

## Jobs as a user of their own

A link's key opens the follower owner's own account, so the leader can read and change everything in it. The owner can
have jobs run as another macOS user instead, one that owns nothing. It's off until they turn it on. On that Mac, in a
terminal:

```
/Applications/Fleet.app/Contents/MacOS/fleet-agent offload own-user on
/Applications/Fleet.app/Contents/MacOS/fleet-agent offload own-user off
/Applications/Fleet.app/Contents/MacOS/fleet-agent offload own-user status
```

Each step is shown before it runs, and `sudo` asks for an admin's password there. If a step fails, it stops. Run it
again to carry on. No new link is needed either way: leaders notice, and connect as the other user. Every leader needs
the Fleet this came with, or a later one. An older one can't connect while it's on. After turning it on, run
`offload setup` on the leader, because the new user starts without tools.

On does this:

- It makes the user `_fleetoffload`, which is hidden and has no password, in a group of its own. It isn't an admin, and
  it isn't in `staff`, which most home folders let in.
- It moves the links' keys out of the owner's `~/.ssh/authorized_keys` to `/Library/FleetOffload`, which is the owner's
  and which no job can change. A file in `/etc/ssh/sshd_config.d` has Remote Login take only those keys for
  `_fleetoffload`. If Remote Login is limited to some users, it's added to them.
- It keeps `_fleetoffload`'s home folder, with offload's tools, copies and jobs, in `/Library/FleetOffload/_fleetoffload`.
- It takes other users' access to the owner's home folder away, if they had any.
- Before it moves the keys, it logs in as `_fleetoffload` with a key of its own, and checks that the owner's home folder
  is closed to it. If either goes wrong, the links stay as they were.

Off stops everything `_fleetoffload` runs, jobs included, puts the keys back in the owner's account, and removes the
user, its home folder and the rest.

What changes for jobs while it's on:

| What | While it's on |
| --- | --- |
| `--needs ui` and `--needs ios` | Refused, by `check` and by `run`. Nobody is ever signed in at the screen as that user, and iOS simulators need that too. `setup --here` refuses `--ui`, `--ios` and `--workhorse` there |
| `--needs xcode` | Builds and tests that need no simulator. That user has no signing identities or login keychain |
| `--needs docker` | Offload's own Colima, as that user. `on` is refused while the one in the owner's account runs |
| `offload agent` | Works once a leader saves a token with `offload token --on`. The owner's `~/offload/claude-token` isn't copied. Jobs from any leader can read a token saved there |
| Instruction files | They go to that user's `~/.claude`. Files the primary leader synced before stay in the owner's `~/.claude`, and `~/offload` stays too, so delete what you don't want |
| Limits on the dashboard | They hold as before |

`offload check` says which followers have it on.

So far this has only been tested with stand-ins for the commands that change a Mac. It hasn't been turned on on a real
one, and Docker, Xcode and agents haven't been tried as that user.

What stays open:

- **It protects the owner from now on.** Whatever a leader did in the owner's account before, such as adding a key or
  something that starts at login, is still there. Turn it on before linking, or check that account first.
- **Files that every user of the Mac can read** can be read by jobs: `/Applications`, `/Users/Shared`, most of `/tmp`,
  Homebrew's folders, and other people's home folders if those are open. The owner's home folder is the only one closed.
  An external disk that ignores ownership is open to every user. Jobs can also leave files in `/tmp` and
  `/Users/Shared`, so don't open one there that you don't know.
- **The network.** Jobs reach the internet, the Mac's own network, and whatever listens on the Mac's 127.0.0.1. A
  database there that trusts every local connection trusts jobs too.
- **What `ps` shows.** Any user can see every program's command line, so a secret on one isn't hidden.
- **What a job leaves running.** It can outlive the job, or start again with `cron`, as `_fleetoffload`, until `off`.
- **Several leaders share the one user,** so they aren't protected from each other.
- **A flaw in macOS** that lets one user become another.

While it's on, never run a worker from `~/offload/bin` yourself, as the commands elsewhere on this page do: a leader
put it there. `offload setup` and `offload release` print the ones to use, with the worker inside Fleet.app.

Turn it off before you remove Fleet.app or leave the fleet, since the command is part of it.

## How it works

| File | What it does |
| --- | --- |
| `offload/local.py` | This Mac's load, quiet periods, and the `check` answer |
| `offload/snapshot.py` | Which files are copied. Refuses repos blocked in the config and leaves out likely secrets |
| `offload/instructions.py` | Finds the instruction files Claude Code would load, and their imports |
| `offload/transport.py`, `remote.py` | Strict SSH through the fleet relay. The worker's hash is checked on every call |
| `offload/jobs.py` | Starts, follows and fetches jobs |
| `worker.py` | The only code that runs on the other Mac: files, tools, instructions and jobs |
| `tools.json` | Pinned tools, with their publishers' SHA-256 hashes |

Everything uses `/usr/bin/python3` (3.9) and only its standard library. On the other Mac, everything is in `~/offload`,
except the primary leader's instruction files, synced to `~/.claude`.

**Several leaders.** A follower's first leader is its primary one, and any others are shared. Fleet writes the primary's
name in `~/offload/primary`, and every request says which leader it's from.

- The primary leader's instruction files go in the follower's `~/.claude`. Each shared leader's go in
  `~/offload/leaders/NAME/claude`, where its remote agents read them. They stay there after its link is removed.
- Each leader has its own workspaces, even for a repo at the same path.
- They share the follower's 2 job slots, its one Docker job and its one agent, first come first served.
- Only the leader that started a job can cancel it.
- "Make primary" on the dashboard changes who is primary, once you approve it. If the primary leader's link is removed,
  nobody takes its place until you choose.

This keeps leaders apart. It doesn't protect them from each other: any leader can run anything as the follower's user.

**Jobs.** Each job id runs at most once. A supervisor that outlives the connection starts a holder in a process group
of its own. The holder starts the command only when the supervisor says go, so a job can be stopped safely before that.
Cancel and the time limit work from then on too. The holder isn't reaped until two checks in a row find only zombies in
its group. Until then its id can't be reused, so a signal can't reach any other process. If something won't end, the job
stays `running`, keeps its locks, and says why in `offload status` and in `offload run`'s progress. If the supervisor
dies, the holder ends the group. A Docker job also waits until none of its containers could still be changing its
files. Saving outputs has its own 5-minute limit, checked between files. Before each command starts, a marker records
what the job uses. It's removed after the result is saved, and if the supervisor and holder both die, it blocks that slot,
workspace and Docker until that's safe. The time limit includes time asleep. A job without a valid result is `unknown`, never `passed`. Jobs don't resume after a
restart.

**Instruction files.** Synced files that were edited on the other Mac stop the sync before anything
changes. All copied files are checked again before each job starts.
Inside the repo, they're read only from folders that something is sent from, and from what those files import. One left
in an ignored scratch folder isn't sent and can't stop a job.

## Remote agents

`offload agent` runs Claude Code on the other Mac, on the same filtered copy a job gets. It brings back
`outputs/agent/report.md` (Claude's final answer), `agent.patch`, `changed.txt`, `agent.json` (cost, turns, why it
stopped) and `stream.jsonl` (everything Claude did). **Nothing is applied here:** read the report and the patch,
then `git apply --check` and `git apply`, and run the tests on this Mac. `passed` means Claude finished and the patch
was made, not that the patch is right.

- **What it sends:** the prompt (up to 64 KB), a model (`--model sonnet|opus|haiku`) and an approximate spending
  limit (`--budget`, $5 by default, $20 at most). The worker builds Claude's command itself; a request can't add
  flags or a command. Defaults: 60 minutes (up to 4 hours). One agent at a time, and no Docker.
- **Claude:** the version pinned in `tools.json` (`offload setup` installs it), with no settings files (hooks in the
  copy's `.claude/settings.json` would run outside the sandbox), no MCP servers, `acceptEdits` and a fixed tool list.
  If its first message says otherwise, it's stopped. Anything that would ask permission is refused: nobody is there.
- **Sandbox:** commands can't read the home folder. Only the copy, the job's temporary folder, offload's tools, Java
  and `~/offload/agent-cache` (package caches that only agent jobs share) are opened again. They write only to the
  copy, the temporary folder and those caches, and reach only package sites (npm, PyPI, Maven Central and Gradle).
  Claude's own Read, Grep and Glob are refused outside the copy too. WebFetch runs in Claude itself, outside the
  sandbox, so it's limited to a list of documentation sites; WebSearch is on.
- **Go** can't verify TLS inside the sandbox (that needs macOS's trust service, which would let commands make other
  requests). So before Claude starts, the worker runs `go mod download` for each `go.mod` in the copy (up to 20),
  from the Go proxy and checksum database only, and Go runs with `GOPROXY=off`. An agent can't add a new module; its
  report says so. `agent.json` lists what was downloaded.
- **Instructions:** with no settings files, Claude loads no CLAUDE.md by itself, so the worker adds its leader's
  `~/.claude/CLAUDE.md` and `~/.claude/rules/*.md`, then the copy's CLAUDE.md files from its top down to `--cwd`.
- **Stopping:** Claude runs each Bash command in a process group of its own, so killing the job's group would miss
  them. Claude gets a session of its own, and when a run is stopped (time limit, a failed startup check, cancel), the
  worker freezes Claude and everything under it, then kills them all. A command that had already left Claude's tree
  isn't found. A cancelled run makes no patch.
- **The patch** comes from a git repo outside the copy that records it as it arrived. Files `.gitignore` covers
  aren't in it, nor are `__pycache__`, `*.pyc`, `node_modules`, `.gradle`, `.pytest_cache` and `.DS_Store`. Claude
  is stopped 2 minutes before the time limit, so a patch is still made.
- **Sign-in:** over SSH, Claude can't use the login keychain, so agents use a long-lived token. Make it once, in a
  terminal on the other Mac:

  ```
  claude setup-token
  umask 077; read -rs T; printf '%s\n' "$T" > ~/offload/claude-token; unset T
  ```

  That one is for agents from the Mac owner's own Macs. Agents from another person's Mac need a token of their own, and
  never use the owner's. They make it on their Mac and send it from there:

  ```
  claude setup-token
  offload token --on NAME
  ```

  `offload token --on NAME --remove` deletes it. Do that before removing the link, which leaves it there.

  Only agent jobs pass it to Claude, and it's masked in logs and results. **Every job runs as the same user, so an
  ordinary job could still read the file.** Deleting the file stops agents from using it; it doesn't revoke the token.

## Limits to know about

- **It isn't a sandbox.** Jobs run as the same user and can use the network, read that user's files there, and change
  the worker, tools or synced files. Use it only for trusted repos. The follower's owner can give jobs a user that owns
  nothing (see "Jobs as a user of their own").
- **A link's key gives the leader that user's account on the follower.** Its entry script allows only offload's own
  requests, but one of them installs the worker the leader sends, so whoever holds the key can run anything as that
  user. Link only Macs you trust that way, and keep keys that control more, such as Fleet's admin key, off followers.
  With a user of its own for jobs, the key opens that user's account and not the owner's.
- **The secret filter reduces accidents but can't catch everything.** It checks names and contents. Exceptions are
  exact paths, such as `projects/app/tests/key.pem`, in `exceptions` in `~/.config/offload/config.json`.
- **Offload only promises to stop a job's own process group.** A process that leaves it can outlive its job, and
  offload may not notice. `setsid`, `set -m`, launchd and Docker can all cause that. Gradle's daemon is turned off for
  this reason, but Gradle can still start a single-use one for a build. Whether cancelling a job always stops it hasn't been tested.
- **Nothing can stop a process that's stuck in the kernel.** Its job stays `running` with its locks held. If the
  supervisor itself is stuck, such as on a disk or while starting a program, cancel and the time limit can't be enforced,
  and `status` can only say "no progress since…". That isn't shown while the command runs, because a long command is
  normal.
- **If the supervisor and holder both die,** the job's marker blocks what it used. It's cleared by itself only if its
  process group is empty in two checks in a row, or the Mac has restarted, and none of its containers could be changing
  files. It can't see processes that left the group, so those could still be running.
- **A container created after the last check isn't noticed,** and a stopped one could start again later.
- The `pkill` and `killall` stand-ins only catch mistakes, because full paths get past them.
- **Docker access gives a job control of Colima's VM** and `~/offload/work`, the only folder shared with it. Cancelling
  a job doesn't stop its containers. Any that could still be changing files keep the job `running` and locked, and
  stopped ones are only reported. Offload never stops or removes them. Colima's files are in `~/offload`
  (`c`, `l`, `d` and `colima-cache`). It doesn't start by itself after a restart: the next job with `--needs docker`
  starts it, which takes a few minutes the first time, while its VM image downloads. It then stays up, using memory,
  until `offload docker stop` or a restart.
- **Containers' published ports are open on all of the other Mac's network connections** unless its firewall blocks
  them, so other devices on its network may reach them while they run.
- gertrude's full server suite fails there, because its SNS test certificate and key are left out of the copy. Run it
  on this Mac.
- Copies have no `.git`. Submodules and Git LFS are refused. A copy isn't taken at a single instant, so if files keep
  changing while they're read, it's refused.
- Nothing is copied from repos listed in `blocked`, including their worktrees and clones. None are blocked by default.
- Environment files (`.env`, `.env.*` and `*.env`, except `.example`, `.sample` and `.template`) are never copied,
  even when listed in `exceptions`.
- `fetch` brings back the last 20 MB of the log. Saved outputs can be up to 500 MB in total.
- Finished jobs are removed after 7 days and unused workspaces after 14, when another job starts.
- Closing the other Mac's lid can still put it to sleep.

## If a job stays locked

`offload status ID` says why. Offload never stops anything for you, so check it on the other Mac. If jobs have a user of
their own there, its home folder is `/Library/FleetOffload/_fleetoffload`, not `$HOME`, and commands need
`sudo -H -u _fleetoffload`.

- **A container is still active** (the job is `running`). Find out what it is first. Then stop only that one, by its full
  id. The job ends by itself soon after:

  ```
  docker --host unix://$HOME/offload/c/offload/docker.sock ps -a --no-trunc
  docker --host unix://$HOME/offload/c/offload/docker.sock stop FULL_ID
  ```
- **Its containers can't be listed.** Check that Colima is running (`offload docker status`). A job that's already
  `running` keeps Docker locked, so `offload docker start` is refused until it ends.
- **A process won't end** (the job is `running`). `status` gives its id. If it's stuck in the kernel, only a restart ends it.
- **The job's supervisor stopped,** so a marker is blocking what it used. Check that nothing from the job is left:
  processes, containers, and anything that left its group. Ids in the message may belong to other programs by now, so
  never stop one without checking what it is. Then, on that Mac itself, run
  `/usr/bin/python3 -I "$(ls -t ~/offload/bin/worker-*.py | head -1)" release --here ID` (`offload release ID` prints it).
  This stops nothing. If anything is still running, it could change files while another job uses them. It can't be done
  from the leader: a session there could pass a flag without anyone checking.

A restart ends the processes, but containers can start again afterward. Start Colima so they can be checked.

## Settings

`~/.config/offload/config.json` is optional. These are the defaults:

```json
{
  "exceptions": [],
  "local": {"pressure": 1, "memory_free": 40, "load": 5},
  "remote": {"load": 0.75, "memory_free": 25, "disk_free_gb": 20, "battery_min": 25}
}
```

This Mac is busy if pressure is above its limit, free memory (%) is below its limit, the 1-minute load is at or above
its limit, swap has risen in the last 10 minutes, or any of these can't be read. `remote` sets when the other Mac turns
jobs down; its load is per thread, and counts only while its CPU is busy too (the same limit, as a share: 0.75 is
75%), because a load average stays high for minutes after the work that raised it has ended. On battery it takes jobs only while its charge is at least `battery_min` percent
(0 allows any charge, 101 never on battery). It also turns jobs down when two are already running.

**The owner's limits.** A Mac's owner can set more limits on Fleet's dashboard, in the Mac's details, for jobs from their
own Macs and for other people's. Fleet keeps them on that Mac in `~/offload/limits.json`, and `check` and `run` both
follow them. They're checked only before a job starts. "Away" is the time since its keyboard or mouse was last used.
On-screen tests click and type too, so what happens while a job with `--needs ui` runs doesn't count as the owner, unless
someone is connected to the Mac's screen when a job is asked for. Other jobs' clicks do count. During such a job, the
owner at the Mac's own keyboard isn't noticed.
With a CPU limit, jobs also run at `nice` 10, except what they do in Docker. If the file can't be read, every job is
refused. Fleet's own test job, when it sets up or updates a link, skips these limits and can take at most 2 minutes.

**Followers.** Fleet writes `followers` when it sets up a link: each follower's name, with its own key
(`~/.ssh/fleet_offload_NAME_ed25519`), known-hosts file and machine list. A config from before, with one `machine` and
`connection`, counts as one follower. `check` and `run` ask every follower at once and choose the one whose CPU is
least busy now, then the lowest load per thread, then the most free memory, then the fewest jobs, among those that would take the job. The follower
each job went to is kept in `~/.config/offload/jobs.json` for 7 days, as long as followers keep finished jobs.

Quiet periods are in `~/.config/offload/quiet.json`. If that file can't be read, nothing is copied.

**Sharing a port with a job (`run --forward PORT`).** A job can reach one of this Mac's loopback ports, such as a test
database on 127.0.0.1:54329, at the same port on the follower. Both ends must allow the port:

- this Mac's config lists it in `forwards` (for example `"forwards": [54329]`; empty by default). Fleet adds a link's
  ports there when they're set (below); nothing else should. `run --forward` is refused if nothing listens on the port.
- the link's ports on Fleet's dashboard (a set-up link's Details, "Change ports"). Changing them runs an offload
  update: the leader's approved plan adds new ones to `forwards` (it never takes one away), and the follower's rewrites the link key's line in its `authorized_keys` to
  `restrict,port-forwarding,permitopen="0.0.0.0:1",permitlisten="127.0.0.1:PORT",command="…entry.py" KEY`: it may
  listen on those loopback ports and open no connections of its own (port 1 on 0.0.0.0 stands for nowhere: sshd has no
  "none" for permitopen in this file, and ignored the whole line that Fleet 0.2.21 and 0.2.22 wrote with it).

**Asking for a port.** Each `run --forward` asks Fleet, because this Mac sharing a port doesn't mean the chosen
follower's link allows it; for a port the link has, the answer comes at once. It leaves an ask in
`~/.cache/offload/forward-asks/` and waits up to 3 minutes. Fleet's agent sends it to the relay. With the link's "Allow
port forwarding" on (and the port in its list of ports, if it has one), the relay opens it with no one approving: a
"forward" run whose plans may only rewrite the follower's key line and add the port to this Mac's `forwards`; any other
step fails it. Otherwise `run` says why it was refused. The dashboard shows which ports the leader asked for, and
turning the switch off takes them away again with an update approved as usual. Without Fleet's agent the ask isn't
picked up: after 20 seconds `run` goes ahead if the port is in `forwards` (ports set by hand on both ends), and
otherwise says so.

Only the connection that follows the job carries the forward (`ssh -R 127.0.0.1:PORT:127.0.0.1:PORT` with
`ExitOnForwardFailure`); every other connection, and the relay hop, keep `ClearAllForwardings`. On the follower, a job
takes the port's lock (one job per port), is refused if something there already listens on the port, and starts its
command only once this user's ssh session holds it (up to 2 minutes). The job gets `OFFLOAD_FORWARD_PORT`. If the
follower can't listen on the port, the job is cancelled. If following stops, the port is no longer shared and what the
job reaches there fails, so the result says so.

**What this opens.** While such a job is followed, anything on the follower, any process and any user, can connect to
that port on this Mac. A database that trusts local connections (such as a development Postgres with `trust` for
127.0.0.1) then trusts the follower too, and a Postgres superuser can run commands on this Mac. Share only ports
whose service is fine for the follower to use.

## Tests

```
cd offload && /usr/bin/python3 -m unittest discover -s tests -t .
```

They use temporary folders and never contact another Mac. The job tests run short real processes.
