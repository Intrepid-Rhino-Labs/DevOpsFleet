---
name: offload
description: Decide where background work should run and send it to one of this Mac's followers (the user's other Macs, linked to this one on Fleet's dashboard), as a command or as a whole task for a remote Claude agent. Use before starting a build, tests, type check, lint, dependency install, simulation or fuzzing run in a repo, before giving a self-contained task to a subagent, when planning work that has independent parts to run in parallel, and when adding, checking or clearing this Mac's quiet periods. A project's own rules can limit what it offloads. Not for quick checks, deploys, releases, signing, Terraform, database migrations, device work, or anything that needs secrets, git history or ARM.
---

# Offload work to a follower

This Mac can have several followers: Macs linked to it on Fleet's dashboard. Offload picks the one with the most
room. A follower may serve other leaders too, so its job slots can be full when you have sent it nothing. Never
cancel or release another leader's job. Followers may be slower than this Mac. The point is to keep load off this Mac, not to finish sooner.

## Work in parallel

Followers are there so that more can happen at once. When work has independent parts, don't do them one after another:

- Offload more than the heaviest commands. Good candidates: a single package's tests, lint, type checks, installs, code
  generation, data processing, repeated runs to catch a flaky test, and the same check on another chip.
- Offload whole tasks too, not only commands: `offload agent` (below) suits a self-contained fix, investigation,
  review or write-up that needs only the repo's files.
- Keep here what takes a few seconds, since copying costs more than it saves, and everything this skill says not to offload.
- Start these in the background, each where `check` says, and carry on with other work while they run.
- Give separate parts to subagents when your instructions allow them. Tell each one to use this skill too.
- Keep parts that change the same files, or use the same database, port or device, one after another.
- On this Mac, run one heavy command at a time. Put the others on followers, or let them wait.

## 1. Ask where it should run

Run this right before each command you might offload. For work that isn't heavy, use `offload check --there`, and run it
here if no follower would take it. Add `--needs` for tools it uses: `node`, `go`, `uv`, `python`, `java`,
`xcodegen`, `xcode`, `ios`, `ui`, `jq` or `docker`. For iOS builds, simulator builds included, use `ios`: `xcode`
alone doesn't cover them. For tests that drive the screen (XCUITest), always add `ui`:
without it, their clicks count as the Mac's owner using it, and can block other jobs. Followers can have different Xcode
versions: `check` shows each one's, and `xcode-27` takes only that major version. Say which Xcode a result came from.

```
offload check --needs node
```

The last line is the answer:
- `offload: here`: run it on this Mac as usual.
- `offload: NAME` (a follower's name): use `offload run --on NAME`.
- `offload: wait`: don't run it on **any** Mac. Do other light work and check again later. Don't run it here because
  the followers turned it down. If it's urgent, tell the user the reasons `check` gave.

Work that can't be offloaded also waits when the answer isn't `here`, unless the user says otherwise.

`offload check --there --needs …` asks only whether a follower would take the job now, whatever this Mac's load. It
ends with `offload: NAME` or `offload: refused`. Use it for work that isn't heavy, and for rules that try a follower first,
such as the agents project's. For heavy commands, general sessions use plain `check`. It's only a reading: `run` checks again when the job starts.

## 2. Run it

Use Bash with `run_in_background: true`, so you're told when it ends. Put results in your scratchpad.

```
offload run --on NAME --cwd ~/projects/app --needs node --timeout 30m --out <scratchpad>/offload -- npm test
```

- `--on NAME` sends it to the follower `check` named. Without `--on`, `run` picks the follower with the most room
  itself.
- The command runs in the `--cwd` folder's copy, without a shell. For pipes or `&&`, use `bash -c '...'`.
- Dependencies aren't copied. Install them there first from the lockfile (`npm ci`, `uv sync --frozen`). They stay for
  later jobs in the same worktree. `--clean` starts with an empty workspace.
- Node comes from `--node`, then the nearest `.nvmrc`, then `engines`, then 22.23.3. Only 22.23.3 and 24.22.2 are there.
- `--output GLOB` brings files back (it can be repeated). Results never go into a project. Review them, then make any
  changes here yourself.
- The time limit is 30 minutes unless you set `--timeout`, up to `4h`. Each follower runs two jobs at once, one per
  worktree. Dependencies installed on one follower aren't on another.
- The copy has uncommitted changes and new files git doesn't ignore, but no `.git`. Likely secrets are left out and
  listed. If a job fails, check whether it needed one. Don't work around this. Only the user approves exceptions in
  `~/.config/offload/config.json`.
- Treat the command as if it ran on this Mac, with the same rules and approvals. It runs as the user's account there, and
  it isn't a sandbox.

## 3. Read the result

**The last line decides, not the exit code**, because a command can use the same codes:

```
offload: job=ID state=passed exit=0 on=NAME
```

`on=` names the follower it ran on. `status`, `logs`, `fetch` and `cancel` find a job by its id alone; give `--on NAME`
only if they say this Mac has no record of it.

- `passed` and `failed`: the command finished. A pass only covers the copied files, on that follower's chip (the
  report says which). Say which follower the result came from. If a failure could be due to its chip, a missing file
  or missing git history, say so.
- `refused`: it didn't start, and the reason is printed. Run `offload check` again. Don't just run it here.
  A follower's load average alone doesn't refuse a job: its CPU has to be busy now as well.
  "Its owner is using it", its hours, or "its owner's limit" are limits the follower's owner set on Fleet's dashboard.
  They're normal: use another follower or follow plain `offload check`, and never try to get around them.
  The same goes for "it runs offload as a macOS user of its own": that follower never takes `ui` or `ios` jobs.
- `timed-out` and `cancelled`: it was stopped, so it's not a pass.
- `unknown`: **never a pass.** It may still be running. Use `offload status ID`, then `offload fetch ID --out <dir>`
  once it has ended. Don't start it again until you know the first one has ended.

Stopping `offload run`, including with TaskStop, **doesn't stop the job**. Use `offload cancel ID`, then check it with
`offload status ID`. Cancel only jobs that you or your subagents started. Never stop processes there any other way.

## Remote agents

`offload agent` runs Claude on a follower, on the same copy a job gets, and brings back a report and a patch. Use it
for self-contained work, such as fixing failing tests, an investigation, a review or a contained change, when
`offload check` names a follower. Pass it the same `--on NAME`. It follows the same rules as `run`: the same `check`
first, quiet periods, `unknown`, and cancelling only your own jobs.

```
offload agent --on NAME --cwd ~/projects/app --prompt-file <scratchpad>/task.md --budget 5 --timeout 60m --out <scratchpad>/offload
```

If it's refused because there's no Claude token for this Mac's agents, ask the user to run `claude setup-token` and then
`offload token --on NAME` in their own terminal. Never ask for, read or handle the token yourself.

- Write the prompt as you would for a subagent: the goal, what you already know, the files, and how to check the
  result. It can't ask you anything, and it can't see this conversation.
- It can't push, deploy, use credentials or Docker, and its commands reach only package sites.
- **Never apply the patch without reading it.** Read `report.md` and `agent.patch` (paths are printed before the last
  line), then `git apply --check` and `git apply` here, and run the tests on this Mac. `passed` means it finished, not
  that its change is right.
- Say the work came from a remote agent, and on which follower. Spending is approximate; `agent.json` has the cost.

## Quiet periods

`offload quiet list` shows them. Every `offload` command follows them:
- `light`: no heavy work on this Mac. Jobs can run on a follower, with copies of up to 5 MB.
- `none`: nothing is copied to or from this Mac. Running jobs carry on, and `offload run` disconnects with `unknown`.
  Get the results after the period ends. Only `offload cancel` still connects.

Add one only for the user, or for a session whose work needs this Mac quiet. Use that session's name as the owner:

```
offload quiet add --start '2026-12-01 07:45' --until-cleared --mode none --owner SESSION --reason 'server test'
offload quiet clear ID --owner SESSION
```

Clear a period only if it's yours, or if its owner or the user says it's over. If the file can't be read, offload treats
it as `none`. Tell the user, and don't delete the file.

## Limits

- **A project's own rules can limit what it offloads**, such as no Docker, or results that don't count for its own
  checks. Follow them. Environment files (`.env`, `.env.test` and the like) are always left out, even if listed as
  exceptions.
- **Docker jobs need `--needs docker`** on both `check` and `run`, for example `--needs docker,java` for Testcontainers.
  They use offload's own Colima on the follower, which is separate from this Mac's and runs that follower's
  architecture's images. Only one Docker job runs at a time on each follower, and other jobs there get no Docker. Only `~/offload/work` is shared with its VM, so containers
  can't mount files from the job's temporary folder.
- **Other devices on a follower's network may be able to reach the ports a Docker job's containers publish**, such as
  a test database. Use only test data and throwaway passwords, never real data.
- **`--forward PORT` lets a job reach this Mac's 127.0.0.1:PORT** at the same port on the follower, for a suite that
  needs a database here (for example a project's API tests: `--forward 5432`, and use `127.0.0.1`, not `localhost`, in
  its URL). Use it only for a port the project or the user names. A port the link doesn't have yet is asked for through
  Fleet, and `run` waits up to 3 minutes: Fleet opens it only if the user turned on the link's "Allow port forwarding".
  If it's refused, tell the user the reason; never edit `forwards` or the link's ports yourself. While the job runs,
  anything on the follower can reach that port here. Such a job still counts as using that service: don't run it
  beside other work on the same database.
- **If a job stays `running` because of a container, or a job is refused because another "may still be using" something,
  tell the user and give the message.** Never stop that container. **Releasing a job is done on its follower itself,
  by someone who has checked it:** `offload release ID` only prints how. Never try to release one, and don't work around it.
- **If a job says `containers left over`, those have stopped. Tell the user.** Remove one only if your job made it, by its exact id, with
  another `--needs docker` job. Never prune.
- A Docker job starts the follower's Colima itself when it's stopped, which can take a few minutes the first time.
  Only run `offload docker start --on NAME` or `stop` if the user asks. Colima won't start while Docker Desktop is
  running there (the job is refused and says so: tell the user), and nobody should open Docker Desktop while Colima runs.
- `offload setup` installs tools on every follower (`--on NAME` for one) and reports what else each needs. Run it only
  if the user asks; `offload setup --check` only reports, and is fine to run when a job is refused for a missing tool.
  Its last line for each follower is `offload: setup NAME ready`, `needs-you …` or `missing …`. `needs-you` is for the
  user: give them the row's text and the command setup printed to run on that Mac. Never run that command yourself.
  A `workhorse` row is the same: that Mac was set to do only offload's work, and something is on again.
- If an instruction file blocks a job, such as one edited on a follower, tell the user which follower and which file it is. Don't
  overwrite or remove it.
