"""The offload command."""
import argparse
import base64
import getpass
import hashlib
import io
import json
import os
import re
import socket
import sys
import threading
import time

from . import instructions, jobs, local, remote, snapshot, transport

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = "~/.config/offload/config.json"
DEFAULTS = {"machine": "", "exceptions": [],
            # Folders in the home folder whose repos may be copied, and repos never copied (with snapshot.BLOCKED).
            "tops": list(snapshot.TOPS), "blocked": [],
            "connection": dict(transport.SETTINGS), "followers": {}, "names": dict(instructions.NAMES_HERE),
            # This Mac's ports a job may reach with run --forward. Only the person who owns this Mac adds them:
            # while such a job runs, anything on the follower can connect to that port here.
            "forwards": [],
            "local": {"pressure": 1, "memory_free": 40, "load": 5},
            "remote": {"load": 0.75, "memory_free": 25, "disk_free_gb": 20, "battery_min": 25}}


def load_config(path=CONFIG):
    try:
        with open(os.path.expanduser(path)) as f:
            saved = json.load(f)
    except FileNotFoundError:
        saved = {}
    if not isinstance(saved, dict):
        raise ValueError("%s isn't valid" % path)
    config = {}
    for k, default in DEFAULTS.items():
        value = saved.get(k, default)
        if not isinstance(value, type(default)):
            raise ValueError("%s in %s isn't valid" % (k, path))
        config[k] = dict(default, **value) if isinstance(default, dict) and k != "followers" else value
    # Each follower's connection, by name. The one-pair layout (machine and connection) is one follower.
    followers = config["followers"] or ({config["machine"]: config["connection"]} if config["machine"] else {})
    for name, conn in followers.items():
        if not (isinstance(name, str) and transport.SAFE.match(name) and isinstance(conn, dict)):
            raise ValueError("followers in %s isn't valid" % path)
    config["followers"] = {name: dict(transport.SETTINGS, **conn) for name, conn in followers.items()}
    check_config(config)
    return config


def leader_name(config):
    """This Mac's name on Fleet, or None. Fleet writes it; the stand-in for a config without one isn't a name."""
    name = config["names"]["leader_full"]
    return name if transport.SAFE.match(name) and len(name) <= 64 else None


def check_config(config):
    """Refuses settings that could copy more than intended, or that won't work."""
    tops, blocked = config["tops"], config["blocked"]
    if not tops or not all(isinstance(t, str) and re.match(r"[A-Za-z0-9_][A-Za-z0-9_-]*\Z", t) and
                           t.lower() not in ("library", "applications") for t in tops):
        raise ValueError("tops must name folders in your home folder, such as projects")
    if not all(isinstance(b, str) and re.match(r"[A-Za-z0-9_][\w.-]*(/[\w-][\w.-]*)+\Z", b) for b in blocked):
        raise ValueError("blocked must list repos by their path in your home folder, such as projects/app")
    if not all(isinstance(p, int) and not isinstance(p, bool) and 1024 <= p <= 65535 for p in config["forwards"]):
        raise ValueError("forwards must list port numbers from 1024 to 65535, such as 54329")
    least = config["remote"]["battery_min"]
    if isinstance(least, bool) or not isinstance(least, (int, float)) or not 0 <= least <= 101:
        raise ValueError("remote.battery_min must be a percentage from 0 to 100, or 101 for never on battery")
    sections = [("connection", config["connection"], DEFAULTS["connection"], ("known_hosts", "hosts")),
                ("names", config["names"], DEFAULTS["names"], ())]
    sections += [("followers." + n, c, transport.SETTINGS, ("known_hosts", "hosts")) for n, c in config["followers"].items()]
    for key, section, default, optional in sections:
        if set(section) != set(default):
            raise ValueError("%s has a setting that isn't known" % key)
        for name, value in section.items():
            if (value is None and name in optional) or (name == "entry" and isinstance(value, bool)) or \
                    (key == "names" and name == "chip" and value == ""):
                continue
            if name == "entry" or not (isinstance(value, str) and value.isprintable() and 0 < len(value) <= 200):
                raise ValueError("%s.%s isn't valid" % (key, name))


# ---- which follower ----

CHIPS = {"x86_64": "Intel", "arm64": "Apple silicon"}


def target(args, config, job=None):
    """The follower a command is for: --on, then the one a job went to, then the only follower."""
    names = sorted(config["followers"])
    on = getattr(args, "on", None)
    if on:
        if on not in config["followers"]:
            raise ValueError("%s isn't one of this Mac's followers (%s)" % (on, ", ".join(names)))
        return on
    if job:
        found = jobs.where(job)
        if found:
            return found
    if len(names) == 1:
        return names[0]
    if not names:
        raise ValueError("this Mac has no followers yet: link it to one on Fleet's dashboard")
    raise ValueError("%ssay which follower with --on: %s" % (
        "this Mac has no record of job %s; " % job if job else "", ", ".join(names)))


def every(args, config):
    """--on, or every follower."""
    return [target(args, config)] if getattr(args, "on", None) else sorted(config["followers"])


def ask_all(config, needs):
    """{follower: (readings or None, refusals)}, asking every follower at once."""
    out = {}

    def one(m):
        try:
            reply = remote.call(m, "machine", {"needs": needs, "limits": config["remote"]}, timeout=60)
            out[m] = (reply["readings"], list(reply["refusals"]))
        except (remote.Failed, local.Quiet, transport.NoHost) as e:
            out[m] = (None, [str(e)])
        except Exception as e:  # a reply in an unexpected form: this follower can't take it
            out[m] = (None, ["unexpected answer: %r" % e])

    threads = [threading.Thread(target=one, args=(m,), daemon=True) for m in sorted(config["followers"])]
    for t in threads:
        t.start()
    for t in threads:
        t.join(90)
    for m in config["followers"]:
        out.setdefault(m, (None, ["no answer"]))
    return out


def best(answers):
    """The follower with the most room among those that would take the job, or None."""
    num = lambda v: v if isinstance(v, (int, float)) else 0
    ok = [(m, r) for m, (r, refusals) in answers.items() if r and not refusals]
    if not ok:
        return None
    # How busy its CPU is now comes first, if they all say: a load average can be what's left of work that ended.
    said = all(isinstance(r.get("cpu_busy"), (int, float)) for _, r in ok)
    return min(ok, key=lambda mr: (num(mr[1].get("cpu_busy")) if said else 0, num(mr[1].get("load")),
                                   -num(mr[1].get("memory_free")), num(mr[1].get("jobs")), mr[0]))[0]


def refusals(answers):
    return ["%s: %s" % (m, why) for m in sorted(answers) for why in answers[m][1]]


def show(m, r):
    power = r["power"]
    if power and power != "AC Power" and r.get("battery") is not None:
        power = "%s %d%%" % (power, r["battery"])
    has = r.get("has") or {}
    more = "".join(", %s %s" % (label, has[k]) for k, label in (("xcode", "Xcode"), ("macos", "macOS")) if has.get(k))
    if has.get("colima"):
        more += ", its Colima is stopped (a Docker job starts it first)"
    if has.get("own_user"):
        more += ", offload is a user of its own there"
    busy = r.get("cpu_busy")
    cpu = " (CPU %d%% busy)" % round(busy * 100) if isinstance(busy, (int, float)) else ""
    print("%s (%s): %s, load %.2f per thread%s, %s%% memory free, %d GB disk free, %d jobs%s" % (
        m, r["chip"], power, r["load"], cpu, r["memory_free"], r["disk_free_gb"], r["jobs"], more))


def for_follower(config, machine, readings=None):
    """The config for one follower, with its name and chip in the note it gets about itself. With several followers
    the chip is read from the follower, so the note is the same whichever command sends it. With one, the configured
    names stay as they are."""
    names = dict(config["names"], follower=machine)
    if readings is None and len(config["followers"]) > 1:
        try:
            readings = remote.call(machine, "machine", {"needs": [], "limits": config["remote"]}, timeout=60)["readings"]
        except (remote.Failed, transport.NoHost, KeyError, TypeError):
            readings = None  # the command itself then says what's wrong
    if readings and readings.get("chip") in CHIPS:
        names["chip"] = CHIPS[readings["chip"]]
    return dict(config, machine=machine, names=names)


def choose(args, config):
    """The follower a new job goes to: --on, the only follower, or the one with the most room that would take it."""
    if getattr(args, "on", None) or len(config["followers"]) == 1:
        return for_follower(config, target(args, config))
    answers = ask_all(config, args.needs)
    m = best(answers)
    if m is None:
        raise ValueError("no follower would take it now: " + "; ".join(refusals(answers)))
    return for_follower(config, m, answers[m][0])


def take(cwd, config):
    return snapshot.take(cwd, config["exceptions"], tops=tuple(config["tops"]), blocked=tuple(config["blocked"]))


def cmd_setup(args, config):
    with open(os.path.join(REPO, "tools.json")) as f:
        tools = json.load(f)
    worst, names, last = 0, every(args, config), []
    for m in names:
        if len(names) > 1:
            print("== %s" % m)
        reply = remote.call(m, "setup", {"tools": tools, "check": args.check}, timeout=120 if args.check else 3600)
        for name, state, text in reply["tools"]:
            print("%-16s %-10s %s" % (name, state, text.split("\n")[0]))  # a version can print several lines
        # "missing" is something setup installs and couldn't, or hasn't yet with --check. "needs you" is something
        # only a person at that Mac can do. Either way the follower isn't ready for every kind of job.
        left = {want: [n for n, state, _ in reply["tools"] if state == want and n != "on that mac"]
                for want in ("missing", "needs you")}
        state = "missing" if left["missing"] else "needs-you" if left["needs you"] else "ready"
        named = left["missing"] or left["needs you"]
        last.append("offload: setup %s %s%s" % (m, state, " " + ",".join(n.replace(" ", "-") for n in named) if named else ""))
        worst = max(worst, 0 if state == "ready" else 1)
    print("\n".join(last))
    return worst


def workspace_key(snap):
    return hashlib.sha256(os.fsencode(snap.root)).hexdigest()[:16]


def tar_bytes(snap, paths):
    out = io.BytesIO()
    snap.write_tar(out, paths)
    return out.getvalue()


def sync(machine, snap, found, check, clean=False):
    """Copies the repo (if any) and the instruction files, then checks them all on the other Mac.

    Returns (what differed or still differs, the workspace folder, the parent files' manifest).
    """
    user = {"files": {p: base64.b64encode(d).decode() for p, d in found.user.items()}, "check": check}
    changed = remote.call(machine, "user", user)
    result = {"user": changed["write"] + changed["remove"], "repo": [], "parents": [], "strays": []}
    src, parents = None, {}
    if snap:
        above = snapshot.Snapshot(found.home, "")
        above.data = found.parents
        above.manifest = {p: instructions.entry(d) for p, d in found.parents.items()}
        parents = above.manifest
        req = {"key": workspace_key(snap), "rel": snap.rel, "manifest": snap.manifest}
        if not check:
            plan = remote.call(machine, "plan", req)
            src = plan["src"]
            need = sorted(snap.data) if clean else plan["need"]
            remote.call(machine, "apply", dict(req, clean=clean), tar_bytes(snap, need), timeout=900)
            remote.call(machine, "parents", dict(req, manifest=above.manifest), tar_bytes(above, sorted(above.data)))
        diff = remote.call(machine, "compare", dict(req, parents=above.manifest))
        result.update({k: diff[k] for k in ("repo", "parents", "strays")})
    if not check:
        changed = remote.call(machine, "user", dict(user, check=True))
        result["user"] = changed["write"] + changed["remove"]
    return result, src, parents


def cmd_sync(args, config):
    worst, names = 0, every(args, config)
    for m in names:
        if len(names) > 1:
            print("== %s" % m)
        worst = max(worst, sync_one(args, for_follower(config, m)))
    return worst


def sync_one(args, config):
    snap = take(args.cwd, config) if args.cwd else None
    found = instructions.collect(snap, names=config["names"])
    result, src, _ = sync(config["machine"], snap, found, args.check)
    for path, why in (snap.omitted if snap else []):
        print("left out: %s (%s)" % (path, why), file=sys.stderr)
    for title, files in (("~/.claude/", found.user), ("", found.parents), ((snap.rel + "/") if snap else "", found.repo)):
        for path, data in sorted(files.items()):
            print("%s  %s%s" % (hashlib.sha256(data).hexdigest()[:12], title, path))
    for kind, text in (("user", "~/.claude files that differ"), ("parents", "parent files that differ"),
                       ("repo", "repo files that differ"), ("strays", "extra instruction files above the repo")):
        if result[kind]:
            shown = ", ".join(result[kind][:10]) + (" and %d more" % (len(result[kind]) - 10) if len(result[kind]) > 10 else "")
            print("%s: %s" % (text, shown))
    if any(result.values()):
        print("offload: not in sync with %s" % config["machine"])
        return 1
    print("offload: copied and verified on %s%s" % (config["machine"], (" in " + src) if src else ""))
    return 0


def cmd_check(args, config):
    now = local.readings()
    why = local.busy(now, config["local"])
    print("this Mac: load %.1f, %s%% memory free, pressure %s, swap rising: %s" % (
        now["load"], *("?" if v is None else int(v) for v in (now["memory_free"], now["pressure"])),
        {True: "yes", False: "no", None: "?"}[now["swap_rising"]]))

    chosen = []

    def refused():
        answers = ask_all(config, args.needs)
        if not answers:
            return ["no follower is set up for this Mac: link one on Fleet's dashboard"]
        for m in sorted(answers):
            if answers[m][0]:
                show(m, answers[m][0])
        m = best(answers)
        if m:
            chosen.append(m)
            return []
        return refusals(answers)

    # With the margin, so this never says to send a job that would then be refused.
    quiet = local.quiet_now(margin=local.MARGIN)
    if args.there:
        answer, reasons = local.decide_there(quiet, refused)
    else:
        answer, reasons = local.decide(why, quiet, refused)
    for reason in reasons:
        print("- " + reason)
    print("offload: " + (chosen[0] if answer == "there" else answer))
    return 0


def cmd_quiet(args, config):
    if args.action == "add":
        end = None if args.until_cleared else local.parse_time(args.end)
        p = local.add_quiet(local.parse_time(args.start), end, args.mode, args.owner, args.reason)
        print("added " + p["id"])
    elif args.action == "clear":
        local.clear_quiet(args.id, args.owner)
        print("cleared " + args.id)
    else:
        for p in local.read_quiet():
            print("%s  %s to %s  offloading: %s  %s (%s)" % (
                p["id"], local.show(p["start"]), local.show(p["end"]) if p["end"] else "cleared",
                p["mode"], p["reason"], p["owner"]))
        mode, why = local.quiet_now()
        print("now: " + ("%s, %s" % (mode, why) if mode else "not quiet"))
    return 0


def cmd_run(args, config):
    if args.command_argv[:1] == ["--"]:
        args.command_argv = args.command_argv[1:]
    if not args.command_argv:
        raise ValueError("what should it run? Put the command after --")
    local.guard()
    chosen = choose(args, config)
    if args.forward is not None:
        check_forward(args.forward, config, chosen["names"]["follower"])
    config = chosen
    snap = take(args.cwd, config)
    found = instructions.collect(snap, names=config["names"])
    args.key = workspace_key(snap)
    return jobs.run(args, config, snap, found, sync)


def listening(port):
    """Whether something on this Mac accepts connections on 127.0.0.1:port."""
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        return True
    except OSError:
        return False


def check_forward(port, config, follower=None):
    """A port is shared once it's in forwards here and the pair allows it on the follower. Fleet is asked every
    time: this Mac sharing a port doesn't mean every follower lets the pair's key listen on it. The relay answers
    at once for a port the pair has, and opens another only if the pair's "Allow port forwarding" is on."""
    if not listening(port):
        raise ValueError("nothing on this Mac listens on 127.0.0.1:%d, so there's nothing to share" % port)
    if follower is None:
        if port not in config["forwards"]:
            raise ValueError("port %d isn't in forwards in %s, so no job may reach it" % (port, CONFIG))
        return
    try:
        ask_fleet(port, follower)
    except NoFleet:
        if port not in config["forwards"]:
            raise
        # Without Fleet's agent, the ports are set by hand, here and on the follower.


class NoFleet(ValueError):
    """Fleet's agent didn't pick up an ask."""


# A port the leader asks Fleet for: Fleet's agent sends the ask to the relay and writes the answer back here.
ASKS = "~/.cache/offload/forward-asks"
ASK_WAIT = 180  # for the pair's port to be opened
ASK_PICKED_UP = 20  # for Fleet's agent to send it


def ask_fleet(port, follower, wait=ASK_WAIT, picked_up=ASK_PICKED_UP, sleep=time.sleep, now=time.monotonic):
    folder = os.path.expanduser(ASKS)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, "%s-%d.json" % (follower, port))
    local.write(path, {"follower": follower, "port": port})
    print("offload: asking Fleet to open port %d to %s…" % (port, follower), file=sys.stderr, flush=True)
    start, answer = now(), {}
    try:
        while True:
            try:
                with open(path) as f:
                    answer = json.load(f)
            except (OSError, ValueError):
                answer = {}
            state = answer.get("state")
            if state == "allowed":
                print("offload: Fleet opened port %d to %s" % (port, follower), file=sys.stderr, flush=True)
                return
            if state in ("refused", "failed"):
                raise ValueError("Fleet didn't open port %d to %s: %s" % (port, follower, answer.get("why") or state))
            trouble = answer.get("trouble")
            if not answer.get("asked") and not trouble and now() - start > picked_up:
                raise NoFleet("Fleet's agent didn't pick up the ask for port %d. Is Fleet running on this Mac? Or "
                                 "add the port to forwards in %s yourself" % (port, CONFIG))
            if now() - start > wait:
                if trouble:
                    raise ValueError("Fleet hasn't opened port %d to %s after %d minutes: Fleet's agent can't get an "
                                     "answer from the relay (%s)" % (port, follower, wait // 60, trouble))
                raise ValueError("Fleet hasn't opened port %d to %s after %d minutes (%s); see the link on Fleet's "
                                 "dashboard" % (port, follower, wait // 60, answer.get("why") or state or "no answer"))
            sleep(2)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


AGENT_MODELS = {"sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5", "haiku": "claude-haiku-5-5"}


def cmd_agent(args, config):
    """Runs Claude on the other Mac, on a copy of this repo. It brings back a report and a patch to review here."""
    if args.prompt_file == "-":
        prompt = sys.stdin.read()
    else:
        with open(args.prompt_file, encoding="utf-8") as f:
            prompt = f.read()
    if not prompt.strip():
        raise ValueError("the prompt is empty")
    if not 0 < args.budget <= 20:
        raise ValueError("--budget must be more than 0 and at most 20 (US dollars)")
    args.agent = {"prompt": prompt, "budget": args.budget, "model": AGENT_MODELS[args.model]}
    args.command_argv, args.output, args.node, args.forward = [], [], None, None
    local.guard()
    config = choose(args, config)
    snap = take(args.cwd, config)
    found = instructions.collect(snap, names=config["names"])
    args.key = workspace_key(snap)
    return jobs.run(args, config, snap, found, sync)


def cmd_token(args, config):
    """Gives a follower the Claude token this Mac's agent jobs sign in with there. A person types it: it's read without
    being shown, and goes only to that follower."""
    machine = target(args, config)
    if args.remove:
        token = None
    elif not sys.stdin.isatty():
        raise ValueError("run this yourself in a terminal: it asks for a token, which no session should handle")
    else:
        print("Run `claude setup-token` in another window, signed in to the account to use. Then paste the token here.")
        token = "".join(getpass.getpass("Token (not shown): ").split())  # a wrapped paste has line breaks in it
        if not token:
            raise ValueError("no token was given, so nothing changed")
    print("offload: token %s on %s" % (remote.call(machine, "setup", {"token": token}, timeout=60)["token"], machine))
    return 0


def cmd_docker(args, config):
    m = target(args, config)
    d = remote.call(m, "docker", {"action": args.action}, timeout=1600)["docker"]
    print("offload's Colima on %s: %s" % (m, d["text"]))
    print("Docker Desktop: " + ("running" if d["desktop"] else "not running"))
    return 0


def cmd_status(args, config):
    m = target(args, config, args.job)
    now = remote.call(m, "status", {"job": args.job})["job"]
    if now.get("note"):
        print("offload: " + now["note"])
    print("offload: job=%s state=%s exit=%s on=%s" % (args.job, now["state"], now.get("exit", "-"), m))
    return 0


def cmd_logs(args, config):
    print(remote.call(target(args, config, args.job), "logs", {"job": args.job, "lines": args.lines})["text"])
    return 0


def cmd_fetch(args, config):
    dest = jobs.fetch(target(args, config, args.job), args.job, args.out)
    print("offload: results are in " + dest)
    jobs.agent_results(dest)
    return 0


def cmd_cancel(args, config):
    now = remote.call(target(args, config, args.job), "cancel", {"job": args.job})["job"]
    print("offload: " + ("asked job %s to stop; check it with: offload status %s" % (args.job, args.job)
                         if now["state"] == "running" else "job %s isn't running (%s)" % (args.job, now["state"])))
    return 0


def cmd_release(args, config):
    """Releasing is done on the other Mac itself, by someone who has checked it: never from here."""
    m = target(args, config, args.job)
    worker = "/usr/bin/python3 -I \"$(ls -t ~/offload/bin/worker-*.py | head -1)\""
    if m in transport.own_users():  # never the worker a leader put there, run by the owner
        worker = "sudo -H -u %s /usr/bin/python3 -I /Applications/Fleet.app/Contents/Resources/offload/worker.py" % transport.OWN_USER
    raise ValueError("release job %s on %s itself, after checking that nothing from it is left (see the README):\n"
                     "  %s release --here %s" % (args.job, m, worker, args.job))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="offload", description="Run background work on another fleet Mac.")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("setup", help="install or check the tools on the other Mac")
    p.add_argument("--check", action="store_true", help="only report; install no tools")
    p.add_argument("--on", metavar="NAME", help="one follower; without it, every follower in turn")
    p.set_defaults(run=cmd_setup)
    p = sub.add_parser("sync-instructions", help="copy CLAUDE.md and other instruction files to the other Mac")
    p.add_argument("--cwd", help="also copy this folder's repo, so Claude can be opened in it there")
    p.add_argument("--check", action="store_true", help="only compare; copy no files")
    p.add_argument("--on", metavar="NAME", help="one follower; without it, every follower in turn")
    p.set_defaults(run=cmd_sync)
    needs = dict(type=lambda t: [n for n in t.split(",") if n], default=[], metavar="TOOL,TOOL",
                 help="tools it must have: node, go, uv, python, java, xcodegen, xcode, xcode-MAJOR (such as xcode-27), "
                      "ios, ui (on-screen tests), jq or docker")
    p = sub.add_parser("check", help="where a heavy job should run now: here, the other Mac, or wait")
    p.add_argument("--needs", **needs)
    p.add_argument("--there", action="store_true",
                   help="only ask whether the other Mac would take the job now, whatever this Mac's load")
    p.set_defaults(run=cmd_check)
    p = sub.add_parser("quiet", help="this Mac's quiet periods")
    actions = p.add_subparsers(dest="action", required=True)
    a = actions.add_parser("add")
    a.add_argument("--start", required=True, metavar="'YYYY-MM-DD HH:MM'")
    end = a.add_mutually_exclusive_group(required=True)
    end.add_argument("--end", metavar="'YYYY-MM-DD HH:MM'")
    end.add_argument("--until-cleared", action="store_true")
    a.add_argument("--mode", required=True, choices=("light", "none"),
                   help="light: jobs may run, with copies up to 5 MB. none: nothing is copied to or from this Mac")
    a.add_argument("--owner", required=True)
    a.add_argument("--reason", required=True)
    actions.add_parser("list")
    a = actions.add_parser("clear")
    a.add_argument("id")
    a.add_argument("--owner", required=True)
    p.set_defaults(run=cmd_quiet)
    p = sub.add_parser("run", help="run a command on the other Mac and wait for it")
    p.add_argument("--cwd", default=".")
    p.add_argument("--node")
    p.add_argument("--needs", **needs)
    p.add_argument("--timeout", default="30m")
    p.add_argument("--output", action="append", default=[], metavar="GLOB", help="files to bring back (can be repeated)")
    p.add_argument("--out", help="where results go; never inside a git worktree")
    p.add_argument("--clean", action="store_true", help="start with an empty workspace")
    p.add_argument("--on", metavar="NAME", help="the follower to use; without it, the one with the most room that would take it")
    p.add_argument("--forward", type=int, metavar="PORT",
                   help="let the job reach this Mac's 127.0.0.1:PORT at the same port on the follower, while it's "
                        "followed. The port must be in forwards in the config, and the link must allow it")
    # Fleet's own test job in a link's setup and updates: its owner's limits don't stop it, and it must be short.
    p.add_argument("--fleet-check", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("command_argv", nargs=argparse.REMAINDER, metavar="-- COMMAND")
    p.set_defaults(run=cmd_run)
    p = sub.add_parser("agent", help="run Claude on the other Mac on a copy of this repo; brings back a report and a patch")
    p.add_argument("--cwd", default=".")
    p.add_argument("--prompt-file", required=True, metavar="FILE", help="the task, or - to read it from stdin")
    p.add_argument("--needs", **needs)
    p.add_argument("--timeout", default="60m")
    p.add_argument("--budget", type=float, default=5.0, help="about how much it may spend, in US dollars (at most 20)")
    p.add_argument("--model", choices=sorted(AGENT_MODELS), default="sonnet")
    p.add_argument("--on", metavar="NAME", help="the follower to use; without it, the one with the most room that would take it")
    p.add_argument("--out", help="where results go; never inside a git worktree")
    p.add_argument("--clean", action="store_true", help="start with an empty workspace")
    p.set_defaults(run=cmd_agent)

    p = sub.add_parser("token", help="set the Claude token this Mac's agent jobs use on a follower; run it yourself in a terminal")
    p.add_argument("--on", metavar="NAME", help="the follower; needed when there are several")
    p.add_argument("--remove", action="store_true", help="delete the one that's there")
    p.set_defaults(run=cmd_token)
    p = sub.add_parser("docker", help="offload's own Colima on the other Mac")
    p.add_argument("action", choices=("start", "stop", "status"))
    p.add_argument("--on", metavar="NAME", help="the follower; needed when there's more than one")
    p.set_defaults(run=cmd_docker)
    for name, run, text in (("status", cmd_status, "how a job is doing"), ("logs", cmd_logs, "the end of a job's log"),
                            ("fetch", cmd_fetch, "save a finished job's log and outputs"),
                            ("cancel", cmd_cancel, "stop a job")):
        p = sub.add_parser(name, help=text)
        p.add_argument("job")
        p.add_argument("--on", metavar="NAME", help="the follower it ran on, if this Mac has no record of it")
        if name == "logs":
            p.add_argument("--lines", type=int, default=80)
        if name == "fetch":
            p.add_argument("--out")
        p.set_defaults(run=run)
    p = sub.add_parser("release", help="say how to unblock what a job used, on the other Mac itself")
    p.add_argument("job")
    p.add_argument("--on", metavar="NAME", help="the follower it ran on, if this Mac has no record of it")
    p.add_argument("--checked", action="store_true", help=argparse.SUPPRESS)
    p.set_defaults(run=cmd_release)
    args = parser.parse_args(argv)
    try:
        config = load_config()
        transport.SETTINGS.update(config["connection"])
        transport.CONNECTIONS.clear()
        transport.CONNECTIONS.update(config["followers"])
        remote.LEADER = leader_name(config)
        return args.run(args, config)
    except (remote.Failed, local.Quiet, snapshot.Refused, transport.NoHost, ValueError) as e:
        if args.command in ("run", "agent"):
            print("offload: %s\noffload: job=none state=refused exit=75" % e)
        else:
            print("offload: %s" % e, file=sys.stderr)
        return 75
