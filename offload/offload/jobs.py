"""Starting, following and fetching jobs. A job runs on the other Mac whether or not this is connected."""
import fcntl
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

from . import local, remote

RECONNECT = 30 * 60
SILENT = 60  # follow says something every 15 seconds
NODES = ("22.23.3", "24.22.2")  # the first that fits is used
MAX_FETCH = 600 * 10**6


def say(text):
    print("offload: " + text, flush=True)


# ---- which follower each job went to ----

INDEX = "~/.config/offload/jobs.json"
KEEP = 7 * 86400  # followers remove finished jobs after 7 days


def _index(path):
    try:
        with open(path) as f:
            saved = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(saved, dict):
        return {}
    return {j: e for j, e in saved.items() if isinstance(e, dict) and isinstance(e.get("machine"), str)
            and isinstance(e.get("at"), (int, float))}


def remember(job, machine, path=None, now=None):
    """Saves which follower a job went to, so status, fetch and cancel find it by its id alone."""
    path, now = os.path.expanduser(path or INDEX), time.time() if now is None else now
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with os.fdopen(os.open(path + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # two runs at once each keep the other's job
        jobs = {j: e for j, e in _index(path).items() if now - e["at"] < KEEP}
        jobs[job] = {"machine": machine, "at": now}
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".jobs.")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(jobs, f, indent=1, sort_keys=True)
            os.replace(tmp, path)  # mkstemp made it 0600
        except BaseException:
            os.unlink(tmp)
            raise


def where(job, path=None):
    """The follower a job went to, or None if this Mac didn't save it."""
    entry = _index(os.path.expanduser(path or INDEX)).get(job)
    return entry["machine"] if entry else None


# ---- what to run ----

def parse_timeout(text):
    m = re.match(r"(\d+)([smh])\Z", text)
    seconds = int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)] if m else 0
    if not 0 < seconds <= 4 * 3600:
        raise ValueError("--timeout must be like 90s, 30m or 2h, and 4 hours at most")
    return seconds


def version(text):
    """[22], [22, 5] or [22, 5, 1] from a full or partial version, or None."""
    m = re.match(r"v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?\Z", text)
    return [int(p) for p in m.groups() if p and p.isdigit()] if m else None


def satisfies(node, wanted):
    """Whether a full version fits an engines range. Raises ValueError for a range it doesn't understand."""
    have = version(node)
    for option in wanted.split("||"):
        option = re.sub(r"([<>=^~]+)\s+", r"\1", option.strip())
        if option in ("", "*"):
            return True
        fits = True
        for part in option.split():
            m = re.match(r"(>=|<=|>|<|=|\^|~)?(.+)\Z", part)
            v = version(m.group(2))
            if not v:
                raise ValueError(part)
            op, full, same = m.group(1) or "=", v + [0] * (3 - len(v)), have[:len(v)]
            if op == "^" and v[0] == 0:
                raise ValueError(part)
            fits = fits and {"=": same == v, ">=": have >= full, "<": have < full, ">": same > v, "<=": same <= v,
                             "^": have[0] == v[0] and have >= full,
                             "~": have[:min(len(v), 2)] == v[:2] and have >= full}[op]
        if fits:
            return True
    return False


def pick_node(snap, sub, asked=None):
    """The pinned Node to use: --node, then the nearest .nvmrc, then the nearest engines, then the first."""
    def choose(text, where, fits):
        for node in NODES:
            if fits(node):
                return node
        raise ValueError("%s asks for Node %s, but only %s are installed there" % (where, text, " and ".join(NODES)))

    def exact(text, where):
        v = version(text)
        if not v:
            raise ValueError("%s asks for Node %s, which isn't understood; use --node" % (where, text))
        return choose(text, where, lambda node: version(node)[:len(v)] == v)

    if asked:
        return exact(asked, "--node")
    folders = [sub]
    while folders[-1]:
        folders.append(os.path.dirname(folders[-1]))
    for d in folders:
        path = os.path.join(d, ".nvmrc")
        if path in snap.data:
            return exact(snap.data[path].decode("utf-8", "replace").strip(), path)
    for d in folders:
        path = os.path.join(d, "package.json")
        if path in snap.data:
            try:
                wanted = json.loads(snap.data[path]).get("engines", {}).get("node")
                if wanted:
                    return choose(wanted, path, lambda node: satisfies(node, wanted))
            except (AttributeError, TypeError):
                raise ValueError("%s isn't understood; use --node" % path)
            except ValueError as e:
                raise e if "installed there" in str(e) else ValueError(
                    "the Node version in %s isn't understood (%s); use --node" % (path, e))
    return NODES[0]


def out_folder(out):
    """Where results go. Never inside a git worktree."""
    full = os.path.realpath(os.path.expanduser(out or "~/.cache/offload/jobs"))
    d = full
    while True:
        if os.path.lexists(os.path.join(d, ".git")):
            raise ValueError("results can't go inside a git worktree (%s)" % d)
        if os.path.dirname(d) == d:
            return full
        d = os.path.dirname(d)


# ---- starting and following ----

def unknown(job, note):
    return {"job": job, "state": "unknown", "exit": 70, "note": note}


def start(machine, req, sleep=time.sleep, clock=time.time):
    """Starts the job. Trying again is safe: the worker runs each id once."""
    end, delay, tried = clock() + RECONNECT, 5, False
    while True:
        try:
            return remote.call(machine, "start", req, timeout=120)["job"]
        except remote.Lost as e:
            tried = True
            if clock() + delay > end:
                return unknown(req["job"], "the connection was lost while it was starting: %s" % e)
            say("connection lost while starting; trying again in %d s" % delay)
            sleep(delay)
            delay = min(60, delay * 2)
        except (remote.Failed, local.Quiet) as e:
            if tried:
                return unknown(req["job"], "it may have started, but that can't be checked: %s" % e)
            return {"job": req["job"], "state": "refused", "exit": 75, "note": str(e)}


class ForwardFailed(Exception):
    """The follower couldn't listen on the forwarded port: something there already uses it."""


def closed(port):
    return "; this Mac's port %d is no longer shared with it, so what the job reaches there fails" % port if port else ""


def follow(machine, job, sleep=time.sleep, clock=time.time, forward=None):
    """Waits for the job to end, reconnecting when needed. Disconnects for a quiet period that allows nothing.
    With forward, each connection shares that port of this Mac with the job (see transport.forward_options)."""
    heard, delay, shown, first = clock(), 5, 0, True
    while True:
        mode, why = local.quiet_now(margin=local.MARGIN)
        if mode == "none":
            return unknown(job, "disconnected for a quiet period, and the job keeps running: %s%s" % (why, closed(forward)))
        try:
            for now in listen(machine, job, forward):
                heard, delay = clock(), 5
                if now["state"] == "missing":
                    return unknown(job, "the other Mac has no record of it")
                if now["state"] != "running":
                    return now
                if clock() - shown >= 60:
                    shown = clock()
                    note = "; " + now["note"] if now.get("note") else ""
                    say("job=%s running, log %d KB%s" % (job, now["log_size"] // 1024, note))
        except ForwardFailed as e:
            return give_up(machine, job, str(e), first)
        first = False
        if local.quiet_now(margin=local.MARGIN)[0] == "none":
            continue
        if clock() - heard + delay > RECONNECT:
            return unknown(job, "the connection was lost for too long" + closed(forward))
        say("connection lost, and the job keeps running; reconnecting in %d s" % delay)
        sleep(delay)
        delay = min(60, delay * 2)


def give_up(machine, job, why, first):
    """Cancels a job whose port couldn't be shared. On the first connection its command hasn't started: it waits
    for the port first (worker.py wait_for_tunnel). After that, it may have."""
    try:
        remote.call(machine, "cancel", {"job": job})
    except (remote.Failed, local.Quiet) as e:
        return unknown(job, "%s, and it couldn't be cancelled (%s); cancel it: offload cancel %s" % (why, e, job))
    if first:
        return {"job": job, "state": "refused", "exit": 75, "note": why + "; it was cancelled before its command started"}
    return {"job": job, "state": "failed", "exit": 75, "note": why + " when reconnecting, so it was cancelled"}


FORWARD_FAILED = b"remote port forwarding failed"


def listen(machine, job, forward=None):
    """Yields what one connection reports. Ends when it drops, goes silent or a quiet period starts. Raises
    ForwardFailed if the follower couldn't listen on the forwarded port."""
    err = tempfile.TemporaryFile() if forward else subprocess.DEVNULL
    p = remote.popen(machine, "follow", forward=forward, stderr=err)
    try:
        p.stdin.write(remote.frame({"job": job}))
        p.stdin.close()
        buffer, last = b"", time.time()
        while time.time() - last < SILENT and local.quiet_now(margin=local.MARGIN)[0] != "none":
            if not select.select([p.stdout], [], [], 1)[0]:
                continue
            data = os.read(p.stdout.fileno(), 65536)
            if not data:
                return
            last, buffer = time.time(), buffer + data
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                try:
                    reply = json.loads(line)
                except ValueError:
                    return
                if not reply.get("ok"):
                    return
                yield reply["job"]
    except OSError:
        return
    finally:
        stop(p)
        if forward:
            err.seek(0)
            said = err.read(4096)
            err.close()
            if FORWARD_FAILED in said:
                raise ForwardFailed("%s refused to listen on 127.0.0.1:%d for the job: the port may be in use there, "
                                    "or the link may not allow it (see the link's ports on Fleet's dashboard)"
                                    % (machine, forward))


def stop(p):
    """Ends our own ssh process."""
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
    p.wait()
    p.stdout.close()


# ---- results ----

def fetch(machine, job, out):
    """Saves the log and outputs in out/<job>, which must not exist yet. Returns that folder."""
    dest = os.path.join(out_folder(out), job)
    if os.path.lexists(dest):
        return dest
    now = remote.call(machine, "status", {"job": job})["job"]
    if now["state"] in ("missing", "running"):
        raise remote.Failed("job %s is %s" % (job, now["state"]))
    local.guard(now["fetch_size"])
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=".fetch-", dir=os.path.dirname(dest))
    p = remote.popen(machine, "fetch", stderr=subprocess.DEVNULL)
    try:
        p.stdin.write(remote.frame({"job": job}))
        p.stdin.close()
        reply = json.loads(p.stdout.readline() or b"{}")
        if not reply.get("ok"):
            raise remote.Failed(reply.get("error") or "the connection was lost")
        unpack(p.stdout, tmp)
        p.stdout.read()
        if p.wait(30):
            raise remote.Lost("the connection was lost while fetching")
        with open(os.path.join(tmp, "job.json"), "w") as f:
            json.dump(reply["job"], f, indent=1)
        try:
            os.rename(tmp, dest)
        except OSError:
            # `run` and `fetch` can get the same job's results at once. The first one's are already whole:
            # a folder only gets this name once it is.
            if not os.path.isfile(os.path.join(dest, "job.json")) or os.path.islink(dest):
                raise
    except (OSError, ValueError, tarfile.TarError, EOFError, subprocess.TimeoutExpired) as e:
        raise remote.Failed("couldn't fetch the results: %s" % e)
    finally:
        stop(p)
        shutil.rmtree(tmp, ignore_errors=True)
    return dest


def unpack(stream, folder):
    """Unpacks regular files only, into a new folder of ours. Nothing in it can be a link."""
    total = 0
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        for m in tar:
            parts = m.name.split("/")
            total += m.size
            if not m.isreg() or any(p in ("", ".", "..") for p in parts) or total > MAX_FETCH \
                    or (m.name != "log.txt" and (parts[0] != "outputs" or len(parts) < 2)):
                raise ValueError("unexpected file in the results: %r" % m.name)
            full = os.path.join(folder, *parts)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "xb") as out:
                shutil.copyfileobj(tar.extractfile(m), out)


def report(machine, now, out, omitted=()):
    """Prints how a job ended, ending with the line that decides. Returns the exit code."""
    job, state = now["job"], now["state"]
    if state not in ("refused", "unknown") or now.get("log_size"):
        try:
            text = remote.call(machine, "logs", {"job": job, "lines": 80})["text"]
            print("\n".join("".join(c if c.isprintable() or c == "\t" else "?" for c in line)
                            for line in re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text).splitlines()), flush=True)
            dest = fetch(machine, job, out)
            say("results are in %s" % dest)
            agent_results(dest)
        except (remote.Failed, local.Quiet) as e:
            say("couldn't get the results (try: offload fetch %s): %s" % (job, e))
    if now.get("chip"):
        say("it ran on %s (%s)" % (machine, now["chip"]))
    if now.get("note"):
        say(now["note"])
    if omitted and state == "failed":
        say("%d likely secrets were left out of the copy, which may be why it failed" % len(omitted))
    if state == "unknown":
        say("this isn't a pass. Check again later: offload status %s (to stop it: offload cancel %s)" % (job, job))
    say("job=%s state=%s exit=%d on=%s" % (job, state, now.get("exit", 70), machine))
    return now.get("exit", 70)


def agent_results(dest):
    """Says where an agent's report and patch are, if this job was an agent's."""
    folder = os.path.join(dest, "outputs", "agent")
    if not os.path.isdir(folder):
        return
    for label, name in (("report", "report.md"), ("patch", "agent.patch"), ("changed files", "changed.txt")):
        full = os.path.join(folder, name)
        if os.path.isfile(full):
            say("agent %s: %s" % (label, full))
    say("read the report and the patch before applying it: git apply --check PATCH, then git apply PATCH, and run "
        "the tests here")


def run(args, config, snap, found, sync):
    """Copies, starts and follows one job. args.command_argv is what to run."""
    machine, job = config["machine"], secrets.token_hex(6)
    refuse = lambda note: report(machine, {"job": job, "state": "refused", "exit": 75, "note": note}, None)
    try:
        out = out_folder(args.out)
        timeout = parse_timeout(args.timeout)
        sub = os.path.relpath(os.path.realpath(args.cwd), snap.root)
        sub = "" if sub == "." else sub
        node = pick_node(snap, sub, args.node)
        for path, why in snap.omitted:
            print("left out: %s (%s)" % (path, why), file=sys.stderr, flush=True)
        fleet = {"fleet_check": True} if getattr(args, "fleet_check", False) else {}
        check = remote.call(machine, "machine", dict(fleet, needs=args.needs, limits=config["remote"]))
        if check["refusals"]:
            return refuse("; ".join(check["refusals"]))
        result, _, above = sync(machine, snap, found, False, args.clean)
        wrong = [p for paths in result.values() for p in paths]
        if wrong:
            return refuse("%d files still differ after copying, such as %s" % (len(wrong), wrong[0]))
    except (remote.Failed, local.Quiet, ValueError) as e:
        return refuse(str(e))
    sha = lambda data: hashlib.sha256(data).hexdigest()
    req = {"job": job, "key": args.key, "rel": snap.rel, "sub": sub, "argv": args.command_argv, "manifest": snap.manifest,
           "parents": above, "user": {p: sha(d) for p, d in found.user.items()}, "needs": args.needs,
           "limits": config["remote"], "timeout": timeout, "outputs": args.output, "node": node,
           "info": {"head": snap.head, "digest": snap.digest(), "omitted": snap.omitted, "skipped": snap.skipped,
                    "instructions": {"~/.claude": sorted(found.user), "parents": sorted(found.parents),
                                     "repo": sorted(found.repo)}}}
    req.update(fleet)
    agent = getattr(args, "agent", None)
    if agent is not None:
        req["agent"] = agent
    forward = getattr(args, "forward", None)
    if forward is not None:
        req["forward"] = forward

    def stopped(*_):
        raise KeyboardInterrupt

    old = signal.signal(signal.SIGTERM, stopped)
    say("job=%s starting on %s (Node %s, limit %s)" % (job, machine, node, args.timeout))
    try:
        remember(job, machine)
        now = start(machine, req)
        if now["state"] == "running":
            now = follow(machine, job, forward=forward)
        return report(machine, now, out, snap.omitted)
    except KeyboardInterrupt:
        say("stopped following. If the job started, it keeps running until it ends or reaches its limit")
        say("to stop it: offload cancel %s" % job)
        say("job=%s state=unknown exit=70 on=%s" % (job, machine))
        return 70
    finally:
        signal.signal(signal.SIGTERM, old)
