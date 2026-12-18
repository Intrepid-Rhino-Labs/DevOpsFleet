"""This Mac's side of the decision: whether it's busy, and whether it's in a quiet period."""
import contextlib
import fcntl
import json
import os
import re
import secrets
import subprocess
import tempfile
import time

QUIET = "~/.config/offload/quiet.json"
SWAP = "~/.cache/offload/swap.json"
SWAP_WINDOW = 600
SWAP_NOISE_MB = 1
LIGHT_BYTES = 5 * 1024 * 1024
MARGIN = 120  # nothing new is sent this close to a period that allows none


class Quiet(Exception):
    """A quiet period doesn't allow this."""


# ---- load ----

def find(argv, pattern):
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(pattern, p.stdout.decode("utf-8", "replace")) if p.returncode == 0 else None
    return float(m.group(1)) if m else None


def swap_used():
    return find(["/usr/sbin/sysctl", "-n", "vm.swapusage"], r"used = ([\d.]+)M")


def readings():
    """Each is None if it can't be read."""
    return {"pressure": find(["/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level"], r"^(\d+)"),
            "memory_free": find(["/usr/bin/memory_pressure", "-Q"], r"free percentage: (\d+)%"),
            "load": os.getloadavg()[0], "swap_rising": swap_rising()}


def swap_rising(path=SWAP, read=swap_used, sleep=time.sleep, clock=time.time):
    """Whether more swap is used than at any reading from the last 10 minutes. None if it can't be read."""
    path = os.path.expanduser(path)
    try:
        with open(path) as f:
            saved = [(float(t), float(used)) for t, used in json.load(f)]
    except (OSError, ValueError, TypeError):
        saved = []
    saved = [(t, used) for t, used in saved if 0 <= clock() - t <= SWAP_WINDOW]
    if not saved:
        first = read()
        if first is None:
            return None
        saved = [(clock(), first)]
        sleep(5)
    now = read()
    if now is None:
        return None
    with contextlib.suppress(OSError):  # not being able to save it doesn't change this answer
        write(path, saved[-200:] + [(clock(), now)])
    return now > min(used for _, used in saved) + SWAP_NOISE_MB


def busy(now, limits):
    """Why this Mac is under heavy load. Empty means it isn't."""
    why = []
    for name, over, text in (("pressure", lambda v: v > limits["pressure"], "memory pressure is %d"),
                             ("memory_free", lambda v: v < limits["memory_free"], "free memory is %d%%"),
                             ("load", lambda v: v >= limits["load"], "load is %.1f"),
                             ("swap_rising", lambda v: v, "swap rose in the last 10 minutes")):
        value = now[name]
        if value is None:
            why.append("%s can't be read" % name.replace("_", " "))
        elif over(value):
            why.append(text % value if "%" in text else text)
    return why


# ---- quiet periods ----

def write(path, value):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w") as f:
        json.dump(value, f, indent=1)
    os.replace(tmp, path)


def read_quiet(path=None):
    """Every saved period. Raises ValueError if the file can't be trusted."""
    try:
        with open(os.path.expanduser(path or QUIET)) as f:
            periods = json.load(f)
    except FileNotFoundError:
        return []
    except OSError as e:
        raise ValueError(str(e))
    for p in periods if isinstance(periods, list) else [None]:
        number = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)
        if not (isinstance(p, dict) and number(p.get("start")) and "end" in p and (p["end"] is None or number(p["end"]))
                and p.get("mode") in ("light", "none") and all(isinstance(p.get(k), str) for k in ("id", "owner", "reason"))):
            raise ValueError("a saved period isn't valid")
    return periods


def quiet_now(now=None, margin=0, path=None):
    """(mode, why): mode is None, "light" or "none". A file that can't be read means "none"."""
    now = time.time() if now is None else now
    try:
        periods = read_quiet(path)
    except ValueError as e:
        return "none", "the quiet periods can't be read (%s)" % e
    found = None
    for p in periods:
        early = margin if p["mode"] == "none" else 0
        if p["start"] - early <= now and (p["end"] is None or now < p["end"]):
            if found is None or p["mode"] == "none":
                found = p
    if not found:
        return None, ""
    return found["mode"], "%s (%s, until %s)" % (found["reason"], found["owner"],
                                                  show(found["end"]) if found["end"] else found["owner"] + " clears it")


def guard(size=0):
    """Raises Quiet if sending or fetching this much isn't allowed now."""
    mode, why = quiet_now(margin=MARGIN)
    if mode == "none":
        raise Quiet("quiet period, nothing may be copied to or from this Mac: " + why)
    if mode == "light" and size > LIGHT_BYTES:
        raise Quiet("quiet period, only copies up to 5 MB are allowed and this is %.1f MB: %s" % (size / 1048576, why))


@contextlib.contextmanager
def changing(path=None):
    path = os.path.expanduser(path or QUIET)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        periods = read_quiet(path)
        yield periods
        write(path, periods)


def add_quiet(start, end, mode, owner, reason, path=None):
    if end is not None and end <= start:
        raise ValueError("the end must be after the start")
    period = {"id": secrets.token_hex(3), "start": start, "end": end, "mode": mode, "owner": owner, "reason": reason}
    with changing(path) as periods:
        periods.append(period)
    return period


def clear_quiet(period_id, owner, path=None):
    with changing(path) as periods:
        match = [p for p in periods if p["id"] == period_id]
        if not match:
            raise ValueError("there's no quiet period %s" % period_id)
        if match[0]["owner"] != owner:
            raise ValueError("%s belongs to %s, so only they or this Mac's owner can say it's over" % (period_id, match[0]["owner"]))
        periods.remove(match[0])


def parse_time(text):
    return time.mktime(time.strptime(text, "%Y-%m-%d %H:%M"))


def show(t):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))


# ---- the answer ----

def decide_there(quiet, remote):
    """(answer, reasons) for the other Mac alone, whatever this Mac's load: "there" or "refused"."""
    mode, quiet_why = quiet
    if mode == "none":
        return "refused", ["quiet period: " + quiet_why]
    refused = remote()
    if refused:
        return "refused", ["the other Mac would refuse it: " + r for r in refused]
    return "there", []


def decide(busy_why, quiet, remote):
    """(answer, reasons). remote() says why the other Mac would refuse, and is only asked when it's needed."""
    mode, quiet_why = quiet
    why = list(busy_why) + (["quiet period: " + quiet_why] if mode else [])
    if not why:
        return "here", []
    if mode == "none":
        return "wait", why
    refused = remote()
    if refused:
        return "wait", why + ["the other Mac would refuse it: " + r for r in refused]
    return "there", why
