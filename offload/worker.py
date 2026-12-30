#!/usr/bin/python3 -I
"""Runs on the machine that does the work. One file, standard library only (Python 3.9).

`plan` says which files are needed, `apply` puts them in place, and `parents` does the same for instruction files
above the repo. `user` syncs ~/.claude's instruction files, `compare` checks everything and changes nothing, and
`setup` installs the pinned tools, and `docker` starts, stops or checks offload's own Colima. Each reads a framed JSON request on stdin (for `apply` and `parents`, a tar
follows) and prints one line of JSON.

`start` runs a job that outlives the connection, `follow` prints a line of JSON about it every few seconds until it
ends, and `status`, `logs`, `cancel` and `fetch` (a line of JSON, then a tar) act on one job. `machine` says whether
this Mac would accept a job.
"""
import base64
import ctypes
import errno
import fcntl
import glob
import hashlib
import json
import os
import re
import resource
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = os.path.expanduser("~/offload")
MARKER = ".offload-workspace"
MAX_REQUEST = 64 * 1024 * 1024


class Refused(Exception):
    pass


# ---- paths ----

def check_path(path):
    parts = path.split("/") if isinstance(path, str) else [""]
    if "\0" in path or any(p in ("", ".", "..") or p.lower() == ".git" for p in parts):
        raise Refused("unsafe path: %r" % (path,))
    return path


def check_manifest(manifest):
    if not isinstance(manifest, dict):
        raise Refused("the manifest isn't valid")
    for path, e in manifest.items():
        check_path(path)
        if e.get("type") == "file":
            if e.get("mode") not in (0o644, 0o755) or not re.match(r"[0-9a-f]{64}\Z", e.get("sha256", "")):
                raise Refused("bad manifest entry: %r" % path)
        elif e.get("type") == "link":
            to = os.path.normpath(os.path.join(os.path.dirname(path), e.get("target") or "/"))
            if os.path.isabs(to) or to == ".." or to.startswith("../"):
                raise Refused("link out of the workspace: %r" % path)
        else:
            raise Refused("bad manifest entry: %r" % path)
        while "/" in path:
            path = path.rsplit("/", 1)[0]
            if path in manifest:
                raise Refused("%r is both a file and a folder" % path)
    return manifest


def parent_ok(src, path, create=False):
    """True when every folder above path is a real folder. Refuses anything else that's in the way."""
    d = src
    for part in path.split("/")[:-1]:
        d = os.path.join(d, part)
        try:
            st = os.lstat(d)
        except FileNotFoundError:
            if not create:
                return False
            os.mkdir(d, 0o755)
            continue
        if not stat.S_ISDIR(st.st_mode):
            raise Refused("%r isn't a folder in the workspace (use --clean)" % os.path.relpath(d, src))
    return True


# ---- comparing and applying ----

def matches(src, path, entry):
    full = os.path.join(src, path)
    try:
        if not parent_ok(src, path):
            return False
    except Refused:
        return False  # apply may be about to remove what's in the way; put() refuses if it can't
    try:
        st = os.lstat(full)
    except FileNotFoundError:
        return False
    if entry["type"] == "link":
        return stat.S_ISLNK(st.st_mode) and os.readlink(full) == entry["target"]
    if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != entry["mode"] or st.st_size != entry["size"]:
        return False
    h = hashlib.sha256()
    with os.fdopen(os.open(full, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest() == entry["sha256"]


def differing(src, manifest):
    return sorted(p for p, e in manifest.items() if not matches(src, p, e))


def remove_old(src, old, new):
    """Removes what the last manifest had and this one doesn't, and the folders that leaves empty."""
    for path in sorted(set(old) - set(new), reverse=True):
        check_path(path)
        try:
            if not parent_ok(src, path):
                continue
        except Refused:
            continue  # a job replaced its folder, so this isn't our file; verifying catches what matters
        full = os.path.join(src, path)
        try:
            if stat.S_ISDIR(os.lstat(full).st_mode):
                continue
            os.unlink(full)
        except FileNotFoundError:
            continue
        d = os.path.dirname(path)
        while d:
            try:
                os.rmdir(os.path.join(src, d))
            except OSError:
                break
            d = os.path.dirname(d)


def put(src, staged, path):
    parent_ok(src, path, create=True)
    full = os.path.join(src, path)
    if os.path.isdir(full) and not os.path.islink(full):
        raise Refused("%r is a folder in the workspace (use --clean)" % path)
    os.replace(staged, full)


def apply(work, src, manifest, tar_stream, record="manifest.json"):
    """Makes src match manifest. Files that were never in a manifest, such as node_modules, stay."""
    check_manifest(manifest)
    record = os.path.join(work, record)
    old = read_json(record) or {}
    # Until this finishes, the record names both sets, so a cut-off copy can still be cleaned up.
    write_json(record, dict(old, **manifest))
    remove_old(src, old, manifest)
    staged = os.path.join(work, "incoming")
    done = set()
    try:
        with tarfile.open(fileobj=tar_stream, mode="r|") as tar:
            for m in tar:
                entry = manifest.get(check_path(m.name))
                if not m.isreg() or not entry or entry["type"] != "file" or m.name in done \
                        or m.size != entry["size"]:
                    raise Refused("unexpected file in the copy: %r" % m.name)
                done.add(m.name)
                h = hashlib.sha256()
                with open(staged, "wb") as out:
                    data = tar.extractfile(m)
                    for block in iter(lambda: data.read(1 << 20), b""):
                        h.update(block)
                        out.write(block)
                if h.hexdigest() != entry["sha256"]:
                    raise Refused("%r was damaged in the copy" % m.name)
                os.chmod(staged, entry["mode"])
                put(src, staged, m.name)
    except (tarfile.TarError, EOFError) as e:
        raise Refused("the copy was cut off: %s" % e)
    finally:
        if os.path.lexists(staged):
            os.unlink(staged)
    for path, entry in sorted(manifest.items()):
        if entry["type"] == "link" and not matches(src, path, entry):
            os.symlink(entry["target"], staged)
            try:
                put(src, staged, path)
            finally:
                if os.path.lexists(staged):
                    os.unlink(staged)
    wrong = differing(src, manifest)
    if wrong:
        raise Refused("%d files don't match after the copy, such as %r" % (len(wrong), wrong[0]))
    write_json(record, manifest)


# ---- workspaces ----

def read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def write_json(path, value):
    tmp = "%s.%d" % (path, os.getpid())
    with open(tmp, "w") as f:
        json.dump(value, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def clean_workspace(work):
    """Removes everything copied or made in a workspace. The caller holds its lock."""
    for name in os.listdir(work):
        full = os.path.join(work, name)
        if name in ("lock", MARKER):
            continue
        if os.path.isdir(full) and not os.path.islink(full):
            shutil.rmtree(full)
        else:
            os.unlink(full)


def open_workspace(key, rel, root=None):
    """(workspace folder, source folder, lock). Refused while another job has the workspace."""
    root = root or ROOT
    if not re.match(r"[0-9a-f]{16}\Z", key):
        raise Refused("bad workspace key")
    check_path(rel)
    work = os.path.join(root, "work", key)
    os.makedirs(work, mode=0o700, exist_ok=True)
    if os.path.realpath(work) != os.path.join(os.path.realpath(root), "work", key):
        raise Refused("the workspace is behind a symlink")
    lock = open(os.path.join(work, "lock"), "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        raise Refused("the workspace is in use")
    try:
        same = os.path.samestat(os.fstat(lock.fileno()), os.stat(lock.name))
    except FileNotFoundError:
        same = False
    if not same:  # cleanup removed it between opening and locking
        lock.close()
        raise Refused("the workspace was just cleaned up; try again")
    unsafe = blocked(root, key=key)
    if unsafe:
        lock.close()
        raise Refused(unsafe)
    os.utime(lock.name)  # when it was last used
    with open(os.path.join(work, MARKER), "w") as f:
        f.write(rel + "\n")
    src = os.path.join(work, rel)
    parent_ok(work, rel + "/x", create=True)
    return work, src, lock


# ---- several leaders ----
#
# A follower may serve several leaders, one of them primary: its instruction files go in ~/.claude, as if it were the
# only one. Each other leader's go in a folder of its own, and so do its copies: two leaders can have a repo at the
# same path. Every request names its leader. That keeps them apart; it doesn't protect them from each other, as any
# leader can run anything as this user.

PRIMARY = "primary"  # in root: the primary leader's name, written by Fleet. Without it, whoever asks is the only leader.
LEADER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\Z")


def shared_leader(leader, root=None):
    """The leader's name if it's one of the others, or "" if it's the primary one or doesn't say who it is."""
    if leader is None:
        return ""  # an offload from before this; Fleet doesn't let one share a follower
    if not isinstance(leader, str) or not LEADER.match(leader):
        raise Refused("bad leader name")
    try:
        with open(os.path.join(root or ROOT, PRIMARY)) as f:
            primary = f.read(200).strip()
    except FileNotFoundError:
        return ""
    except (OSError, ValueError) as e:
        raise Refused("the name of this Mac's primary leader can't be read: %s" % e)
    return "" if leader == primary else leader


def for_leader(req, root=None):
    """A request with the workspace and instructions of the leader that sent it."""
    req = dict(req, shared=shared_leader(req.get("leader"), root))
    if req["shared"] and "key" in req:
        if not isinstance(req["key"], str) or not re.match(r"[0-9a-f]{16}\Z", req["key"]):
            raise Refused("bad workspace key")
        req["key"] = hashlib.sha256(("%s:%s" % (req["shared"], req["key"])).encode()).hexdigest()[:16]
    return req


def leader_home(shared, root):
    """A leader's own folder, for all but the primary one."""
    return os.path.join(root, "leaders", shared)


def claude_home(shared, root=None, home=None):
    """Where a leader's ~/.claude instruction files are kept."""
    return (os.path.join(leader_home(shared, root or ROOT), "claude") if shared
            else os.path.join(home or os.path.expanduser("~"), ".claude"))


# ---- instruction files ----

INSTRUCTIONS = {"claude.md", "claude.local.md", "agents.md"}


def check_parents(parents, rel):
    """Parent files go in the folders above the repo, never in it."""
    check_manifest(parents)
    check_path(rel)
    for path, e in parents.items():
        if e["type"] != "file" or not path.startswith(rel.split("/")[0] + "/") or (path + "/").startswith(rel + "/"):
            raise Refused("not a parent instruction file: %r" % path)
    return parents


def strays(work, rel, parents, home):
    """Instruction files above the repo that weren't sent. Claude would load these too."""
    found = []
    sent = {p.lower() for p in parents}

    def look(d, inside):
        names = [(d, n) for n in (os.listdir(d) if os.path.isdir(d) else []) if n.lower() in INSTRUCTIONS]
        dot = os.path.join(d, ".claude")
        if os.path.isdir(dot) and os.path.realpath(dot) != os.path.join(os.path.realpath(home), ".claude"):
            names += [(dot, n) for n in os.listdir(dot) if n.lower() in ("claude.md", "agents.md")]
            for folder, _, files in os.walk(os.path.join(dot, "rules"), followlinks=False):
                names += [(folder, n) for n in files if n.lower().endswith(".md")]
        for folder, name in names:
            full = os.path.join(folder, name)
            if not inside or os.path.relpath(full, work).lower() not in sent:
                found.append(full)

    d = os.path.dirname(os.path.join(work, rel))
    while d != work:
        look(d, True)
        d = os.path.dirname(d)
    while True:
        look(d, False)
        if os.path.dirname(d) == d:
            return found
        d = os.path.dirname(d)


def compare(req, root=None, home=None):
    """What differs from the request. Creates and changes nothing."""
    root, home = root or ROOT, home or os.path.expanduser("~")
    if not re.match(r"[0-9a-f]{16}\Z", req["key"]):
        raise Refused("bad workspace key")
    work = os.path.join(root, "work", req["key"])
    manifest, parents = check_manifest(req["manifest"]), check_parents(req["parents"], req["rel"])
    return {"repo": differing(os.path.join(work, req["rel"]), manifest), "parents": differing(work, parents),
            "strays": strays(work, req["rel"], parents, home)}


def file_hash(path):
    """The file's SHA-256, None if nothing is there, or "other" if it isn't a regular file."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return "other"
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def sync_user(files, check, root=None, home=None, shared=""):
    """Makes a leader's synced instruction files match. Changes nothing if any was edited on this Mac. The primary
    leader's are in ~/.claude, and shared names any other."""
    root = root or ROOT
    claude = claude_home(shared, root, home)
    shown = "~/offload/leaders/%s/claude/" % shared if shared else "~/.claude/"
    base = leader_home(shared, root) if shared else root  # the record and lock are kept beside the files they're for
    record_path = os.path.join(base, "user-instructions.json")
    new = {}
    for path, text in files.items():
        if not check_path(path).lower().endswith((".md", ".txt")):
            raise Refused("not an instruction file: %r" % path)
        new[path] = base64.b64decode(text)
    if os.path.islink(claude):
        raise Refused("%s is a link on this Mac" % shown[:-1])
    if not check:
        os.makedirs(base, mode=0o700, exist_ok=True)
        os.makedirs(claude, mode=0o700, exist_ok=True)
    lock = None if check else open(os.path.join(base, "user.lock"), "a")
    try:
        if lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
        old = read_json(record_path) or {}
        write, remove, conflicts = [], [], []
        for path in sorted(set(new) | set(old)):
            check_path(path)
            now = file_hash(os.path.join(claude, path)) if parent_ok(claude, path) else None
            want = hashlib.sha256(new[path]).hexdigest() if path in new else None
            if now == want:
                continue
            if now is not None and now != old.get(path):
                conflicts.append(path)
            elif want is None:
                remove.append(path)
            else:
                write.append(path)
        if conflicts:
            raise Refused("%s on this Mac isn't what the last sync put there, so nothing was changed"
                          % ", ".join(shown + p for p in conflicts))
        if not check:
            for path in write:
                parent_ok(claude, path, create=True)
                fd, tmp = tempfile.mkstemp(dir=base)
                with os.fdopen(fd, "wb") as f:
                    f.write(new[path])
                os.chmod(tmp, 0o644)
                os.replace(tmp, os.path.join(claude, path))
            for path in remove:
                os.unlink(os.path.join(claude, path))
            write_json(record_path, {p: hashlib.sha256(d).hexdigest() for p, d in new.items()})
            wrong = [p for p, d in new.items()
                     if file_hash(os.path.join(claude, p)) != hashlib.sha256(d).hexdigest()]
            if wrong:
                raise Refused("%s doesn't match after the sync" % (shown + wrong[0]))
        return {"write": write, "remove": remove}
    finally:
        if lock:
            lock.close()


# ---- tools ----

def tool_env(root):
    """What tools run with: nothing from the caller, and uv's Python kept inside root."""
    home = os.path.expanduser("~")
    return {"HOME": home, "USER": os.path.basename(home), "LANG": "en_US.UTF-8",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "GOTOOLCHAIN": "local",
            "UV_PYTHON_INSTALL_DIR": os.path.join(root, "tools", "python"),
            "UV_PYTHON_PREFERENCE": "only-managed"}


def steady():
    """Seconds on a clock that can't be changed and, by Apple's documentation, counts time asleep."""
    return time.clock_gettime(time.CLOCK_MONOTONIC_RAW)


def spawn(argv, env, out, err):
    """Starts a helper program without waiting for it to launch, which subprocess does, even with a timeout. The
    helper gets only /dev/null, out and err, so it can't keep a job's locks or pipes. Returns its process id."""
    null = os.open(os.devnull, os.O_RDONLY)
    pid = os.fork()
    if pid == 0:
        try:
            os.dup2(null, 0)
            os.dup2(out, 1)
            os.dup2(err, 2)
            for fd in open_files():
                try:
                    os.close(fd)
                except OSError:
                    pass
            default_signals()
            os.execve(argv[0], argv, env)
        except BaseException as e:
            os.write(2, str(e).encode("utf-8", "replace"))
        finally:
            os._exit(127)
    os.close(null)
    return pid


def open_files():
    return [int(n) for n in os.listdir("/dev/fd") if int(n) > 2]


def default_signals():
    """Python ignores the first two, and programs expect the defaults. SIGCHLD may have been ignored already."""
    for s in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGCHLD, signal.SIGTERM):
        signal.signal(s, signal.SIG_DFL)


def reap(pid, seconds=None):
    """The wait status of this process's own child, or None if it hasn't ended in time. Never blocks in waitpid."""
    end = None if seconds is None else steady() + seconds
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return status
        if end is not None and steady() >= end:
            return None
        time.sleep(0.01)


def run_helper(argv, env, timeout, errors=True):
    """(its exit code, or None if it didn't end in time; everything it printed, with its errors unless they're left
    out). The limit covers launching too."""
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)  # an ignored one would lose how it ended
    with tempfile.TemporaryFile() as f, open(os.devnull, "wb") as null:
        pid = spawn(argv, env, f.fileno(), f.fileno() if errors else null.fileno())
        status = reap(pid, timeout)
        if status is None:
            os.kill(pid, signal.SIGKILL)  # still this process's own child, so the id is still its
            reap(pid, 5)  # if even that doesn't end it, it's left alone
            return None, b"it took longer than %d seconds" % timeout
        f.seek(0)
        return os.waitstatus_to_exitcode(status), f.read()


def output(argv, root, timeout=30, more=(), keep=400):
    """(worked, the end of its output or why it failed)"""
    code, text = run_helper(argv, dict(tool_env(root), **dict(more)), timeout)
    return code == 0, text.decode("utf-8", "replace").strip()[-keep:]


def chip():
    """arm64 or x86_64: the Mac's real chip, even when this Python runs through Rosetta."""
    ok, text = output(["/usr/sbin/sysctl", "-n", "hw.optional.arm64"], ROOT)
    return "arm64" if ok and text == "1" else "x86_64"


def for_chip(tool, name):
    """The tool with this chip's download."""
    build = tool["chips"].get(name) or tool["chips"].get("universal")  # one download that runs on both
    if not build:
        raise Refused("there's no pinned build for " + name)
    return dict({k: v for k, v in tool.items() if k != "chips"}, url=build["url"], sha256=build["sha256"])


def archive_dir(tool, root):
    if not all(re.match(r"[a-z0-9][a-z0-9.]*\Z", tool[k]) for k in ("name", "version")):
        raise Refused("bad tool name")
    return os.path.join(root, "tools", "%s-%s" % (tool["name"], tool["version"]))


def archive_state(tool, root):
    """(working, detail): installed from this exact download, and it runs."""
    d = archive_dir(tool, root)
    if read_json(os.path.join(d, ".offload-tool.json")) != {"sha256": tool["sha256"]}:
        return False, "not installed"
    if tool["name"] in ("colima", "lima"):
        make_colima_folders(root)
    ok, text = output([os.path.join(d, tool["run"][0])] + tool["run"][1:], root, more=colima_env(root))
    return ok and tool["expect"] in text.split(), text


def install_archive(tool, root):
    d = archive_dir(tool, root)
    if os.path.lexists(d):
        raise Refused("%s exists but isn't a working install of this version; look at it before removing it" % d)
    if not tool["url"].startswith("https://"):
        raise Refused("tool downloads must use https")
    tmp = tempfile.mkdtemp(prefix=".install-", dir=os.path.join(root, "tools"))
    try:
        archive, out = os.path.join(tmp, "archive"), os.path.join(tmp, "out")
        os.mkdir(out)
        ok, text = output(["/usr/bin/curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                           "--retry", "2", "-o", archive, tool["url"]], root, 900)
        if not ok:
            raise Refused("the download failed: " + text)
        h = hashlib.sha256()
        with open(archive, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        if h.hexdigest() != tool["sha256"]:
            raise Refused("the download's SHA-256 doesn't match tools.json")
        if "file" in tool:  # the download is the program itself
            if not re.match(r"[a-z]+\Z", tool["file"]):
                raise Refused("bad tool name")
            os.rename(archive, os.path.join(out, tool["file"]))
            os.chmod(os.path.join(out, tool["file"]), 0o755)
        else:
            # bsdtar works out the format by itself, so this unpacks a .zip as well as a .tar.gz.
            ok, text = output(["/usr/bin/tar", "-xzf", archive, "-C", out, "--strip-components", str(tool["strip"])],
                              root, 600)
            if not ok:
                raise Refused("unpacking failed: " + text)
        write_json(os.path.join(out, ".offload-tool.json"), {"sha256": tool["sha256"]})
        os.rename(out, d)
    finally:
        shutil.rmtree(tmp)


def setup(tools, check, root=None, leader=None):
    """Checks each tool and, unless check, installs what's missing. One failure doesn't stop the rest."""
    root = root or ROOT
    os.makedirs(os.path.join(root, "tools"), mode=0o700, exist_ok=True)
    results = []
    with open(os.path.join(root, "setup.lock"), "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Refused("another setup is running")
        uv, this_chip = None, chip()
        for listed in tools["archives"]:
            name = "%s %s" % (listed["name"], listed["version"])
            did, tool = "ready", listed
            try:
                tool = for_chip(listed, this_chip)
                ok, text = archive_state(tool, root)
                if not ok and not check:
                    install_archive(tool, root)
                    did = "installed"
                    ok, text = archive_state(tool, root)
            except Refused as e:
                ok, text = False, str(e)
            if ok and tool["name"] == "uv":
                uv = os.path.join(archive_dir(tool, root), "uv")
            results.append([name, did if ok else "missing", text])
        if uv:
            find = [uv, "python", "find", "--no-project", "--no-python-downloads", tools["python"]]
            ok, text = output(find, root)
            did = "ready"
            if not ok and not check:
                # --no-bin: nothing is added to ~/.local/bin.
                ok, text = output([uv, "python", "install", "--no-bin", tools["python"]], root, 900)
                did = "installed"
                if ok:
                    ok, text = output(find, root)
            if ok:
                ok, text = output([text, "--version"], root)
            results.append(["python " + tools["python"], did if ok else "missing", text])
        else:
            results.append(["python " + tools["python"], "missing", "needs uv"])
    return results + system_rows(root, leader)


# ---- what offload can't install: someone has to do it on the Mac itself ----
#
# A row that isn't ready says "needs you", with what to do. Most of it is one command there: setup --here.

XCODE_APP = "/Applications/Xcode.app"
XCODE_DEV = XCODE_APP + "/Contents/Developer"
HERE = '/usr/bin/python3 -I "$(ls -t ~/offload/bin/worker-*.py | head -1)" setup --here'
# This Mac's owner can have offload run as a macOS user that owns nothing (fleet-agent offload own-user). That user is
# never signed in at the screen. Fleet makes this file while it's on.
OWN_USER = "/Library/FleetOffload/on"
OWN_HERE = "/usr/bin/python3 -I /Applications/Fleet.app/Contents/Resources/offload/worker.py setup --here"
SCREEN = ("ui", "ios")  # what a job asks for that needs someone signed in there: iOS simulators do too
NO_SCREEN = "it runs offload as a macOS user of its own, which is never signed in at its screen"
TOKEN_HOW = "in a terminal there: claude setup-token, then save it as ~/offload/claude-token (see offload's README)"
TOKEN_OWN = "for agents from your Mac, in a terminal on it: claude setup-token, then offload token --on and this follower"


FIRST_LAUNCH = "Xcode has components of its own to install"


def own_user():
    return os.path.exists(OWN_USER)


def xcode_version(root):
    """"27.3 (27C47)", or "" if Xcode can't be run."""
    ok, text = output(["/usr/bin/xcodebuild", "-version"], root, 15)
    m = re.search(r"(?m)^Xcode (\d[\d.]*)\s+Build version (\S+)", text) if ok else None
    return "%s (%s)" % (m.group(1), m.group(2)) if m else ""


def xcode_steps(root):
    """The admin steps Xcode still needs, in order, as (why, command). Each is checked without changing anything.
    A later one can't be checked until the ones before it are done, so it's only listed once they are."""
    ok, selected = output(["/usr/bin/xcode-select", "-p"], root, 15)
    if not (ok and re.match(r"/Applications/Xcode[^/]*\.app/Contents/Developer\Z", selected)):
        return [("Xcode isn't the selected developer folder", ["/usr/bin/xcode-select", "-s", XCODE_DEV])]
    if not output(["/usr/bin/xcodebuild", "-license", "check"], root, 30)[0]:
        return [("Xcode's licence isn't accepted", ["/usr/bin/xcodebuild", "-license", "accept"])]
    if not output(["/usr/bin/xcodebuild", "-checkFirstLaunchStatus"], root, 30)[0]:
        return [(FIRST_LAUNCH, ["/usr/bin/xcodebuild", "-runFirstLaunch"])]
    return []


def ui_state(root):
    """(ready, why not) for tests that drive the screen: this user is logged in at it, and Xcode may turn on
    automation mode without asking for a password."""
    if own_user():
        return False, NO_SCREEN
    ok, who = output(["/usr/bin/stat", "-f", "%Su", "/dev/console"], root, 15)
    if not ok or who != os.path.basename(os.path.expanduser("~")):
        return False, "nobody is logged in at its screen as this user"
    ok, text = output(["/usr/bin/automationmodetool"], root, 15)
    if ok and re.search(r"(?i)does not require user authentication|automation mode is enabled", text):
        return True, ""
    return False, "automation mode needs a password each time"


def token_row(root, leader):
    """(whether this leader's agents can sign in, what to do if not)"""
    try:
        whose = token_leader(leader, root) if leader else ""
    except Refused as e:
        return False, str(e)
    return os.path.isfile(token_path(root, whose)), TOKEN_OWN if whose or own_user() else TOKEN_HOW


def system_rows(root, leader=None):
    """[name, state, text] for what offload never installs. "needs you" says what to do, and never fails a job
    that doesn't ask for it with --needs."""
    def row(name, ok, text, how):
        return [name, "ready" if ok else "needs you", text if ok else how]

    rows = []
    ok, os_version = output(["/usr/bin/sw_vers", "-productVersion"], root, 15)
    rows.append(["macos", "ready", os_version if ok else "its version can't be read"])
    rows.append(row("jq", os.path.exists("/usr/bin/jq"), "/usr/bin/jq", "it comes with macOS 15 and later"))
    version, here = xcode_version(root), []
    if not os.path.isdir(XCODE_DEV):
        rows.append(row("xcode", False, "", "install Xcode from the App Store there, then: setup --here"))
        rows.append(row("ios", False, "", "needs Xcode first"))
    else:
        steps = xcode_steps(root)
        # An Xcode that runs with components still to install has been seen building and testing as usual, so
        # that alone is only mentioned. setup --here installs them when someone runs it for anything else.
        pending = bool(steps) and steps[0][0] == FIRST_LAUNCH
        ok = bool(version) and (not steps or pending)
        if not ok:
            here.append("")
        rows.append(row("xcode", ok, version + ("; %s (setup --here)" % FIRST_LAUNCH if pending else ""),
                        "%s: setup --here" % (steps[0][0] if steps else "Xcode can't be run")))
        ios = not own_user() and tool_ready("ios", root)
        if not ios and not own_user():
            here.append("--ios")
        rows.append(row("ios", ios, "Xcode's iOS platform", "Xcode's iOS platform isn't downloaded: setup --here --ios"))
    ui, why = ui_state(root)
    if not ui and "password" in why:
        here.append("--ui")
    rows.append(row("ui", ui, "on-screen tests can start by themselves", why + (": setup --here --ui" if "password" in why else "")))
    signed, how = token_row(root, leader)
    rows.append(row("claude token", signed, "for offload agent", how))
    if not signed and how == TOKEN_OWN:
        rows[-1][1] = "optional"  # only agents need it, and "needs you" would fail another person's setup or update
    desktop = desktop_running()
    rows.append(row("docker (colima)", not desktop, "running" if docker_ready(root) else "starts with a Docker job",
                    "quit Docker Desktop there: Colima won't start beside it"))
    free = shutil.disk_usage(os.path.expanduser("~")).free // 10**9
    rows.append(row("disk", free >= 20, "%d GB free" % free, "%d GB free: jobs are refused below 20" % free))
    horse, fixable = workhorse_row(root)
    if horse:
        rows.append(horse)
        if fixable:
            here.append("--workhorse")
    if own_user():
        # Nothing a person there can change while it's on, and "needs you" would hold up every setup and update.
        rows = [[name, "optional", NO_SCREEN] if name in SCREEN else [name, state, text] for name, state, text in rows]
    if here:
        rows.append(["on that mac", "needs you", " ".join([OWN_HERE if own_user() else HERE] + [f for f in here if f])])
    return rows


def setup_here(argv, stdout, root=None, run=None, tty=None):
    """setup --here [--ios] [--ui] [--workhorse | --workhorse-undo]: run by a person in a terminal on this Mac.
    Does the steps that need an admin password, one at a time, each shown first. sudo asks in the terminal; nothing
    here sees the password."""
    root = root or ROOT
    flags = argv[2:]
    known = ("--ios", "--ui", "--workhorse", "--workhorse-undo")
    if [f for f in flags if f not in known] or len(set(flags)) != len(flags) or set(known[2:]) <= set(flags):
        stdout.write("usage: worker.py setup --here [--ios] [--ui] [--workhorse | --workhorse-undo]\n")
        return 2
    if own_user() and set(flags) & {"--ios", "--ui", "--workhorse"}:
        stdout.write("offload: not --ios, --ui or --workhorse here: %s. Turn that off first: fleet-agent offload "
                     "own-user off\n" % NO_SCREEN)
        return 75
    if not (sys.stdin.isatty() if tty is None else tty):
        stdout.write("offload: setup --here asks for a password, so run it in a terminal on this Mac\n")
        return 75
    run = run or (lambda command: subprocess.call(command))

    def do(why, command, sudo=True):
        command = (["/usr/bin/sudo", "--"] if sudo else []) + command
        stdout.write("offload: %s. Running: %s\n" % (why, " ".join(command)))
        stdout.flush()
        code = run(command)
        if code:
            stdout.write("offload: that failed (exit %s), so setup stopped here\n" % code)
        return code == 0

    if not os.path.isdir(XCODE_DEV):
        stdout.write("offload: Xcode isn't installed. Install it from the App Store, then run this again\n")
    else:
        for _ in range(4):  # each step uncovers the next
            steps = xcode_steps(root)
            if not steps:
                break
            if not do(*steps[0]):
                return 1
        else:
            stdout.write("offload: Xcode still isn't ready after its steps\n")
            return 1
        if "--ios" in flags and not tool_ready("ios", root):
            if not do("Xcode's iOS platform isn't downloaded (a large download)",
                      ["/usr/bin/xcodebuild", "-downloadPlatform", "iOS"], sudo=False):
                return 1
    if "--ui" in flags and "password" in ui_state(root)[1]:
        # Not through sudo: the tool refuses to run as root, and asks for the password itself.
        if not do("on-screen tests ask for a password each time",
                  ["/usr/bin/automationmodetool", "enable-automationmode-without-authentication"], sudo=False):
            return 1
        stdout.write("offload: the first on-screen test may still ask to control this Mac. Only someone at its "
                     "screen can allow that\n")
    if "--workhorse" in flags and not workhorse_apply(root, do, stdout):
        return 1
    if "--workhorse-undo" in flags and not workhorse_undo(root, do, stdout):
        return 1
    if not own_user() and not os.path.isfile(token_path(root)):
        stdout.write("offload: no Claude token, so offload agent can't run here. To add one:\n"
                     "  claude setup-token\n"
                     "  umask 077; read -rs T; printf '%s\\n' \"$T\" > ~/offload/claude-token; unset T\n")
    left = 0
    for name, state, text in system_rows(root):
        stdout.write("%-16s %-10s %s\n" % (name, state, text))
        left += state not in ("ready", "optional")
    stdout.write("offload: setup here %s\n" % ("needs-you" if left else "ready"))
    return 1 if left else 0


# ---- a Mac that only does offload's work: setup --here --workhorse ----
#
# A follower that is nobody's own Mac shouldn't index, wake to sync or update itself between jobs. This turns off
# what macOS has a switch for. It's asked for on that Mac, and only a Mac where it was asked for is ever checked.
#
# It doesn't stop Apple's background helpers (Photos analysis, suggestions, Siri's and the rest). macOS 27 takes
# "launchctl disable" for them, won't stop most of them, and has forgotten every one after a restart. What stops
# their work is giving them nothing to do, and those steps are a person's: YOURS below.

WORKHORSE = "workhorse"
# (what it is, needs sudo, domain, key). Each is off only when it reads 0.
PREFS = (
    ("automatic downloads of updates", True, "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticDownload"),
    ("automatic macOS updates", True, "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates"),
    ("automatic App Store updates", True, "/Library/Preferences/com.apple.commerce", "AutoUpdate"),
    ("Siri", False, "com.apple.assistant.support", "Assistant Enabled"),
)
POWER = ("powernap", "standby")
YOURS = """offload: the rest is yours, as nothing can do it for you. Staying signed in to iCloud, on this Mac:
  1. System Settings > your name > iCloud: turn off Photos, iCloud Drive, Messages and every other app listed
  2. Messages > Settings > iMessage: sign out
  3. System Settings > Apple Intelligence & Siri: turn off Apple Intelligence
  4. System Settings > General > AirDrop & Handoff: turn off AirPlay Receiver
  5. Quit Photos, then move its library out of ~/Pictures or delete it (macOS makes an empty one again)
"""


def workhorse_path(root):
    return os.path.join(root, WORKHORSE)


def pref_argv(pref, action, *more):
    return ["/usr/bin/defaults", action, pref[2], pref[3]] + list(more)


def pref_id(pref):
    return "%s %s" % (pref[2], pref[3])


EMPTY_LIBRARY = 200 * 10**6


def holds_photos(library):
    """Whether a Photos library has more in it than the empty one macOS makes again by itself at login."""
    size = 0
    for folder, _, files in os.walk(library):
        for name in files:
            try:
                size += os.lstat(os.path.join(folder, name)).st_size
            except OSError:
                pass
            if size > EMPTY_LIBRARY:
                return True
    return False


def photo_libraries():
    return [p for p in sorted(glob.glob(os.path.expanduser("~/Pictures/*.photoslibrary"))) if holds_photos(p)]


def workhorse_state(root):
    """What on this Mac is still as a personal Mac has it. Nothing is changed. "prefs" has what each one that's
    on reads now (None: it was never set, which is on)."""
    text = output(["/usr/bin/mdutil", "-a", "-s"], root, 30, keep=4000)[1]
    prefs = {}
    for pref in PREFS:
        ok, value = output(pref_argv(pref, "read"), root, 15)
        if not (ok and value == "0"):
            prefs[pref_id(pref)] = value if ok else None
    power = output(["/usr/bin/pmset", "-g", "custom"], root, 15, keep=4000)[1]
    return {"spotlight": "Indexing enabled" in text, "prefs": prefs,
            "power": sorted(set(re.findall(r"(?m)^\s*(%s)\s+1\s*$" % "|".join(POWER), power))),
            "photos": bool(photo_libraries())}


def workhorse_left(state):
    """(what setup --here --workhorse would change, what only a person can)"""
    names = {pref_id(p): p[0] for p in PREFS}
    mine = (["Spotlight indexing"] if state["spotlight"] else []) + [names[k] for k in state["prefs"]]
    mine += ["Power Nap or standby"] if state["power"] else []
    return mine, (["a Photos library with photos in it is in ~/Pictures"] if state["photos"] else [])


def workhorse_row(root):
    """(the row for a Mac that was made a workhorse, whether the command would fix it), or None for any other."""
    if not os.path.isfile(workhorse_path(root)):
        return None, False
    mine, yours = workhorse_left(workhorse_state(root))
    if not mine and not yours:
        return ["workhorse", "ready", "what macOS has a switch for is off"], False
    how = ["%s still on: setup --here --workhorse" % ", ".join(mine)] if mine else []
    return ["workhorse", "needs you", "; ".join(how + yours)], bool(mine)


def workhorse_apply(root, do, stdout):
    """Turns off what workhorse_state found, and records what it changed so that --workhorse-undo can put back
    exactly that. False if a step failed."""
    now, path = workhorse_state(root), workhorse_path(root)
    mine = read_json(path) or {"spotlight": False, "prefs": {}, "power": []}

    def save():
        os.makedirs(root, exist_ok=True)
        write_json(path, mine)

    save()  # from here on this Mac is checked as a workhorse, even if a step below fails
    if now["spotlight"]:
        if not do("Spotlight is indexing", ["/usr/bin/mdutil", "-a", "-i", "off"]):
            return False
        mine["spotlight"] = True
        save()
    for pref in PREFS:
        if pref_id(pref) in now["prefs"]:
            if not do("%s is on" % pref[0], pref_argv(pref, "write", "-bool", "false"), sudo=pref[1]):
                return False
            mine["prefs"].setdefault(pref_id(pref), now["prefs"][pref_id(pref)])
            save()
    if now["power"]:
        if not do("this Mac wakes to do background work",
                  ["/usr/bin/pmset", "-a"] + [x for name in now["power"] for x in (name, "0")]):
            return False
        mine["power"] = sorted(set(mine["power"]) | set(now["power"]))
        save()
    stdout.write(YOURS)
    return True


def workhorse_undo(root, do, stdout):
    """Puts back what workhorse_apply changed on this Mac, and nothing else."""
    path = workhorse_path(root)
    mine = read_json(path)
    if mine is None:
        stdout.write("offload: this Mac wasn't made a workhorse, so there's nothing to put back\n")
        return True
    if mine["spotlight"] and not do("Spotlight indexing was on", ["/usr/bin/mdutil", "-a", "-i", "on"]):
        return False
    for pref in PREFS:
        if pref_id(pref) in mine["prefs"]:
            was = mine["prefs"][pref_id(pref)]
            back = pref_argv(pref, "delete") if was is None else pref_argv(pref, "write", "-bool", "true")
            if not do("%s was on" % pref[0], back, sudo=pref[1]):
                return False
    if mine["power"] and not do("this Mac woke to do background work",
                                ["/usr/bin/pmset", "-a"] + [x for name in mine["power"] for x in (name, "1")]):
        return False
    os.unlink(path)
    stdout.write("offload: this Mac is no longer checked as a workhorse\n")
    return True


# ---- Docker, from a Colima of offload's own ----
#
# Its settings, VM, downloads and Docker config are all in root, not ~/.colima, ~/.lima or ~/.docker. Colima has the
# SHA-512 of its VM image built in, and checks the download against it.

# Where the docker command may be: Docker Desktop's, or Homebrew's on Apple silicon. It's only used as a client.
DOCKERS = ("/usr/local/bin/docker", "/opt/homebrew/bin/docker")
DOCKER = next((p for p in DOCKERS if os.path.exists(p)), DOCKERS[0])


def pinned_dockers(root):
    """The folders of the docker client setup installed, for a Mac with none of its own."""
    return [os.path.dirname(p) for p in sorted(glob.glob(os.path.join(glob.escape(os.path.join(root, "tools")),
                                                                    "docker-*", ".offload-tool.json")))]


def docker_program(root):
    """The Mac's own docker client if it has one, or else the pinned one."""
    if os.path.exists(DOCKER):
        return DOCKER
    return next((os.path.join(d, "docker") for d in pinned_dockers(root)), DOCKER)
DESKTOP_PLUGINS = "/Applications/Docker.app/Contents/Resources/cli-plugins"
PROFILE = "offload"


def system_path():
    """Homebrew's folder on Apple silicon is included only when it's there."""
    brew = ["/opt/homebrew/bin"] if os.path.isdir("/opt/homebrew/bin") else []
    return brew + ["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]


def colima_env(root):
    tools = os.path.join(root, "tools")
    found = sorted(glob.glob(os.path.join(glob.escape(tools), "colima-*")))
    found += sorted(glob.glob(os.path.join(glob.escape(tools), "lima-*", "bin")))
    # Short names: Lima's sockets are in these folders, and macOS limits socket paths to 104 characters.
    return {"COLIMA_HOME": os.path.join(root, "c"), "LIMA_HOME": os.path.join(root, "l"),
            "COLIMA_CACHE_HOME": os.path.join(root, "colima-cache"), "DOCKER_CONFIG": os.path.join(root, "d"),
            "PATH": ":".join(found + system_path() + pinned_dockers(root))}


def make_colima_folders(root):
    """Must come before any Colima command, even `version`: without COLIMA_HOME's folder, it makes ~/.colima."""
    env = colima_env(root)
    for name in ("COLIMA_HOME", "LIMA_HOME", "COLIMA_CACHE_HOME", "DOCKER_CONFIG"):
        os.makedirs(env[name], mode=0o700, exist_ok=True)


def docker_socket(root):
    return os.path.join(root, "c", PROFILE, "docker.sock")


def docker(args, root, timeout=30):
    """Runs docker against offload's Colima only."""
    return output([docker_program(root), "--host", "unix://" + docker_socket(root)] + args, root, timeout, colima_env(root))


def docker_ready(root):
    return os.path.exists(docker_socket(root)) and docker(["info", "--format", "{{.ServerVersion}}"], root, 15)[0]


def desktop_running():
    """Whether Docker Desktop is running. If that can't be told, it counts as running."""
    try:
        p = subprocess.run(["/bin/ps", "-axo", "comm="], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return True
    # Its privileged helper runs all the time, so only the app itself counts.
    return p.returncode != 0 or b"/Applications/Docker.app/Contents/MacOS/" in p.stdout


def colima_start_args(root):
    return ["start", "--profile", PROFILE, "--runtime", "docker", "--vm-type", "vz", "--cpus", "6", "--memory", "6",
            "--disk", "60", "--mount-type", "virtiofs", "--mount", os.path.join(root, "work") + ":w",
            "--activate=false", "--ssh-config=false", "--ssh-agent=false", "--network-address=false",
            "--mount-inotify=false", "--binfmt=false", "--template=false"]


def colima_program(root):
    tools = os.path.join(root, "tools")
    programs = glob.glob(os.path.join(glob.escape(tools), "colima-*", "colima"))
    if len(programs) != 1 or not glob.glob(os.path.join(glob.escape(tools), "lima-*", ".offload-tool.json")):
        raise Refused("Colima and Lima aren't installed (offload setup)")
    return programs[0]


def cant_start_colima(root):
    """Why offload's Colima couldn't be started now, or "". It changes nothing."""
    try:
        colima_program(root)
    except Refused as e:
        return str(e)
    if not os.path.exists(docker_program(root)):
        return "it has no docker command (offload setup)"
    return "Docker Desktop is running, and the two shouldn't run together" if desktop_running() else ""


def start_colima(root):
    """Starts offload's Colima if it isn't running. Call it with docker.lock held: a Docker job holds it too."""
    if docker_ready(root):
        return
    why = cant_start_colima(root)
    if why:
        raise Refused(why)
    make_colima_folders(root)
    os.makedirs(os.path.join(root, "work"), mode=0o700, exist_ok=True)
    config = os.path.join(colima_env(root)["DOCKER_CONFIG"], "config.json")
    if not os.path.exists(config):
        write_json(config, {"cliPluginsExtraDirs": [DESKTOP_PLUGINS]})
    run_colima(colima_program(root), colima_start_args(root), root)
    if not docker_ready(root):
        raise Refused("Colima started, but its Docker doesn't answer (see ~/offload/colima.log)")


def control_docker(action, root=None):
    root = root or ROOT
    if action not in ("start", "stop", "status"):
        raise Refused("docker start, stop or status")
    if action != "status":
        program = colima_program(root)
        with open(os.path.join(root, "docker.lock"), "a") as lock:  # also held by a Docker job
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise Refused("a Docker job is running, or Colima is already starting or stopping")
            if action == "start":
                start_colima(root)
            else:
                run_colima(program, ["stop", "--profile", PROFILE], root)
    ok, text = docker(["info", "--format", "{{.ServerVersion}} {{.OSType}}/{{.Architecture}}, {{.NCPU}} CPUs, "
                       "{{.MemTotal}} bytes of memory, {{.Containers}} containers"], root)
    return {"running": ok, "text": text if ok else "not running", "desktop": desktop_running()}


def run_colima(program, args, root):
    """Its VM keeps running after this, so its output goes to a file instead of a pipe the VM would hold open."""
    make_colima_folders(root)
    log = os.path.join(root, "colima.log")
    with open(log, "ab") as f:
        p = subprocess.Popen([program] + args, env=dict(tool_env(root), **colima_env(root)), stdin=subprocess.DEVNULL,
                             stdout=f, stderr=f, start_new_session=True)
        try:
            code = p.wait(1500)
        except subprocess.TimeoutExpired:
            raise Refused("Colima is taking over 25 minutes. It was left running; see ~/offload/colima.log")
    if code:
        with open(log, "rb") as f:
            f.seek(max(0, os.path.getsize(log) - 600))
            raise Refused("Colima failed: " + f.read().decode("utf-8", "replace").strip())


def container_ids(root):
    """Every container, as {id: [name, state]}, or None if they can't be listed."""
    code, text = run_helper([docker_program(root), "--host", "unix://" + docker_socket(root), "ps", "-a", "--no-trunc", "--format",
                             "{{.ID}} {{.State}} {{.Names}}"], dict(tool_env(root), **colima_env(root)), 30,
                            errors=False)
    try:
        rows = [line.split(" ", 2) for line in text.decode().splitlines()] if code == 0 else None
        return None if rows is None else {cid: [name, state] for cid, state, name in rows}
    except ValueError:  # UnicodeDecodeError is one too
        return None


def names(found):
    return ", ".join(sorted("%s (%s)" % (name, cid[:12]) for cid, (name, _) in found.items()))


def left_over(before, after):
    """What to say about containers that appeared during a Docker job. They're never removed here."""
    new = {cid: c for cid, c in after.items() if cid not in before}
    return "containers left over: " + names(new) if new else ""


def still_active(before, after):
    """Why containers could still be changing the job's files, or "". Those are ones the job made or started again,
    in any state but stopped."""
    if before is None or after is None:
        return "its containers can't be listed"
    stopped = ("exited", "dead")
    found = {cid: c for cid, c in after.items()
             if c[1] not in stopped and (cid not in before or before[cid][1] in stopped)}
    return "these containers could still be changing its files: " + names(found) if found else ""


def wait_for_containers(d, before, root):
    """Returns what to say about stopped ones, once none could still be changing the job's files. That can take any
    amount of time: only someone else can stop them. Ones that remove themselves, like Testcontainers' Ryuk, get a
    moment first."""
    set_phase(d, "waiting for its containers")
    settled, told = steady() + SETTLE, None
    while True:
        after = container_ids(root)
        why = still_active(before, after)
        note = "" if why else left_over(before, after)
        if not why and (not note or steady() >= settled):
            return note
        if why and steady() >= settled and why != told:
            told = why
            set_phase(d, "waiting for its containers", why)
        time.sleep(1)


# ---- whether to accept a job ----

def cpu_ticks():
    """[user, system, idle, nice] ticks summed over this Mac's cores since it started, or None if they can't be read."""
    try:
        LIBC.mach_host_self.restype = ctypes.c_uint
        cores, count, info = ctypes.c_uint(), ctypes.c_uint(), ctypes.POINTER(ctypes.c_uint)()
        # 2 is PROCESSOR_CPU_LOAD_INFO: four counters for each core.
        if LIBC.host_processor_info(LIBC.mach_host_self(), 2, ctypes.byref(cores), ctypes.byref(info), ctypes.byref(count)):
            return None
        ticks = [sum(info[core * 4 + i] for core in range(cores.value)) for i in range(4)]
        LIBC.mach_task_self.restype = ctypes.c_uint
        LIBC.vm_deallocate(LIBC.mach_task_self(), ctypes.cast(info, ctypes.c_void_p), ctypes.c_size_t(count.value * 4))
        return ticks
    except (AttributeError, OSError, ValueError):
        return None


def cpu_busy(seconds=0.5):
    """The share of this Mac's CPU time that wasn't idle just now, 0 to 1, or None if it can't be read. The load
    average can't say this: it stays high for minutes after the work that raised it has ended."""
    before = cpu_ticks()
    time.sleep(seconds)
    after = cpu_ticks()
    if not before or not after:
        return None
    spent = [(b - a) & 0xFFFFFFFF for a, b in zip(before, after)]  # the counters are 32 bits, and wrap
    return round(1 - spent[2] / sum(spent), 2) if sum(spent) else None


def readings(root=None):
    """This Mac's state. A reading that fails is None, and counts against accepting a job."""
    root = root or ROOT

    def find(argv, pattern):
        ok, text = output(argv, root)
        m = re.search(pattern, text) if ok else None
        return m.group(1) if m else None

    ok, batt = output(["/usr/bin/pmset", "-g", "batt"], root)
    power = re.search(r"Now drawing from '([^']+)'", batt) if ok else None
    charge = re.search(r"\t(\d{1,3})%;", batt) if ok else None
    free = find(["/usr/bin/memory_pressure", "-Q"], r"free percentage: (\d+)%")
    return {"chip": chip(), "power": power and power.group(1), "battery": int(charge.group(1)) if charge else None,
            "load": round(os.getloadavg()[0] / os.cpu_count(), 2),
            "cpu_busy": cpu_busy(),
            "memory_free": int(free) if free else None,
            "disk_free_gb": free_gb(),
            "jobs": sum(slot_busy(root, n) for n in range(SLOTS))}


BATTERY_MIN = 25


def has(needs, root=None):
    """What this Mac has of what a job asked for, where a name alone doesn't say: a pass on one Xcode proves
    nothing about another."""
    root = root or ROOT
    out = {}
    if any(n == "ios" or n == "ui" or n.startswith("xcode") for n in needs):
        ok, text = output(["/usr/bin/sw_vers", "-productVersion"], root, 15)
        out.update(xcode=xcode_version(root) or None, macos=text if ok else None)
    if "docker" in needs and not docker_ready(root):
        out["colima"] = "stopped"
    if own_user():
        out["own_user"] = True
    return out


def refusals(now, needs, limits, root=None):
    """Why a job would be refused right now. Empty means it would be accepted."""
    root = root or ROOT
    why = []
    # On battery, a job runs only while the charge is at least battery_min percent (25 from a leader that doesn't
    # say). A Mac without a battery is always on AC power.
    least = limits.get("battery_min", BATTERY_MIN)
    if not now["power"]:
        why.append("its power source can't be read")
    elif now["power"] != "AC Power":
        if now.get("battery") is None:
            why.append("it's on battery, and its charge can't be read")
        elif now["battery"] < least:
            why.append("it's on battery at %d%%, below %d%%" % (now["battery"], least))
    # A load average over the limit counts only while the CPU is busy too: by itself it may be what's left of work
    # that has ended. One limit serves both: 0.75 is that load for each thread, and 75% of the CPU busy. A CPU
    # reading that failed, or a caller without one, refuses on the load alone.
    busy = now.get("cpu_busy")
    if now["load"] > limits["load"] and (busy is None or busy > limits["load"]):
        why.append("its load is %.2f per thread" % now["load"] + ("" if busy is None else ", and its CPU is %d%% busy" % round(busy * 100)))
    if now["memory_free"] is None or now["memory_free"] < limits["memory_free"]:
        why.append("its free memory " + ("can't be read" if now["memory_free"] is None else "is %d%%" % now["memory_free"]))
    if now["disk_free_gb"] < limits["disk_free_gb"]:
        why.append("it has %d GB of disk free" % now["disk_free_gb"])
    if now["jobs"] >= SLOTS:
        why.append("it's already running %d jobs" % now["jobs"])
    for need in needs:
        if need == "docker":
            # A stopped Colima isn't a reason: the job starts it. Only what would stop it starting is.
            if lock_busy(os.path.join(root, "docker.lock")):
                why.append("it's already running a Docker job")
            else:
                cant = "" if docker_ready(root) else cant_start_colima(root)
                why += [b for b in [cant or blocked(root, docker=True)] if b]
        elif need in SCREEN and own_user():
            why.append("it can't do %s jobs: %s" % (need, NO_SCREEN))
        elif not tool_ready(need, root):
            why.append("it doesn't have " + need)
    return why


# ---- what this Mac's owner allows ----
#
# The owner sets limits on Fleet's dashboard: one set for jobs from their own Macs, one for other people's. Fleet's
# agent here keeps them in LIMITS. Without the file there are none. One that can't be read refuses every job.

LIMITS = "limits.json"  # in root
OWNER_LIMITS = 1  # Fleet looks for this line to tell whether an offload checks them
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")  # as time.localtime counts them
CHECK_SECONDS = 120  # the longest Fleet's own test job may take, which these limits don't stop


def owner_limits(leader, root=None):
    """The owner's limits for this leader's jobs, {} if there are none, or None if they can't be read. A leader that
    isn't one of the owner's Macs, or doesn't say who it is, gets the ones for other people."""
    try:
        with open(os.path.join(root or ROOT, LIMITS), encoding="utf-8") as f:
            kept = json.load(f)
        limits = kept["mine" if leader in list(kept["leaders"]) else "others"]
        return limits if isinstance(limits, dict) and isinstance(kept["leaders"], list) else None
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def idle_seconds(root):
    """How long since this Mac's keyboard or mouse was last used, or None if that can't be read."""
    ok, text = output(["/usr/sbin/ioreg", "-r", "-k", "HIDIdleTime", "-d", "1"], root, 15, keep=10**6)
    m = re.search(r'"HIDIdleTime" = (\d+)', text) if ok else None
    return int(m.group(1)) / 1e9 if m else None


UI_JOB = "ui.json"  # in the folder of a job that asked for "ui"


def keep_idle(d, root):
    """Before a job that may click and type: how long this Mac had been idle, so that its input isn't taken for the
    owner's. Not in job.json, which its leader gets: nobody is told how long the owner has been away."""
    write_json(os.path.join(d, UI_JOB), {"idle": idle_seconds(root)})


def screen_shared(root):
    """Whether someone is connected to this Mac's screen. Both of Fleet's viewers come in on port 5900, as Screen
    Sharing does. It counts as yes if that can't be read."""
    ok, text = output(["/usr/sbin/netstat", "-an", "-p", "tcp"], root, 15, keep=10**7)
    return not ok or bool(re.search(r"(?m)^tcp\S*\s+\d+\s+\d+\s+\S+\.5900\s.*ESTABLISHED", text))


def ui_jobs(root):
    """(start, end, idle seconds at its start) of each job that asked for "ui", the latest start first. One that can't
    be read is left out, so its input counts as the owner's."""
    jobs = []
    for path in glob.glob(os.path.join(glob.escape(root), "jobs", "*", UI_JOB)):
        d = os.path.dirname(path)
        try:
            idle, started = read_json(path)["idle"], read_json(os.path.join(d, "job.json"))["started"]
            running = lock_busy(os.path.join(d, "alive"))
            result = read_json(os.path.join(d, "result.json"))  # after the lock: it may be ending now
            ended = result["ended"] if result else time.time() if running else None
            jobs.append((float(started), float(ended), float(idle)))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return sorted(jobs, reverse=True)


def owner_idle(root, enough):
    """How long the owner has been away, or None if that can't be read. macOS has one idle time for all input, so
    input while a "ui" job ran is taken for that job's, unless someone is connected to the screen. Then the last input
    before it counts. The jobs matter only when the plain idle time isn't enough seconds."""
    idle = idle_seconds(root)
    if idle is None or idle >= enough or screen_shared(root):
        return idle
    now = time.time()
    last = now - idle
    for started, ended, before in ui_jobs(root):
        if started <= last <= ended:
            last = started - before
    return now - last


def in_hours(hours, at):
    """Whether at (time.localtime's form) is in one of the owner's windows. One whose end is before its start runs
    past midnight, and belongs to the day it starts. The same rules as agent/internal/offers/rules.go."""
    minute = at.tm_hour * 60 + at.tm_min
    today, yesterday = DAYS[at.tm_wday], DAYS[at.tm_wday - 1]
    for h in hours:
        start, end = (int(t[:2]) * 60 + int(t[3:]) for t in (h["from"], h["to"]))
        if start < end:
            if today in h["days"] and start <= minute < end:
                return True
        elif (today in h["days"] and minute >= start) or (yesterday in h["days"] and minute < end):
            return True
    return False


def owner_refusals(now, limits, root=None, at=None):
    """Why the owner's limits refuse a job now. It never says how long the owner has been away."""
    if limits is None:
        return ["the limits its owner set can't be read"]
    why = []
    try:
        if limits.get("away_min"):
            idle = owner_idle(root or ROOT, limits["away_min"] * 60)
            if idle is None:
                why.append("it can't tell whether its owner is using it")
            elif idle < limits["away_min"] * 60:
                why.append("its owner is using it")
        if limits.get("hours") and not in_hours(limits["hours"], at or time.localtime()):
            why.append("it's outside the hours its owner set")
        if limits.get("on_power") and now["power"] and now["power"] != "AC Power":
            why.append("its owner allows jobs only on AC power")
        if limits.get("cpu"):
            busy = now.get("cpu_busy")
            if busy is None:
                why.append("its CPU use can't be read")
            elif busy * 100 >= limits["cpu"]:
                why.append("its CPU is %d%% busy, and its owner's limit is %d%%" % (round(busy * 100), limits["cpu"]))
        if limits.get("memory") and now["memory_free"] is not None and 100 - now["memory_free"] >= limits["memory"]:
            why.append("its memory is %d%% used, and its owner's limit is %d%%" % (100 - now["memory_free"], limits["memory"]))
        if limits.get("one_job") and 1 <= now["jobs"] < SLOTS:
            why.append("it's already running a job, and its owner allows one at a time")
    except (KeyError, TypeError, ValueError, IndexError):
        return ["the limits its owner set can't be read"]
    return why


def java_home(root):
    """Java 21's home: the pinned one if setup installed it, or else the Mac's own. None if there's neither."""
    pinned = sorted(glob.glob(os.path.join(glob.escape(os.path.join(root, "tools")), "java-21.*", ".offload-tool.json")))
    if pinned:
        return os.path.join(os.path.dirname(pinned[-1]), "Contents", "Home")
    ok, found = output(["/usr/libexec/java_home", "-F", "-v", "21"], root)
    return found if ok and found else None


def tool_ready(need, root):
    tools = os.path.join(root, "tools")
    if re.match(r"(node|go|uv)-[0-9.]+\Z", need):
        return os.path.isfile(os.path.join(tools, need, ".offload-tool.json"))
    if need in ("node", "go", "uv", "xcodegen"):
        return bool(glob.glob(os.path.join(glob.escape(tools), need + "-*", ".offload-tool.json")))
    if need == "python":
        return bool(glob.glob(os.path.join(glob.escape(tools), "python", "cpython-3.12*")))
    if need == "java":
        return java_home(root) is not None
    if need == "jq":
        return os.path.exists("/usr/bin/jq")
    if need == "xcode":
        return xcode_ready(root)
    if re.match(r"xcode-\d+\Z", need):  # one major version, for work that a newer or older Xcode would change
        return xcode_version(root).split(".")[0] == need[6:]
    if need == "ui":
        return ui_state(root)[0]
    if need == "ios":
        return xcode_ready(root) and ios_ready(root)
    return False


def xcode_ready(root):
    """Every Mac has /usr/bin/xcodebuild, even without Xcode, so it has to be run."""
    ok, text = output(["/usr/bin/xcodebuild", "-version"], root, 15)
    return ok and bool(re.search(r"(?m)^Xcode \d", text))


def ios_ready(root):
    """Whether Xcode can build for iOS. The SDK comes with Xcode, but Xcode also needs an iOS platform, a separate
    download that simctl lists as a runtime. Xcode 26.3, with the 26.2 SDK, can't build with none and can with
    26.3. An older one, or another major version, hasn't been tried, so it doesn't count."""
    ok, sdk = output(["/usr/bin/xcrun", "--sdk", "iphonesimulator", "--show-sdk-version"], root, 15)
    sdk = re.search(r"(?m)^(\d+)\.(\d+)(?:\.\d+)*\Z", sdk)
    if not ok or not sdk:
        return False
    ok, text = output(["/usr/bin/xcrun", "simctl", "list", "runtimes", "available"], root, 15, keep=20000)
    return ok and any(m.group(1) == sdk.group(1) and int(m.group(2)) >= int(sdk.group(2))
                      and "unavailable" not in m.group(0)
                      for m in re.finditer(r"(?m)^iOS (\d+)\.(\d+)(?:\.\d+)* \(.*$", text))


def slot_path(root, n):
    return os.path.join(root, "slot-%d.lock" % n)


def slot_busy(root, n):
    return lock_busy(slot_path(root, n)) or bool(blocked(root, slot=n))


def lock_busy(path):
    try:
        with open(path) as f:
            fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


def take_slot(root, slots=None):
    """(a free slot's number, its lock)"""
    slots = slots or SLOTS
    why = "it's already running %d job%s" % (slots, "" if slots == 1 else "s")
    for n in range(slots):
        f = open(slot_path(root, n), "a")
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            f.close()
            continue
        unsafe = blocked(root, slot=n)
        if not unsafe:
            return n, f
        why = unsafe
        f.close()
    raise Refused(why)


# ---- markers: what a job used, in case its supervisor and holder both die ----
#
# Locks end with the processes that hold them. So before a job says go, its supervisor saves a marker with everything
# the job uses, and removes it only after everything has ended and the result is saved. If the supervisor dies first,
# the marker blocks its slot, workspace and Docker until a check shows they're safe, or someone clears it with
# release. The check never signals anything, because the ids may be other programs' by now.

LEFT = 3  # how long processes that are just ending get


def marker_path(root, job):
    return os.path.join(root, "unsure", job + ".json")


def markers(root):
    """[(job, marker or None if it can't be read)]"""
    folder = os.path.join(root, "unsure")
    found = []
    try:
        listed = sorted(os.listdir(folder))
    except FileNotFoundError:
        return []
    for name in listed:
        if not re.match(r"[0-9a-f]{12}\.json\Z", name):
            continue  # a save that was cut off, before go
        job = name[:-5]
        try:
            m = read_json(os.path.join(folder, name))
        except (OSError, ValueError):
            m = False
        if m is None:
            continue  # it was removed just now
        kinds = {"job": str, "slot": int, "key": str, "docker": bool, "holder": int, "boot": str, "before": dict}
        ok = isinstance(m, dict) and all(type(m.get(k)) is kind for k, kind in kinds.items()) and m["job"] == job
        found.append((job, m if ok else None))
    return found


def boot_id():
    """Different each time this Mac starts, or None if it can't be read."""
    buf = ctypes.create_string_buffer(64)
    n = ctypes.c_size_t(64)
    if LIBC.sysctlbyname(b"kern.bootsessionuuid", buf, ctypes.byref(n), None, ctypes.c_size_t(0)):
        return None
    return buf.value.decode("ascii", "replace") or None


def why_unsure(m, root):
    """Why something from a marker's job could still be changing files, or "" if it can't be. A process that left the
    job's group can't be seen here."""
    boot = boot_id()
    if not boot:
        return "it can't tell whether this Mac has restarted"
    if boot == m["boot"]:
        end, empty = steady() + LEFT, 0
        while empty < 2:
            try:
                found = members(m["holder"])
            except OSError as e:
                return str(e)
            empty = 0 if found else empty + 1
            if found and steady() >= end:
                return "there are processes in its group, or in another that now has its id: " + ", ".join(
                    str(pid) for pid, _ in found)
            time.sleep(TICK)
    return still_active(m["before"], container_ids(root)) if m["docker"] else ""  # they can start again after a restart


def blocked(root, slot=None, key=None, docker=False):
    """Why a slot, workspace or Docker can't be used, or "". Call it with that one's lock held. A marker that's now
    safe is removed, and one that can't be read blocks everything."""
    try:
        found = markers(root)
    except OSError as e:
        return "its saved markers can't be read: %s" % e.strerror
    for job, m in found:
        if m and not (m["slot"] == slot or m["key"] == key or (docker and m["docker"])):
            continue
        if not m:
            why = "its marker can't be read"
        elif lock_busy(os.path.join(job_dir(job, root), "alive")):
            why = "it's still running"
        else:
            why = why_unsure(m, root)
        if why:
            return "job %s may still be using it: %s (see \"If a job stays locked\" in offload's README)" % (job, why)
        remove_marker(root, job)
    return ""


def remove_marker(root, job):
    try:
        os.unlink(marker_path(root, job))
    except FileNotFoundError:
        pass


def release(job, root=None):
    """Clears a job's marker, once someone has checked that nothing from the job is left. Stops nothing."""
    root = root or ROOT
    d = job_dir(job, root)
    if lock_busy(os.path.join(d, "alive")):
        raise Refused("job %s is still running, so its locks can't be released" % job)
    if not os.path.lexists(marker_path(root, job)):
        raise Refused("there's nothing to release for job %s" % job)
    remove_marker(root, job)
    return status(job, root)


# ---- jobs ----
#
# start forks a supervisor, which forks a holder in a new session. The holder says it's ready, and starts the command
# only when the supervisor says go. So until then, stopping the job means killing only the holder.
#
# After go, the holder leads the command's process group and never exits by itself. Only the supervisor reaps it, and
# SIGCHLD is never ignored, so the holder's id, which is also the group's, can't be reused before that. The supervisor
# reaps it only once nothing in the group is left but zombies, and never signals it again. If the supervisor dies, its
# pipe to the holder closes, and the holder kills its own group. Both keep the job's locks open.
#
# What this can't do:
# - Processes that leave the group aren't stopped, and may not be noticed. A job can do that with setsid or set -m, or
#   by having something else start them, such as launchd or Docker.
# - Nothing can stop a process that's stuck in the kernel. The job then stays "running" with its locks held, and its
#   status says why. If the supervisor itself is stuck, its limit can't be enforced: status can only say since when.
# - If both the supervisor and the holder die, nothing is left to hold the locks. The job's marker then blocks what it
#   used (see "markers"), but can't see processes that left its group.

SLOTS = 2
MAX_LOG = 10**9
MAX_OUTPUTS = 500 * 10**6
MAX_FETCHED_LOG = 20 * 10**6
GRACE = 10
READY = 30  # how long the holder has to say it's ready
STUCK = 10  # when to say that something won't end
FINISH = 300  # how long saving outputs can take
QUIET = 60  # when status says there's been no progress
SETTLE = 20
KEEP_JOBS = 7 * 86400
KEEP_WORKSPACES = 14 * 86400
# When free space is below what a job asks for, workspaces go sooner, the least recently used first, until there is
# this much more than it asks: but never one used in the last day, which the next job most likely wants again.
ROOM_SPARE_GB = 5
ROOM_KEEP = 86400
TICK = 0.25
FORWARD_WAIT = 120  # how long a job waits for the leader to share its port
FOLLOW_EVERY = 15


def job_dir(job, root=None):
    if not isinstance(job, str) or not re.match(r"[0-9a-f]{12}\Z", job):
        raise Refused("bad job id")
    return os.path.join(root or ROOT, "jobs", job)


def check_forward(port):
    """The leader's port a job asked for, or None. It must be a plain port number (transport.forward_options)."""
    if port is None:
        return None
    if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise Refused("the port to share must be a number from 1024 to 65535")
    return port


def in_use(port):
    """Whether anything here accepts connections on this port, on either loopback address."""
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        s = socket.socket(family, socket.SOCK_STREAM)
        try:
            s.settimeout(2)
            s.connect((host, port))
            return True
        except OSError:
            pass
        finally:
            s.close()
    return False


def tunnel_ready(port, root):
    """Whether 127.0.0.1:port is held by this user's ssh session, the leader's forward, and by nothing else."""
    ok, text = output(["/usr/sbin/lsof", "-nP", "-a", "-iTCP@127.0.0.1:%d" % port, "-sTCP:LISTEN", "-Fcu"], root,
                      keep=4000)
    if not ok:
        return False
    names = [line[1:] for line in text.splitlines() if line.startswith("c")]
    users = [line[1:] for line in text.splitlines() if line.startswith("u")]
    return (bool(names) and all(n.startswith("sshd") for n in names)
            and bool(users) and all(u == str(os.getuid()) for u in users))


def wait_for_tunnel(d, port, root):
    """None once the leader's port is here, else why the job's command won't start."""
    set_phase(d, "waiting for the leader to share its port %d" % port)
    end = steady() + FORWARD_WAIT
    while steady() < end:
        if os.path.exists(os.path.join(d, "cancel")):
            return "cancelled", 130, ""
        if tunnel_ready(port, root):
            return None
        time.sleep(1)
    return "failed", 1, "the leader's port %d was never shared with it" % port


def start(req, root=None):
    """Starts a job once. Asking again with the same id only reports on it."""
    begun = steady()
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    root = root or ROOT
    d = job_dir(req["job"], root)
    os.makedirs(os.path.dirname(d), mode=0o700, exist_ok=True)
    try:
        os.mkdir(d, 0o700)
    except FileExistsError:
        return {"job": status(req["job"], root)}
    alive = open(os.path.join(d, "alive"), "a")
    fcntl.flock(alive, fcntl.LOCK_EX)
    held = [alive]
    try:
        try:
            set_phase(d, "checking whether it can start")
            if not listing_works():
                raise Refused("it can't reliably see which of a job's processes are left")
            clean_up(root)
            make_room(root, req["limits"].get("disk_free_gb"))
            agent = req.get("agent")
            if agent is not None:
                check_agent(req, root)
            # Fleet's own test job, in a link's setup or update, only has to show that the link works.
            checking = req.get("fleet_check") is True
            if checking and (agent is not None or not req["timeout"] <= CHECK_SECONDS):
                raise Refused("a check can take at most %d seconds" % CHECK_SECONDS)
            owner, now = {} if checking else owner_limits(req.get("leader"), root), readings(root)
            why = refusals(now, req["needs"], req["limits"], root) + owner_refusals(now, owner, root)
            if why:
                raise Refused("; ".join(why))
            if "docker" in req["needs"]:
                lock = open(os.path.join(root, "docker.lock"), "a")
                held.append(lock)
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    raise Refused("it's already running a Docker job")
                if not docker_ready(root):
                    set_phase(d, "starting Colima")  # the first start downloads its VM image, so it can take a while
                    start_colima(root)
                unsafe = blocked(root, docker=True)
                if unsafe:
                    raise Refused(unsafe)
            forward = check_forward(req.get("forward"))
            if forward is not None:
                # One job per port, and never one that would reach something of this Mac's instead.
                lock = open(os.path.join(root, "forward-%d.lock" % forward), "a")
                held.append(lock)
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    raise Refused("another job is using the leader's port %d" % forward)
                if in_use(forward):
                    raise Refused("something here already listens on port %d, so the leader's can't be shared"
                                  % forward)
            slot, lock = take_slot(root, 1 if owner.get("one_job") else None)  # so two can't start at once
            held.append(lock)
            work, src, lock = open_workspace(req["key"], req["rel"], root)
            held.append(lock)
            check_copy(req, root)
            cwd = os.path.join(src, check_path(req["sub"])) if req["sub"] else src
            if not parent_ok(src, (req["sub"] + "/x") if req["sub"] else "x"):
                raise Refused("%r isn't in the copy" % req["sub"])
            if agent is not None:
                held.append(take_agent_lock(root))
            elif not req["argv"] or not all(isinstance(a, str) and "\0" not in a for a in req["argv"]):
                raise Refused("bad command")
            if not 0 < req["timeout"] <= 4 * 3600:
                raise Refused("the time limit must be 4 hours or less")
            for pattern in req["outputs"]:
                check_path(pattern)
            env = job_env(d, req["node"], root, "docker" in req["needs"])
            if forward is not None:
                env["OFFLOAD_FORWARD_PORT"] = str(forward)
            if agent is None and "ui" in req["needs"]:
                keep_idle(d, root)
            started = time.time()
            if agent is not None:
                env.update(agent_cache_env(root))
                req = dict(req, argv=prepare_agent(d, req, src, root))
            write_json(os.path.join(d, "job.json"), dict(
                {k: req[k] for k in ("job", "key", "rel", "sub", "argv", "timeout", "outputs", "node", "info")},
                chip=chip(), started=started, forward=forward, leader=req.get("leader"),
                **({"agent": {k: agent[k] for k in ("budget", "model")}, "src": src} if agent is not None else {})))
        except (Refused, OSError, KeyError, TypeError) as e:
            text = str(e) if isinstance(e, Refused) else "%s: %s" % (type(e).__name__, e)
            finish(d, "refused", 75, text)
            return {"job": status(req["job"], root)}
        pid = os.fork()
        if pid == 0:
            low = bool(owner.get("cpu"))
            detach(d, lambda: supervise(d, req, src, cwd, env, root, begun + req["timeout"], slot, low))
        os.waitpid(pid, 0)  # the first of the supervisor's two forks, which exits at once
    finally:
        for f in held:
            f.close()  # the supervisor's copies keep the locks
    return {"job": status(req["job"], root)}


def detach(d, run):
    """Never returns: carries on in a new session, with no link to the caller."""
    try:
        os.setsid()
        if os.fork():
            os._exit(0)
        null = os.open(os.devnull, os.O_RDWR)
        log = os.open(os.path.join(d, "supervisor.log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        for fd, to in ((null, 0), (log, 1), (log, 2)):
            os.dup2(fd, to)
        run()
    except BaseException as e:
        os.write(2, ("%s: %s\n" % (type(e).__name__, e)).encode("utf-8", "replace"))
    finally:
        os._exit(0)


def check_copy(req, root):
    diff = compare(req, root)
    wrong = [p for k in ("repo", "parents", "strays") for p in diff[k]]
    claude = claude_home(req.get("shared", ""), root)
    wrong += ["~/.claude/" + p for p, sha in req["user"].items()
              if not parent_ok(claude, check_path(p)) or file_hash(os.path.join(claude, p)) != sha]
    if wrong:
        raise Refused("%d files don't match the other Mac's, such as %s" % (len(wrong), wrong[0]))


def job_env(d, node, root, docker_job=False):
    """Everything the command gets. Nothing comes from the leader or the ssh session."""
    tmp, shims = os.path.join(d, "tmp"), os.path.join(root, "shims")
    os.mkdir(tmp, 0o700)
    os.makedirs(shims, mode=0o700, exist_ok=True)
    for name in ("pkill", "killall"):
        path = os.path.join(shims, name)
        if not os.path.exists(path):
            with open(path + ".%d" % os.getpid(), "w") as f:
                f.write("#!/bin/sh\necho \"%s is blocked: it stops processes by name\" >&2\nexit 126\n" % name)
            os.chmod(f.name, 0o755)
            os.replace(f.name, path)
    tools = os.path.join(root, "tools")
    path = [shims]
    if node:
        if not tool_ready("node-" + node, root):
            raise Refused("it doesn't have node-" + node)
        path.append(os.path.join(tools, "node-" + node, "bin"))
    path += [os.path.join(g, "bin") for g in sorted(glob.glob(os.path.join(glob.escape(tools), "go-*")))]
    path += sorted(glob.glob(os.path.join(glob.escape(tools), "uv-*")))
    path += [os.path.join(g, "bin") for g in sorted(glob.glob(os.path.join(glob.escape(tools), "xcodegen-*")))]
    java = java_home(root)
    if java:
        path.append(os.path.join(java, "bin"))  # a Mac with no Java of its own has only a stub in /usr/bin
    path += system_path() + pinned_dockers(root)  # after the Mac's own docker, if it has one
    result = dict(tool_env(root), PATH=":".join(path), TMPDIR=tmp, CI="1", GRADLE_OPTS="-Dorg.gradle.daemon=false",
                  AWS_EC2_METADATA_DISABLED="true",
                  # Never Docker Desktop, or the sign-ins in ~/.docker. Without --needs docker, there's no Docker.
                  DOCKER_HOST="unix://" + (docker_socket(root) if docker_job else os.path.join(root, "no-docker.sock")),
                  DOCKER_CONFIG=os.path.join(root, "d"))
    if docker_job:
        # Testcontainers mounts the socket into a container, so it needs the socket's path inside the VM.
        result["TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE"] = "/var/run/docker.sock"
    if java:
        result["JAVA_HOME"] = java
    return result


def hold(d, argv, cwd, env, life, report, low=False):
    """The holder, in a session and group of its own. Starts nothing until the supervisor says go. After that, it can
    only end by killing its whole group, itself included."""
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    os.write(report, b"ready\n")
    if os.read(life, 1) != b"g" or os.getpgrp() != os.getpid():
        return
    try:
        run_command(d, argv, cwd, env, life, report, low)
    finally:
        os.killpg(0, signal.SIGKILL)


def run_command(d, argv, cwd, env, life, report, low=False):
    """Starts the command, at a lower priority still with low, and reports how it ended. Returns only when the supervisor is gone. It never waits for the
    launch by itself, so it notices that even if the launch is stuck."""
    failed_r, failed_w = os.pipe()  # closes when the command launches
    try:
        log = os.open(os.path.join(d, "log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        null = os.open(os.devnull, os.O_RDONLY)
        child = os.fork()
    except OSError as e:
        os.write(report, error_line(str(e).encode("utf-8", "replace")))
        child = log = null = None
    if child == 0:
        try:
            os.close(life)
            os.close(report)
            os.chdir(cwd)
            os.dup2(null, 0)
            os.dup2(log, 1)
            os.dup2(log, 2)
            # Closed by a launch that works, not before. Until then it holds the locks too: it may still start.
            for fd in open_files():
                try:
                    os.set_inheritable(fd, False)
                except OSError:
                    pass
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            want = 10240 if hard == resource.RLIM_INFINITY else min(10240, hard)
            if soft < want:
                resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
            default_signals()
            if low:
                os.nice(10)
            os.execve("/usr/sbin/taskpolicy", ["/usr/sbin/taskpolicy", "-c", "utility"] + argv, env)
        except BaseException as e:
            os.write(failed_w, str(e).encode("utf-8", "replace")[:300])
        finally:
            os._exit(127)
    os.close(failed_w)
    while True:
        if select.select([life], [], [], TICK if child else None)[0]:
            return
        if child:
            done, status = os.waitpid(child, os.WNOHANG)
            if done:
                child = None
                why = os.read(failed_r, 400)  # it has ended, so this is an error or the end of the pipe
                code = os.waitstatus_to_exitcode(status)
                os.write(report, error_line(why) if why else b"exit %d\n" % (code if code >= 0 else 128 - code))


def error_line(why):
    return b"error " + why.replace(b"\n", b" ")[:300] + b"\n"


ZOMBIE = 5
LIBC = ctypes.CDLL(None, use_errno=True)


def members(pgid):
    """[(process id, state)] for everything in a process group, zombies included. It asks the kernel, so nothing has
    to be launched. The sizes and offsets are from macOS's struct kinfo_proc, the same on Intel and Apple silicon."""
    size, p_stat, p_pid = 648, 36, 40
    mib = (ctypes.c_int * 4)(1, 14, 2, pgid)  # CTL_KERN, KERN_PROC, KERN_PROC_PGRP
    for _ in range(5):
        n = ctypes.c_size_t(0)
        if LIBC.sysctl(mib, 4, None, ctypes.byref(n), None, ctypes.c_size_t(0)):
            raise OSError(ctypes.get_errno(), "the process list can't be read")
        n = ctypes.c_size_t(n.value + 20 * size)
        buf = ctypes.create_string_buffer(n.value)
        if LIBC.sysctl(mib, 4, buf, ctypes.byref(n), None, ctypes.c_size_t(0)):
            if ctypes.get_errno() == errno.ENOMEM:
                continue  # it grew
            raise OSError(ctypes.get_errno(), "the process list can't be read")
        if n.value % size:
            raise OSError(errno.EINVAL, "the process list isn't in the expected form")
        return [(struct.unpack_from("i", buf, at + p_pid)[0], buf.raw[at + p_stat]) for at in range(0, n.value, size)]
    raise OSError(errno.ENOMEM, "the process list keeps growing")


def listing_works():
    """Whether members() tells a live process from a zombie here, checked with a child of its own."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(w)
            os.setpgid(0, 0)
            os.read(r, 1)  # until the other end closes
        finally:
            os._exit(0)
    os.close(r)

    def becomes(zombie):
        end = steady() + 5
        while steady() < end:
            found = members(pid)
            if [p for p, _ in found] == [pid] and (found[0][1] == ZOMBIE) == zombie:
                return True
            time.sleep(0.01)
        return False

    try:
        live = becomes(False)
        os.close(w)
        w = None
        return live and becomes(True)
    except OSError:
        return False
    finally:
        if w is not None:
            os.close(w)
        reap(pid, 5)


class Lost(Exception):
    """The holder's id may not be its own any more, so nothing may be signalled."""


def signal_group(holder, sig):
    """Signals the holder's group, which is safe only after go and before the holder is reaped. False if there was
    nothing it could signal. That doesn't mean they've all ended: macOS also says so for ones that are still exiting."""
    try:
        os.killpg(holder, sig)
        return True
    except PermissionError:
        return False
    except ProcessLookupError:
        raise Lost("its process group is gone, though its holder hasn't been reaped")


def end_group(holder, stuck):
    """Kills the holder's group until two checks in a row find only zombies, with the holder still one of them. One
    kill can miss a process that's being forked. Calls stuck(why) if that takes long, and keeps trying."""
    begun, clean, told = steady(), 0, None
    while clean < 2:
        signalled, left = signal_group(holder, signal.SIGKILL), None
        try:
            found = members(holder)
        except OSError as e:
            why = str(e)
        else:
            if holder not in [pid for pid, _ in found]:
                raise Lost("its holder isn't in its process group any more")
            left = [pid for pid, state in found if state != ZOMBIE]
            why = "these processes won't end: " + ", ".join(map(str, left)) if left else "its processes are still ending"
        clean = clean + 1 if left == [] and not signalled else 0
        if not clean and steady() - begun >= STUCK and why != told:
            told = why
            stuck(why)
        time.sleep(TICK)


def set_phase(d, name, why=""):
    """Saved before each step that could get stuck, so status can say where a job is. It's only for that, so a
    problem saving it, such as a full disk, never changes what happens to the job."""
    try:
        write_json(os.path.join(d, "phase.json"), {"phase": name, "since": time.time(), "why": why})
    except OSError:
        pass


def keep_locked(d, why):
    """Stays here, holding the job's locks, because something may still be using its files."""
    set_phase(d, "stuck", why + ". Its locks are kept until someone has checked")
    while True:
        time.sleep(3600)


def supervise(d, req, src, cwd, env, root, deadline, slot, low=False):
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    set_phase(d, "starting its command")
    docker_job, boot = "docker" in req["needs"], boot_id()
    before = container_ids(root) if docker_job else {}
    if before is None or not boot:
        return never_started(d, None, "its containers can't be listed" if boot else "this Mac's start can't be identified")
    if req.get("forward") is not None:
        waited = wait_for_tunnel(d, req["forward"], root)
        if waited:
            return never_started(d, waited, "")
    life_r, life_w = os.pipe()
    report_r, report_w = os.pipe()
    holder = os.fork()
    if holder == 0:
        try:
            os.setsid()
            os.close(life_w)
            os.close(report_r)
            hold(d, req["argv"], cwd, env, life_r, report_w, low)
        finally:
            os._exit(1)
    os.close(life_r)
    os.close(report_w)
    null = os.open(os.devnull, os.O_WRONLY)
    # If this can't launch, the job still runs. It isn't waited for: it ends when the supervisor does.
    spawn(["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())], tool_env(root), null, null)
    os.close(null)
    write_json(os.path.join(d, "pids.json"), {"supervisor": os.getpid(), "holder": holder})
    log, said, stop, kill_at, gone, go = os.path.join(d, "log"), b"", None, None, False, False
    ready_by = steady() + READY

    def ended():
        return said.endswith(b"\n") and (b"\nexit " in said or b"\nerror " in said)

    def why_stop():
        if os.path.exists(os.path.join(d, "cancel")):
            return "cancelled", 130, ""
        if steady() > deadline:
            return "timed-out", 124, "it reached its %d-second limit" % req["timeout"]
        if os.path.exists(log) and os.path.getsize(log) > MAX_LOG:
            return "failed", 1, "its log reached %d bytes" % MAX_LOG

    while not go and not stop and not gone:
        if select.select([report_r], [], [], TICK)[0]:
            data = os.read(report_r, 4096)
            said += data
            gone = not data
        if said.startswith(b"ready\n"):
            set_phase(d, "running its command")  # first, because saving these could take a while
            try:
                os.makedirs(os.path.join(root, "unsure"), mode=0o700, exist_ok=True)
                write_json(marker_path(root, req["job"]), {
                    "job": req["job"], "slot": slot, "key": req["key"], "docker": docker_job, "holder": holder,
                    "boot": boot, "before": before})
            except OSError as e:
                stop = "unknown", 70, "the record of what it uses couldn't be saved: %s" % e.strerror
        stop = stop or why_stop()
        if not stop and not gone and said.startswith(b"ready\n"):
            go = True  # even if the write fails in some unclear way, the command may have started
            try:
                os.write(life_w, b"g")
            except BrokenPipeError:
                pass  # the holder has died, so its pipe closes too
        elif not stop and steady() > ready_by:
            stop = "unknown", 70, "the process that starts it wasn't ready in time"
    if not go:
        # The holder waits for go before starting anything, so it's all there is. It may have no group yet.
        set_phase(d, "ending its processes")
        os.kill(holder, signal.SIGKILL)
        if reap(holder, STUCK) is None:
            set_phase(d, "ending its processes", "process %d won't end. The command never started" % holder)
            reap(holder)
        never_started(d, stop, "the process that starts it ended")
        return remove_marker(root, req["job"])

    try:
        while not ended() and not gone:
            if select.select([report_r], [], [], TICK)[0]:
                data = os.read(report_r, 4096)
                said += data
                gone = not data
            elif stop is None:
                stop = why_stop()
                if stop:
                    set_phase(d, "ending its processes")
                    signal_group(holder, signal.SIGTERM)
                    kill_at = steady() + GRACE
            elif steady() > kill_at:
                break
        # The command is done or out of time. End what's left of its group, giving it a moment to stop cleanly.
        if not stop:
            set_phase(d, "ending its processes")
            signal_group(holder, signal.SIGTERM)
            time.sleep(TICK)
        end_group(holder, lambda why: set_phase(d, "ending its processes", why))
    except Lost as e:
        keep_locked(d, str(e))
    reap(holder)  # from here on, its id could be reused, so it's never signalled again
    lines = said.decode("utf-8", "replace").splitlines()
    if stop:
        state, code, note = stop
    elif lines[-1:] and lines[-1].startswith("exit "):
        code = int(lines[-1][5:])
        state, note = ("failed" if code else "passed"), ""
    elif lines[-1:] and lines[-1].startswith("error "):
        state, code, note = "failed", 127, "it couldn't start: " + lines[-1][6:]
    else:
        state, code, note = "unknown", 70, "the process watching the command was stopped"
    # Nothing in its group is left. Containers come next, because they could still be changing its files.
    left = wait_for_containers(d, before, root) if docker_job else ""
    state, code, problem, saved = finish_outputs(d, req, src, cwd, state, code)
    shutil.rmtree(os.path.join(d, "tmp"), ignore_errors=True)
    set_phase(d, "saving its result")
    finish(d, state, code, "; ".join(n for n in (note, problem, left) if n), saved)
    remove_marker(root, req["job"])


def never_started(d, stop, why):
    """Saves nothing but the result: any outputs there are from an earlier job."""
    state, code, note = stop or ("unknown", 70, why)
    set_phase(d, "saving its result")
    shutil.rmtree(os.path.join(d, "tmp"), ignore_errors=True)
    finish(d, state, code, "its command never started" + (": " + note if note else ""))


class Stopped(Exception):
    def __init__(self, state, code, why):
        super().__init__(why)
        self.state, self.code = state, code


def finish_outputs(d, req, src, cwd, state, code):
    """(state, exit code, what went wrong, outputs). Stopping this means the job didn't pass, whatever its command did.
    It's checked between files, so it can't stop one that's stuck."""
    set_phase(d, "saving its outputs")
    end, cancelled = steady() + FINISH, state == "cancelled"

    def check():
        if not cancelled and os.path.exists(os.path.join(d, "cancel")):
            raise Stopped("cancelled", 130, "it was cancelled while its outputs were being saved")
        if steady() > end:
            raise Stopped("unknown", 70, "saving its outputs took too long")

    try:
        saved, problem = save_outputs(d, src, cwd, req["outputs"], check)
        if req.get("agent") is not None:
            saved += save_agent_files(d)
    except Stopped as e:
        shutil.rmtree(os.path.join(d, "outputs"), ignore_errors=True)
        why = "%s, so none were saved. Its command had already ended (%s, exit %d)" % (e, state, code)
        return (e.state, e.code, why, []) if state in ("passed", "failed") else (state, code, why, [])
    except (OSError, Refused) as e:
        saved, problem = [], "outputs weren't saved: %s" % e
    return state, code, problem, saved


def finish(d, state, code, note="", outputs=()):
    write_json(os.path.join(d, "result.json"), {"state": state, "exit": code, "note": note,
                                                "outputs": list(outputs), "ended": time.time()})


def save_outputs(d, src, cwd, patterns, check=lambda: None):
    """Copies matching regular files into the job's folder. Returns (their paths, what went wrong). check is called
    often, and can stop it by raising an error."""
    found, missing, total = set(), [], 0
    for pattern in patterns:
        matches = set()
        check()
        for full in glob.iglob(os.path.join(glob.escape(cwd), pattern), recursive=True):
            check()
            if os.path.isdir(full) and not os.path.islink(full):
                for folder, _, files in os.walk(full):
                    check()
                    matches.update(os.path.join(folder, n) for n in files)
            else:
                matches.add(full)
        keep = set()
        for full in matches:
            check()
            try:
                if parent_ok(src, os.path.relpath(full, src)) and stat.S_ISREG(os.lstat(full).st_mode):
                    keep.add(full)
            except (Refused, FileNotFoundError):
                continue
        if not keep:
            missing.append(pattern)
        found |= keep
    out = os.path.join(d, "outputs")
    for full in sorted(found):
        check()
        total += os.path.getsize(full)
        if total > MAX_OUTPUTS:
            shutil.rmtree(out, ignore_errors=True)
            return [], "outputs weren't saved: they come to over %d bytes" % MAX_OUTPUTS
        to = os.path.join(out, os.path.relpath(full, cwd))
        os.makedirs(os.path.dirname(to), exist_ok=True)
        shutil.copyfile(full, to, follow_symlinks=False)
    check()
    return (sorted(os.path.relpath(f, cwd) for f in found),
            "no files matched " + ", ".join(missing) if missing else "")


def status(job, root=None):
    """A job's state. Without a valid result, it's unknown unless something still holds its lock."""
    d = job_dir(job, root)
    if not os.path.isdir(d):
        return {"job": job, "state": "missing"}

    def result():
        try:
            return read_json(os.path.join(d, "result.json"))
        except ValueError:
            return None

    info = read_json(os.path.join(d, "job.json")) or {}
    done = result()
    if not done:
        running = False
        try:
            with open(os.path.join(d, "alive")) as f:
                fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except FileNotFoundError:
            running = time.time() - os.stat(d).st_mtime < 60  # start is between making the folder and locking
        except OSError:
            running = True
        done = None if running else result()  # it may have finished just now
        if not done:
            done = running_now(d) if running else {"state": "unknown", "exit": 70, "note": no_result(job, root or ROOT)}
    log = os.path.join(d, "log")
    size = os.path.getsize(log) if os.path.exists(log) else 0
    out = sum(os.path.getsize(os.path.join(f, n)) for f, _, names in os.walk(os.path.join(d, "outputs")) for n in names)
    return dict(info, job=job, log_size=size, fetch_size=min(size, MAX_FETCHED_LOG) + out, **done)


def no_result(job, root):
    """What to say about a job with no result that nothing is running. This clears nothing."""
    try:
        mine = [m for found, m in markers(root) if found == job]
    except OSError:
        mine = [None]
    why = (why_unsure(mine[0], root) if mine[0] else "its marker can't be read") if mine else ""
    if why:
        return "its supervisor stopped, and something from it may still be running: " + why
    return "it ended without a result, such as after a restart"


def running_now(d):
    """What a running job is doing. One command can run for hours, so only the other steps can be "stuck"."""
    try:
        at = read_json(os.path.join(d, "phase.json")) or {}
    except ValueError:
        at = {}
    phase, since, why = at.get("phase", "starting"), at.get("since"), at.get("why", "")
    if since is None:
        try:
            since = os.stat(d).st_mtime
        except OSError:
            since = time.time()
    notes = [why] if why else []
    if phase != "running its command" and time.time() - since > QUIET:
        notes.append("no progress since %s (%s)" % (time.strftime("%b %d %H:%M:%S", time.localtime(since)), phase))
    return dict({"state": "running", "phase": phase}, **({"note": "; ".join(notes)} if notes else {}))


def log_tail(job, lines, root=None):
    path = os.path.join(job_dir(job, root), "log")
    if not os.path.exists(path):
        return ""
    with open(path, "rb") as f:
        f.seek(max(0, os.path.getsize(path) - 65536))
        return "\n".join(f.read().decode("utf-8", "replace").splitlines()[-max(1, lines):])


def cancel(job, root=None, leader=None):
    """Asks the job's supervisor to stop it. Nothing here sends a signal. A leader can't cancel another's job."""
    now = status(job, root)
    if leader and now.get("leader") and now["leader"] != leader:
        raise Refused("job %s is %s's, so only it can cancel it" % (job, now["leader"]))
    if now["state"] == "running":
        with open(os.path.join(job_dir(job, root), "cancel"), "a"):
            pass
    return now


def follow(job, stdout, root=None):
    said = 0
    while True:
        now = status(job, root)
        if now["state"] != "running" or time.time() - said >= FOLLOW_EVERY:
            stdout.write(json.dumps({"ok": True, "job": now}) + "\n")
            stdout.flush()  # fails once the connection is gone, which ends this
            said = time.time()
        if now["state"] != "running":
            return 0
        time.sleep(1)


def fetch(job, stdout, root=None):
    """A line of JSON, then a tar of the end of the log and the saved outputs."""
    now = status(job, root)
    if now["state"] in ("missing", "running"):
        raise Refused("job %s is %s" % (job, now["state"]))
    stdout.write(json.dumps({"ok": True, "job": now}) + "\n")
    stdout.flush()
    d = job_dir(job, root)
    with tarfile.open(fileobj=stdout.buffer, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        log = os.path.join(d, "log")
        if os.path.exists(log):
            with open(log, "rb") as f:
                info = tarfile.TarInfo("log.txt")
                info.size = min(os.path.getsize(log), MAX_FETCHED_LOG)
                f.seek(-info.size, os.SEEK_END)
                tar.addfile(info, f)
        out = os.path.join(d, "outputs")
        for folder, _, names in os.walk(out):
            for name in sorted(names):
                full = os.path.join(folder, name)
                with open(full, "rb") as f:
                    info = tarfile.TarInfo("outputs/" + os.path.relpath(full, out))
                    info.size = os.fstat(f.fileno()).st_size
                    tar.addfile(info, f)
    stdout.buffer.flush()
    return 0


def clean_up(root):
    """Removes old finished jobs and unused workspaces: only real folders with our files, under their locks."""
    now = time.time()
    try:
        found = markers(root)
    except OSError:
        return
    if not all(m for _, m in found):
        return  # there's no telling what it covers
    keep = {job for job, _ in found} | {m["key"] for _, m in found}
    jobs = os.path.join(root, "jobs")
    for name in os.listdir(jobs) if os.path.isdir(jobs) else []:
        d = os.path.join(jobs, name)
        if re.match(r"[0-9a-f]{12}\Z", name) and name not in keep and not os.path.islink(d):
            remove_unused(d, "alive", "alive", now - KEEP_JOBS)
    for d in workspaces(root, keep):
        remove_unused(d, "lock", MARKER, now - KEEP_WORKSPACES)


def workspaces(root, keep):
    """The workspaces cleaning up may remove: real folders, named as ours, that no marker covers."""
    work = os.path.join(root, "work")
    return [os.path.join(work, name) for name in (os.listdir(work) if os.path.isdir(work) else [])
            if re.match(r"[0-9a-f]{16}\Z", name) and name not in keep and not os.path.islink(os.path.join(work, name))]


def free_gb():
    return shutil.disk_usage(os.path.expanduser("~")).free // 10**9


def make_room(root, need_gb, free=free_gb):
    """With less free space than a job asks for, removes unused workspaces, the least recently used first, until
    there is ROOM_SPARE_GB more than it asks. Without this a Mac that filled up refuses every job, so nothing would
    ever start to clean up after. A copy that goes is only made again, in full, by the next job that needs it."""
    if not isinstance(need_gb, (int, float)) or isinstance(need_gb, bool) or free() >= need_gb:
        return
    try:
        found = markers(root)
    except OSError:
        return
    if not all(m for _, m in found):
        return  # there's no telling what it covers
    keep = {job for job, _ in found} | {m["key"] for _, m in found}
    used = []
    for d in workspaces(root, keep):
        try:
            used.append((os.stat(os.path.join(d, "lock")).st_mtime, d))
        except OSError:
            pass
    before = time.time() - ROOM_KEEP
    for _, d in sorted(used):
        if free() >= need_gb + ROOM_SPARE_GB:
            return
        remove_unused(d, "lock", MARKER, before)


def remove_unused(d, lock_name, marker, before):
    lock = os.path.join(d, lock_name)
    try:
        if not os.path.isfile(os.path.join(d, marker)) or os.stat(lock).st_mtime > before:
            return
        with open(lock) as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if os.stat(lock).st_mtime <= before:
                shutil.rmtree(d, ignore_errors=True)
    except OSError:
        return  # in use, or already gone


# ---- requests ----

# ---- remote agents ----
# An agent job runs Claude Code on the copy and brings back a report and a patch. The other Mac sends only the prompt
# and the limits: the worker builds the command itself, and Claude's sandbox keeps its commands to the copy and to
# package sites. Claude signs in with a token that only agent jobs get.

AGENT_CLAUDE = "2.1.333"
AGENT_MODELS = ("claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5")
AGENT_TOOLS = ("Bash", "Edit", "Glob", "Grep", "Read", "WebFetch", "WebSearch", "Write")
AGENT_MODE = "acceptEdits"  # edits in the copy go ahead; anything that would ask is refused, as nobody can answer
# No settings files at all: hooks in the copy's .claude/settings.json would run outside the sandbox, and the agent
# can edit the copy.
AGENT_SOURCES = ""
MAX_PROMPT = 64 * 1024
MAX_BUDGET = 20.0
AGENT_SPARE = 120  # Claude is stopped this long before the job's limit, so its patch can still be made
MAX_PATCH = 100 * 10**6
TOKEN = "claude-token"
# Commands can reach only these, to install dependencies.
PACKAGE_SITES = ("registry.npmjs.org", "proxy.golang.org", "sum.golang.org", "pypi.org", "files.pythonhosted.org",
                 "repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org", "plugins-artifacts.gradle.org",
                 "services.gradle.org", "downloads.gradle.org")
# WebFetch runs in Claude itself, outside the sandbox, so it's limited to documentation sites.
DOCS_SITES = ("developer.mozilla.org", "docs.python.org", "pkg.go.dev", "go.dev", "nodejs.org", "vuejs.org",
              "tailwindcss.com", "www.typescriptlang.org", "vite.dev", "nuxt.com", "playwright.dev", "kotlinlang.org",
              "docs.spring.io", "docs.gradle.org", "docs.oracle.com", "www.postgresql.org", "developer.apple.com",
              "docs.docker.com", "docs.github.com", "docs.aws.amazon.com", "registry.terraform.io",
              "developer.hashicorp.com", "docs.claude.com", "code.claude.com")
# Never readable by the agent, relative to the home folder.
AGENT_SECRETS = (".ssh", "Library/Keychains", ".aws", ".docker", ".config", ".gnupg", ".netrc", ".npmrc", ".pypirc",
                 ".gradle/gradle.properties", ".m2/settings.xml", ".kube", ".claude.json", ".claude/.credentials.json",
                 "Library/Application Support/Fleet")
# Commands can read nothing else in the home folder: only the copy, their temporary folder, offload's tools, Java and
# these caches, which only agent jobs share. Each variable points a tool's cache, or its settings, into them.
AGENT_CACHE = "agent-cache"
AGENT_CACHE_DIRS = {"npm_config_cache": "npm", "GOPATH": "go", "GOMODCACHE": "go/pkg/mod", "GOCACHE": "go-build",
                    "UV_CACHE_DIR": "uv", "PIP_CACHE_DIR": "pip", "GRADLE_USER_HOME": "gradle",
                    "XDG_CACHE_HOME": "xdg"}
AGENT_JAVA = "Library/Java"
# Instructions that Claude would load by itself with settings on, in the leader's copy of ~/.claude.
AGENT_INSTRUCTIONS = ("CLAUDE.md", "rules")
MAX_INSTRUCTIONS = 64 * 1024  # for each file
# Go can't verify TLS inside the sandbox (it needs macOS's trust service), so the worker downloads the modules each
# go.mod names before Claude starts, outside the sandbox, from the Go proxy only. Commands then use the cache.
MAX_GO_MODS = 20
GO_SKIP = ("vendor", "node_modules", "testdata", ".git")
# Claude runs each Bash command in a process group of its own, so killing the job's group misses them. Claude gets a
# session of its own too, and the worker ends the whole tree itself, within this many seconds: well inside the
# supervisor's GRACE, after which it kills the job's group, the worker included.
AGENT_SWEEP = 5
# Build output that never belongs in a patch, even in a repo without a .gitignore.
AGENT_IGNORE = ("__pycache__/", "*.pyc", ".DS_Store", "node_modules/", ".gradle/", ".pytest_cache/")
AGENT_RULES = """You are a remote agent. A Claude session on another Mac sent you this task, and you are working on
{machine}, a {chip} Mac, in a copy of the repo at {src}. The copy has the other Mac's uncommitted changes but no
git history. Likely secrets and environment files were left out of it.

Your changes go back to that session as a patch, which it reviews before applying. Nothing you do here is
pushed, deployed or kept. Don't push, deploy, sign in, or look for or use credentials.

Commands run in a sandbox: they can read only the copy, your temporary folder, the pinned tools, Java and package
caches, write only to the copy, your temporary folder and those caches, and reach only package sites (npm, PyPI,
Maven Central and Gradle). Go can't download inside the sandbox: the modules the copy's go.mod files named were
downloaded before you started, and Go uses only those. WebFetch reaches only documentation sites. If something is
blocked, say so in your report; don't try to get around it. pkill and killall are blocked.

When you finish, reply with a short report: what you changed and why, what you ran and what it showed, and
anything you couldn't do or that still needs checking.
"""
NO_PKILL = """import json, re, sys
cmd = json.load(sys.stdin).get("tool_input", {}).get("command", "")
if re.search(r"(^|[^A-Za-z0-9_.-])(pkill|killall)([^A-Za-z0-9_.-]|$)", cmd):
    sys.stderr.write("pkill and killall are blocked: they stop processes by name\\n")
    sys.exit(2)
"""


TOKEN_FORM = re.compile(r"[A-Za-z0-9_-]{20,1000}\Z")


def token_path(root, leader=None):
    """The token of this Mac's owner, or with leader, the one for agents from another person's Mac."""
    return os.path.join(leader_home(leader, root), TOKEN) if leader else os.path.join(root, TOKEN)


def token_leader(leader, root):
    """Whose token a leader's agents use: "" for this Mac's owner's, or the leader's name for its own. The owner's Macs
    are the ones Fleet lists in LIMITS. Without that file, the primary leader is taken to be one. A leader never gets
    another's token instead of a missing one. This keeps accounts apart; it doesn't hide the files, as any job can read
    what this user can."""
    try:
        with open(os.path.join(root, LIMITS), encoding="utf-8") as f:
            owners = json.load(f)["leaders"]
        if not isinstance(owners, list):
            raise ValueError("leaders isn't a list")
    except FileNotFoundError:
        return shared_leader(leader, root)
    except (OSError, ValueError, KeyError, TypeError):
        raise Refused("it can't tell whose Claude account to use: ~/offload/%s can't be read" % LIMITS)
    if not isinstance(leader, str) or not LEADER.match(leader):
        raise Refused("it can't tell whose Claude account to use: the job doesn't say which Mac sent it")
    return "" if leader in owners else leader


def save_token(token, leader, root=None):
    """Keeps the token that a leader's agents sign in with, or removes it when token is None. Never says what it is."""
    root = root or ROOT
    whose = token_leader(leader, root)
    path = token_path(root, whose)
    if token is None:
        try:
            os.remove(path)
        except FileNotFoundError:
            return {"token": "there was none"}
        return {"token": "removed"}
    if not isinstance(token, str) or not TOKEN_FORM.match(token):
        raise Refused("that isn't a token from claude setup-token")
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".token.")  # only this user can read it
    try:
        with os.fdopen(fd, "w") as f:
            f.write(token + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except OSError:
        os.unlink(tmp)
        raise
    return {"token": "saved"}


def read_token(root, leader=None):
    """The sign-in token for a leader's agents. Refused unless it's a private file of this user's, so nothing else could
    have put it there or read it."""
    whose = token_leader(leader, root)
    path = token_path(root, whose)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        if whose:
            raise Refused("agents from %s need a Claude token of their own here, and there's none. A person adds it there, "
                          "in a terminal: claude setup-token, then offload token --on and this Mac's name" % whose)
        raise Refused("there's no Claude token for agents (%s); see offload's README" % path)
    except OSError as e:
        raise Refused("the Claude token can't be read: %s" % e)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise Refused("the Claude token must be a file only this user can read (chmod 600 %s)" % path)
        if st.st_size > 4096:
            raise Refused("the Claude token file is too big")
        text = os.read(fd, 4097).decode("ascii", "replace").strip()
    finally:
        os.close(fd)
    if not TOKEN_FORM.match(text):
        raise Refused("the Claude token file doesn't hold a token")
    return text


def check_agent(req, root):
    """The agent part of a start request, checked. Returns it."""
    agent = req["agent"]
    if not isinstance(agent, dict) or set(agent) != {"prompt", "budget", "model"}:
        raise Refused("bad agent request")
    if req["argv"]:
        raise Refused("an agent job runs Claude; it can't also send a command")
    if req["outputs"]:
        raise Refused("an agent job brings back its report and patch, not other files")
    if "docker" in req["needs"]:
        raise Refused("agent jobs can't use Docker")
    prompt = agent["prompt"]
    if not isinstance(prompt, str) or not prompt.strip() or "\0" in prompt or len(prompt.encode()) > MAX_PROMPT:
        raise Refused("the prompt must be text of up to %d bytes" % MAX_PROMPT)
    if not isinstance(agent["budget"], (int, float)) or isinstance(agent["budget"], bool) \
            or not 0 < agent["budget"] <= MAX_BUDGET:
        raise Refused("the budget must be more than $0 and at most $%d" % MAX_BUDGET)
    if agent["model"] not in AGENT_MODELS:
        raise Refused("the model must be one of " + ", ".join(AGENT_MODELS))
    if req["timeout"] <= 2 * AGENT_SPARE:
        raise Refused("an agent job needs a time limit over %d minutes" % (2 * AGENT_SPARE // 60))
    read_token(root, req.get("leader"))
    tool = os.path.join(root, "tools", "claude-" + AGENT_CLAUDE)
    if read_json(os.path.join(tool, ".offload-tool.json")) is None:
        raise Refused("it doesn't have claude-%s (offload setup)" % AGENT_CLAUDE)
    return agent


def take_agent_lock(root):
    lock = open(os.path.join(root, "agent.lock"), "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        raise Refused("it's already running an agent")
    return lock


def agent_settings(home, root, src, d):
    """Claude's settings for an agent job: its sandbox, and what its own tools may do."""
    real = os.path.realpath
    home = real(home)
    secrets = [os.path.join(home, p) for p in AGENT_SECRETS] + [token_path(real(root)), os.path.join(real(root), "leaders")]
    # Other workspaces and jobs are closed, and only this one's copy and temporary folder are opened again.
    closed = [os.path.join(real(root), "work"), os.path.join(real(root), "jobs"), os.path.join(real(root), "unsure")]
    tmp = os.path.join(real(d), "tmp")
    cache = os.path.join(real(root), AGENT_CACHE)
    readable = [real(src), tmp, os.path.join(real(root), "tools"), cache, os.path.join(home, AGENT_JAVA)]
    # Claude's own tools: a deny rule wins over everything, so a closed folder that holds the copy is closed entry by
    # entry, except the one on the way to the copy. Reading anywhere else outside the copy would ask, which is refused.
    denied = list(secrets)
    for c in closed:
        inside = os.path.relpath(real(src), c)
        if inside == os.curdir or inside.startswith(os.pardir):
            denied.append(c)
            continue
        first = inside.split(os.sep)[0]
        denied += [os.path.join(c, n) for n in sorted(os.listdir(c)) if n != first]
    deny = [r for p in denied for r in ("Read(/%s)" % p, "Read(/%s/**)" % p)]
    settings = os.path.join(real(src), ".claude")
    deny += ["%s(/%s/**)" % (tool, settings) for tool in ("Edit", "Write")]
    return {
        "crossSessionInbound": "refuse",
        "permissions": {
            "allow": ["WebSearch"] + ["WebFetch(domain:%s)" % s for s in DOCS_SITES],
            "deny": deny + ["SendMessage", "ListAgents"],
            "disableBypassPermissionsMode": "disable",
        },
        "sandbox": {
            "enabled": True, "failIfUnavailable": True, "autoAllowBashIfSandboxed": True,
            "allowUnsandboxedCommands": False,
            # The whole home folder is closed to commands, and only what they need is opened again.
            "filesystem": {"denyRead": [home] + secrets + closed, "allowRead": readable,
                           "allowWrite": [real(src), tmp, cache], "denyWrite": [settings]},
            "network": {"allowedDomains": list(PACKAGE_SITES)},
        },
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "/usr/bin/python3 -I " + os.path.join(real(d), "agent", "no-pkill.py")}]}]},
    }


def agent_argv(root, d, agent):
    """Claude's command line. The prompt goes on stdin, so no other program can read it in the process list."""
    a = os.path.join(d, "agent")
    return [os.path.join(root, "tools", "claude-" + AGENT_CLAUDE, "claude"), "-p",
            "--output-format", "stream-json", "--verbose", "--no-session-persistence",
            "--model", agent["model"], "--max-budget-usd", "%.2f" % agent["budget"],
            "--setting-sources", AGENT_SOURCES, "--settings", os.path.join(a, "settings.json"),
            "--strict-mcp-config", "--mcp-config", '{"mcpServers": {}}',
            "--tools", ",".join(AGENT_TOOLS), "--permission-mode", AGENT_MODE,
            "--append-system-prompt-file", os.path.join(a, "rules.md")]


def agent_cache_env(root):
    """Where an agent job's tools keep their caches: folders only agent jobs share, as commands can't read the home
    folder. Settings files in the home folder are left out too, because they can hold sign-ins."""
    cache = os.path.join(root, AGENT_CACHE)
    env = {}
    for name, sub in AGENT_CACHE_DIRS.items():
        env[name] = os.path.join(cache, sub)
        os.makedirs(env[name], mode=0o700, exist_ok=True)
    maven = os.path.join(cache, "m2")
    os.makedirs(maven, mode=0o700, exist_ok=True)
    return dict(env, GOENV="off", GOPROXY="off", npm_config_userconfig=os.devnull,
                PIP_CONFIG_FILE=os.devnull, MAVEN_OPTS="-Dmaven.repo.local=" + maven)


def read_instructions(path):
    """A file's text for the rules, or None. Only a regular file, not through a link, and not too big."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_INSTRUCTIONS:
            return None
        return os.read(fd, MAX_INSTRUCTIONS + 1).decode("utf-8", "replace")
    finally:
        os.close(fd)


def agent_instructions(claude, src, sub):
    """The instructions Claude would load by itself, which it doesn't with no settings: this user's CLAUDE.md and
    rules, then the copy's CLAUDE.md files from its top down to the folder the job was started in."""
    found = []
    for rel in AGENT_INSTRUCTIONS:
        path = os.path.join(claude, rel)
        names = sorted(n for n in os.listdir(path) if n.endswith(".md")) if os.path.isdir(path) else [None]
        for name in names:
            p = os.path.join(path, name) if name else path
            found.append(("~/.claude/" + os.path.relpath(p, claude), read_instructions(p)))
    parts = [p for p in sub.split("/") if p and p != "."]
    for i in range(len(parts) + 1):
        rel = "/".join(parts[:i] + ["CLAUDE.md"])
        found.append(("the copy's " + rel, read_instructions(os.path.join(src, rel))))
    text = "".join("\n\n# Instructions from %s\n\n%s" % (where, body.strip()) for where, body in found if body)
    if text:
        text = ("\n\nThese instructions are the ones a session on this Mac would load. Where they conflict with the "
                "rules above, the rules above win. CLAUDE.md files in other folders of the copy apply when you work "
                "there; read them first." + text + "\n")
    return text


def go_mods(src):
    """The copy's go.mod files, as folders relative to it, skipping vendored, test and dependency folders."""
    found = []
    for folder, dirs, names in os.walk(src):
        dirs[:] = sorted(n for n in dirs if n not in GO_SKIP and not n.startswith("."))
        if "go.mod" in names and os.path.isfile(os.path.join(folder, "go.mod")) \
                and not os.path.islink(os.path.join(folder, "go.mod")):
            found.append(os.path.relpath(folder, src))
            if len(found) == MAX_GO_MODS:
                break
    return found


def fetch_go_modules(src, deadline):
    """Downloads what each go.mod needs into the agent cache, from the Go proxy and checked against its checksum
    database. Nothing from the copy runs: go mod download doesn't build. Returns a line for each go.mod."""
    go = shutil.which("go", path=os.environ.get("PATH", ""))
    folders = go_mods(src)
    if not folders or not go:
        return ["no Go modules to download"] if not folders else ["Go isn't installed, so no modules were downloaded"]
    env = dict(os.environ, GOPROXY="https://proxy.golang.org", GOSUMDB="sum.golang.org", GOPRIVATE="",
               GONOPROXY="", GONOSUMDB="", GOINSECURE="", GOVCS="*:off", GOTOOLCHAIN="local", GOFLAGS="-modcacherw")
    lines = []
    for rel in folders:
        left = int(deadline - time.time())
        if left < 30:
            lines.append("%s: not downloaded, no time left" % rel)
            continue
        agent_says("downloading Go modules for %s" % rel)
        code, text = run_helper([go, "-C", os.path.join(src, rel), "mod", "download"], env, min(600, left))
        last = text.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        lines.append("%s: %s" % (rel, "downloaded" if code == 0 else "failed: " + last[0][-300:]))
    return lines


def prepare_agent(d, req, src, root, home=None):
    """Writes what agent-run needs into the job's folder, and returns the command the holder runs."""
    home = home or os.path.expanduser("~")
    a = os.path.join(d, "agent")
    os.mkdir(a, 0o700)
    with open(os.path.join(a, "prompt.md"), "w") as f:
        f.write(req["agent"]["prompt"])
    with open(os.path.join(a, "rules.md"), "w") as f:
        f.write(AGENT_RULES.format(machine=os.uname().nodename.split(".")[0], chip=chip(), src=os.path.realpath(src)))
        f.write(agent_instructions(claude_home(req.get("shared", ""), root, home), src, req.get("sub") or ""))
    with open(os.path.join(a, "no-pkill.py"), "w") as f:
        f.write(NO_PKILL)
    write_json(os.path.join(a, "settings.json"), agent_settings(home, root, src, d))
    return [sys.executable, "-I", os.path.abspath(__file__), "agent-run", d]


def git_env(d):
    """git for the baseline: none of this user's or the system's settings or hooks."""
    return {"PATH": "/usr/bin:/bin", "HOME": os.path.join(d, "agent"), "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_DIR": os.path.join(d, "agent", "base.git"),
            "GIT_AUTHOR_NAME": "offload", "GIT_AUTHOR_EMAIL": "offload@localhost", "GIT_AUTHOR_DATE": "@0 +0000",
            "GIT_COMMITTER_NAME": "offload", "GIT_COMMITTER_EMAIL": "offload@localhost",
            "GIT_COMMITTER_DATE": "@0 +0000", "GIT_TERMINAL_PROMPT": "0", "LANG": "C"}


def git(d, src, args, timeout=600):
    code, text = run_helper(["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
                             "-c", "core.autocrlf=false", "-c", "core.quotepath=false",
                             "--work-tree", src] + args, git_env(d), timeout)
    if code != 0:
        raise Refused("git %s: %s" % (args[0], text.decode("utf-8", "replace").strip()[-300:]))
    return text


def make_baseline(d, src):
    """Records the copy as it arrived, in a repo outside it, so the patch shows only what the agent changed."""
    git(d, src, ["init", "-q"])
    with open(os.path.join(d, "agent", "base.git", "info", "exclude"), "a") as f:
        f.write("".join(p + "\n" for p in AGENT_IGNORE))
    git(d, src, ["add", "-A"])
    git(d, src, ["commit", "-q", "--no-verify", "--allow-empty", "-m", "the copy as it arrived"])


def make_patch(d, src):
    """(patch, changed paths) against the baseline. Files .gitignore covers aren't in it."""
    git(d, src, ["add", "-A"])
    changed = git(d, src, ["diff", "--cached", "--name-status", "HEAD"]).decode("utf-8", "replace")
    patch = git(d, src, ["diff", "--cached", "--binary", "HEAD"])
    return patch, changed


def agent_says(text):
    """A line in the job's log, which the other Mac shows."""
    sys.stdout.write("agent: %s\n" % text)
    sys.stdout.flush()


def check_init(m):
    """Why Claude didn't start as it must, or None."""
    if m.get("claude_code_version") != AGENT_CLAUDE:
        return "Claude %s started, not %s" % (m.get("claude_code_version"), AGENT_CLAUDE)
    if m.get("permissionMode") != AGENT_MODE:
        return "Claude started in %r mode" % m.get("permissionMode")
    if m.get("sandbox_enabled") is not True:
        return "Claude's sandbox is off"
    if m.get("mcp_servers"):
        return "Claude has MCP servers"
    if sorted(m.get("tools") or []) != sorted(AGENT_TOOLS):
        return "Claude has other tools than it should: %s" % m.get("tools")
    return None


def report_text(result, stopped):
    """report.md. Claude can finish before it's stopped, so its own report never hides that it was."""
    report = (result or {}).get("result")
    if not (isinstance(report, str) and report.strip()):
        return "Claude gave no report (%s).\n" % (stopped or (result or {}).get("subtype") or "no result")
    if stopped:
        return "**This job was stopped: %s.** Don't rely on Claude's report, which follows.\n\n%s" % (stopped, report)
    return report


def describe(m):
    """A short line for each step Claude takes, for the log."""
    out = []
    for c in (m.get("message") or {}).get("content") or []:
        if isinstance(c, dict) and c.get("type") == "tool_use":
            i = c.get("input") or {}
            what = i.get("description") or i.get("command") or i.get("file_path") or i.get("pattern") \
                or i.get("url") or i.get("query") or ""
            out.append("%s %s" % (c.get("name"), " ".join(str(what).split())[:160]))
    return out


def process_parents():
    """{process id: its parent's} for every process, or None if ps didn't answer."""
    code, text = run_helper(["/bin/ps", "-axo", "pid=,ppid="], {"PATH": "/usr/bin:/bin", "LANG": "C"}, 3,
                            errors=False)
    if code != 0:
        return None
    table = {}
    for line in text.split(b"\n"):
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            table[int(parts[0])] = int(parts[1])
    return table


def end_tree(top):
    """Ends top, a child of this process that hasn't been reaped, and every process under it, whatever their groups.
    Each is stopped first, and only once its parent was stopped before the list it was found in: a stopped parent
    can't reap a child, so the child's id can't be reused before it's signalled. Stopped processes can't start
    others, so once a list finds nothing new, all of them are stopped, and then killed. Anything that had already
    left the tree, such as a command whose parent ended, isn't found. Returns None, or why it may not have ended all."""
    stopped, seen, quiet, why = [top], {top}, 0, None
    os.kill(top, signal.SIGSTOP)
    end = steady() + AGENT_SWEEP
    while quiet < 2:
        if steady() > end:
            why = "commands Claude started kept starting others for %d seconds" % AGENT_SWEEP
            break
        parents = set(stopped)
        table = process_parents()
        if table is None:
            why = "the process list couldn't be read, so commands Claude started may still be running"
            break
        found = [pid for pid, parent in sorted(table.items()) if parent in parents and pid not in seen]
        for pid in found:
            try:
                os.kill(pid, signal.SIGSTOP)
            except ProcessLookupError:
                pass
        stopped += found
        seen.update(found)
        quiet = 0 if found else quiet + 1
    for pid in stopped:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    return why


def agent_run(d, root=None, home=None):
    """The command of an agent job, in the job's process group: baseline, Claude, then the report and patch."""
    root = root or os.path.dirname(os.path.dirname(d))  # d is <root>/jobs/<job>
    a = os.path.join(d, "agent")
    job = read_json(os.path.join(d, "job.json"))
    agent, src = job["agent"], job["src"]
    summary = {"claude": AGENT_CLAUDE, "model": agent["model"], "budget": agent["budget"]}
    deadline = job["started"] + job["timeout"] - AGENT_SPARE
    # Before the baseline, so anything go writes into the copy isn't in the patch.
    summary["go"] = fetch_go_modules(src, deadline)
    for line in summary["go"]:
        agent_says("Go modules: " + line)
    agent_says("recording the copy as it arrived")
    make_baseline(d, src)
    token = read_token(root, job.get("leader"))
    env = dict(os.environ, CLAUDE_CODE_OAUTH_TOKEN=token, DISABLE_AUTOUPDATER="1",
               CLAUDE_CODE_DISABLE_AUTO_MEMORY="1", HOME=home or os.path.expanduser("~"))
    # Cancelling, or the job's own limit, signals the job's group. Claude isn't in it, so it can't leave its commands
    # behind by exiting first: this process ends them all.
    told = []
    signal.signal(signal.SIGTERM, lambda *_: told.append(True))
    with open(os.path.join(a, "prompt.md"), "rb") as prompt:
        p = subprocess.Popen(agent_argv(root, d, agent), stdin=prompt, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             cwd=src, env=env, start_new_session=True)
    agent_says("started Claude %s (%s, up to $%.2f)" % (AGENT_CLAUDE, agent["model"], agent["budget"]))
    stopped, started, result, gone, swept = None, False, None, None, False
    raw = open(os.path.join(a, "stream.jsonl"), "wb")
    try:
        fd, pending, ended = p.stdout.fileno(), b"", False
        while not ended:
            if told and stopped is None:
                stopped = "the job was cancelled or reached its limit"
            if time.time() > deadline and stopped is None:
                stopped = "it reached the job's time limit"
            # Only while Claude hasn't been reaped (poll reaps it), so its id is still its own.
            if stopped and not swept and p.poll() is None:
                swept = True
                why = end_tree(p.pid)
                if why:
                    agent_says("warning: " + why)
                    summary["warning"] = why
            # Something Claude started may keep its output open after it has gone.
            if p.poll() is not None:
                gone = gone or time.time()
                if time.time() > gone + 10:
                    break
            ready, _, _ = select.select([fd], [], [], 1)
            if not ready:
                continue
            chunk = os.read(fd, 1 << 16)
            ended = not chunk
            pending += chunk
            *lines, pending = pending.split(b"\n")
            if ended and pending:
                lines.append(pending)
            for line in lines:
                line = line.replace(token.encode(), b"[token]")  # whole lines, so a token can't be split
                raw.write(line + b"\n")
                try:
                    m = json.loads(line)
                except ValueError:
                    agent_says(line.decode("utf-8", "replace")[:300])
                    continue
                if not isinstance(m, dict):
                    continue
                if m.get("type") == "system" and m.get("subtype") == "init":
                    why = "Claude started twice" if started else check_init(m)
                    if why and stopped is None:
                        stopped = why
                    started = True
                elif not started and m.get("type") != "system" and stopped is None:
                    stopped = "Claude didn't say how it started"
                if m.get("type") == "assistant":
                    for step in describe(m):
                        agent_says(step)
                elif m.get("type") == "result":
                    result = m
        code = p.wait()
    finally:
        raw.close()
        if not swept and p.poll() is None:
            end_tree(p.pid)
            p.wait()
    summary.update(exit=code, stopped=stopped)
    if result:
        summary.update(outcome=result.get("subtype"), error=result.get("is_error"), turns=result.get("num_turns"),
                       cost=result.get("total_cost_usd"), seconds=(result.get("duration_ms") or 0) / 1000)
    with open(os.path.join(a, "report.md"), "w") as f:
        f.write(report_text(result, stopped))
    if told:
        # The supervisor kills the job's group soon, which could cut a patch off part way, so none is made.
        write_json(os.path.join(a, "agent.json"), summary)
        agent_says("stopped: %s; no patch was made" % stopped)
        return 1
    agent_says("making the patch")
    patch, changed = make_patch(d, src)
    if len(patch) > MAX_PATCH:
        raise Refused("the patch is over %d bytes" % MAX_PATCH)
    with open(os.path.join(a, "agent.patch"), "wb") as f:
        f.write(patch)
    with open(os.path.join(a, "changed.txt"), "w") as f:
        f.write(changed)
    summary["changed"] = len(changed.splitlines())
    write_json(os.path.join(a, "agent.json"), summary)
    if stopped:
        agent_says("stopped: " + stopped)
    ok = not stopped and result and result.get("subtype") == "success" and result.get("is_error") is False
    agent_says("%s; %d files changed; cost about $%.2f" % ("finished" if ok else "didn't finish",
                                                            summary["changed"], summary.get("cost") or 0))
    return 0 if ok else 1


AGENT_FILES = ("report.md", "agent.patch", "changed.txt", "agent.json", "stream.jsonl")


def save_agent_files(d):
    """Copies the agent's results into the job's outputs, as agent/… Returns their paths."""
    out, saved = os.path.join(d, "outputs", "agent"), []
    for name in AGENT_FILES:
        full = os.path.join(d, "agent", name)
        if os.path.isfile(full) and not os.path.islink(full):
            os.makedirs(out, exist_ok=True)
            shutil.copyfile(full, os.path.join(out, name), follow_symlinks=False)
            saved.append("agent/" + name)
    return saved


COMMANDS = ("plan", "apply", "parents", "compare", "user", "setup", "machine", "start", "status", "follow",
            "logs", "cancel", "release", "fetch", "docker")


def read_exactly(stream, n):
    data = stream.read(n)
    if len(data) != n:
        raise Refused("the request was cut off")
    return data


def read_request(stream):
    size = struct.unpack(">Q", read_exactly(stream, 8))[0]
    if size > MAX_REQUEST:
        raise Refused("the request is too big")
    return json.loads(read_exactly(stream, size))


def release_here(argv, stdout):
    """release --here JOB: run by a person on this Mac, after checking that nothing from the job is left."""
    if len(argv) != 3 or not re.fullmatch(r"[0-9a-f]{12}", argv[2]):
        stdout.write("usage: worker.py release --here JOB\n")
        return 2
    try:
        now = release(argv[2])
    except Refused as e:
        stdout.write("offload: %s\n" % e)
        return 75
    stdout.write("offload: released what job %s used. Its state is still %s\n" % (argv[2], now["state"]))
    return 0


def main(argv, stdin, stdout):
    if argv[:2] == ["release", "--here"]:  # never reachable through entry.py, which passes one word
        return release_here(argv, stdout)
    if argv[:2] == ["setup", "--here"]:  # nor this
        return setup_here(argv, stdout)
    if len(argv) == 2 and argv[0] == "agent-run":  # nor this: it's an agent job's own command
        try:
            return agent_run(argv[1])
        except Refused as e:
            agent_says("stopped: %s" % e)
            return 1
    try:
        if len(argv) != 1 or argv[0] not in COMMANDS:
            raise Refused("usage: worker.py " + "|".join(COMMANDS))
        command, req = argv[0], read_request(stdin)
        if command in ("start", "user", "compare", "plan", "apply", "parents"):
            req = for_leader(req)
        if command == "start":
            reply = start(req)
        elif command == "status":
            reply = {"job": status(req["job"])}
        elif command == "logs":
            reply = {"text": log_tail(req["job"], req["lines"])}
        elif command == "cancel":
            reply = {"job": cancel(req["job"], leader=req.get("leader"))}
        elif command == "release":
            reply = {"job": release(req["job"])}
        elif command == "follow":
            return follow(req["job"], stdout)
        elif command == "fetch":
            return fetch(req["job"], stdout)
        elif command == "machine":
            # Asking is what a Mac that filled up hears, as it refuses every job: room is made here too.
            make_room(ROOT, req["limits"].get("disk_free_gb"))
            now = readings()
            why = refusals(now, req["needs"], req["limits"])
            if req.get("fleet_check") is not True:
                why += owner_refusals(now, owner_limits(req.get("leader")))
            reply = {"readings": dict(now, has=has(req["needs"])), "refusals": why}
        elif command == "docker":
            reply = {"docker": control_docker(req["action"])}
        elif command == "setup":
            # A token comes in the request, never on a command line, where any program could read it.
            reply = (save_token(req["token"], req.get("leader")) if "token" in req
                     else {"tools": setup(req["tools"], req["check"], leader=req.get("leader"))})
        elif command == "user":
            reply = sync_user(req["files"], req["check"], shared=req["shared"])
        elif command == "compare":
            reply = compare(req)
        else:
            manifest = check_manifest(req["manifest"])
            if command == "parents":
                check_parents(manifest, req["rel"])
            work, src, lock = open_workspace(req["key"], req["rel"])
            with lock:
                reply = {"src": src}
                if command == "plan":
                    reply["need"] = [p for p in differing(src, manifest) if manifest[p]["type"] == "file"]
                elif command == "apply":
                    if req.get("clean"):
                        clean_workspace(work)
                        parent_ok(work, req["rel"] + "/x", create=True)
                    apply(work, src, manifest, stdin)
                else:
                    apply(work, work, manifest, stdin, "parents.json")
        reply["ok"] = True
    except Refused as e:
        reply = {"ok": False, "error": str(e)}
    stdout.write(json.dumps(reply) + "\n")
    return 0 if reply["ok"] else 75


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], sys.stdin.buffer, sys.stdout))
