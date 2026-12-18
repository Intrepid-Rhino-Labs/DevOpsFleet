#!/usr/bin/python3 -I
"""The only thing a pair's key can run on the follower: its authorized_keys line forces this command, as

    restrict,command="/usr/bin/python3 -I /Users/NAME/offload/entry.py" ssh-ed25519 ...

sshd puts what the leader asked for in SSH_ORIGINAL_COMMAND. It's matched against two exact forms and never given
to a shell:

    offload install SHA        save the worker sent on stdin, if it has this hash
    offload run SHA COMMAND    run one of that worker's commands, after checking its hash

This limits how the key can be used. It isn't a sandbox: the worker runs jobs, and a job can run anything as this
user. One file, standard library only (Python 3.9).
"""
import hashlib
import os
import re
import stat
import sys
import tempfile

# Not release: it unblocks what a job used after someone checked that nothing from it is left, so it's done
# on this Mac itself (worker.py release --here JOB), never from the leader.
COMMANDS = ("plan", "apply", "parents", "compare", "user", "setup", "machine", "start", "status", "follow", "logs",
            "cancel", "fetch", "docker")
REQUEST = re.compile(r"offload (?:(install) ([0-9a-f]{64})|(run) ([0-9a-f]{64}) (%s))\Z" % "|".join(COMMANDS))
MAX_WORKER = 4 * 1024 * 1024
MISSING = 97  # the leader then sends the worker
REFUSED = 126


def worker_path(sha):
    return os.path.join(os.path.expanduser("~"), "offload", "bin", "worker-%s.py" % sha)


def check_folders():
    """~/offload and its bin must be this user's own folders, not links, and closed to changes by anyone else."""
    root = os.path.join(os.path.expanduser("~"), "offload")
    for d in (root, os.path.join(root, "bin")):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise OSError("%s isn't a private folder" % d)


def read_worker(sha):
    """The worker's code if it's there and has this hash, else None. Never read through a link."""
    try:
        fd = os.open(worker_path(sha), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        code = f.read(MAX_WORKER + 1)
    return code if hashlib.sha256(code).hexdigest() == sha else None


def install(sha, stdin):
    code = stdin.read(MAX_WORKER + 1)
    if len(code) > MAX_WORKER or hashlib.sha256(code).hexdigest() != sha:
        sys.stderr.write("the worker was damaged in the copy\n")
        return 1
    path = worker_path(sha)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(code)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    return 0


def main():
    m = REQUEST.match(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
    if not m:
        sys.stderr.write("this key can only be used by offload\n")
        return REFUSED
    try:
        check_folders()
    except OSError as e:
        sys.stderr.write("%s\n" % e)
        return REFUSED
    if m.group(1):
        return install(m.group(2), sys.stdin.buffer)
    sha, command = m.group(4), m.group(5)
    code = read_worker(sha)
    if code is None:
        return MISSING
    path = worker_path(sha)
    sys.argv = [path, command]
    exec(compile(code, path, "exec"), {"__name__": "__main__", "__file__": path})
    return 0


if __name__ == "__main__":
    sys.exit(main())
