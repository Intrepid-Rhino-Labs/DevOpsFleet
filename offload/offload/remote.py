"""Calls worker.py on the other machine. Its hash is checked on every call, right before it runs."""
import hashlib
import json
import os
import struct
import subprocess

from . import local, transport

WORKER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "worker.py")
MISSING = 97
# This Mac's name on Fleet, sent with every request: a follower may serve several leaders (worker.py for_leader).
# cli.main sets it from the config. None: it isn't known, as in a config Fleet didn't write.
LEADER = None

class Failed(Exception):
    pass


class Lost(Failed):
    """There was no answer, so whether the command ran isn't known."""


# The two requests the entry script on the other Mac accepts.
def run_argv(sha, command):
    return ["offload", "run", sha, command]


def install_argv(sha):
    return ["offload", "install", sha]


def frame(request):
    body = json.dumps(dict(request, leader=LEADER) if LEADER else request).encode()
    return struct.pack(">Q", len(body)) + body


def run(machine, argv, data, timeout):
    """One request. If the follower turns the login down, its owner may have changed which user runs offload there, so
    it's asked once more as the other one. The request hasn't run then: ssh never got in."""
    own = machine in transport.own_users()
    answer = ask(machine, argv, data, timeout)
    if transport.denied(answer[0], answer[2]):
        transport.set_own_user(machine, not own)
        other = ask(machine, argv, data, timeout)
        if not transport.denied(other[0], other[2]):
            return other
        transport.set_own_user(machine, own)
    return answer


def ask(machine, argv, data, timeout):
    p = transport.popen(machine, argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = p.communicate(data, timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()  # our own ssh process
        p.communicate()
        raise Lost("no answer from %s after %d s" % (machine, timeout))
    return p.returncode, out, err.decode("utf-8", "replace").strip()[-500:]


def worker():
    with open(WORKER, "rb") as f:
        code = f.read()
    return code, hashlib.sha256(code).hexdigest()


def popen(machine, command, forward=None, **kw):
    """Starts a worker command that streams its answer. call() must have run first, to install the worker. With
    forward, this connection also shares that port of this Mac with the follower (transport.forward_options)."""
    return transport.popen(machine, run_argv(worker()[1], command), forward=forward, stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, **kw)


def call(machine, command, request, tar=b"", timeout=120):
    """Runs one worker command, installing this version of the worker first if it isn't there.

    Quiet periods apply to everything but cancel, which is small and stops work.
    """
    if command != "cancel":
        local.guard(len(tar))
    code, sha = worker()
    for attempt in (1, 2):
        rc, out, err = run(machine, run_argv(sha, command), frame(request) + tar, timeout)
        if rc != MISSING:
            break
        if attempt == 2:
            raise Failed("the worker couldn't be installed on %s" % machine)
        rc, out, err = run(machine, install_argv(sha), code, 60)
        if rc:
            raise Failed("couldn't install the worker on %s: %s" % (machine, err or "exit %d" % rc))
    try:
        reply = json.loads(out)
    except ValueError:
        raise Lost("%s didn't answer (exit %d): %s" % (machine, rc, err))
    if not reply.get("ok"):
        raise Failed(reply.get("error") or "refused")
    return reply
