"""SSH to a fleet Mac through the relay, the way `fleet terminal` connects."""
import fcntl
import json
import os
import re
import shlex
import subprocess

# How this Mac connects: only as one Mac of a pair Fleet set up. cli.main sets these from the config.
# entry: the key is limited to entry.py on the other Mac, so only its two requests work. It must be on.
# hosts: the pair's own machine list.
SETTINGS = {"key": "~/.ssh/fleet_offload_ed25519", "relay_user": "offload",
            "known_hosts": "~/.config/offload/known_hosts", "hosts": "~/.config/offload/hosts", "entry": True}
# Each follower's own connection, by name. cli.main fills it from the config; once it has any, a Mac that
# isn't in it is never reached. Empty, SETTINGS is used, as in the one-pair layout.
CONNECTIONS = {}
# Keys and relay logins that control the whole relay. Offload never connects with them.
ADMIN_KEYS = ("tunnelkit-admin", "tunnelkit-admin.pem")
ADMIN_LOGINS = ("ubuntu", "root")
NO_PAIR = "offload connects only through a link set up on Fleet's dashboard"
# A follower's owner can have it run offload as this macOS user, which then is the only one a link's key opens (fleet-agent
# offload own-user, in agent/internal/offload/ownuser.go). Its machine list still has the owner's login.
OWN_USER = "_fleetoffload"
OWN_USERS = "~/.cache/offload/own-user.json"  # the followers that answered as OWN_USER last
SAFE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
# -F none: nothing in ~/.ssh/config applies. Host keys must already be known, on both hops.
OPTIONS = ["-F", "none", "-T"] + [a for o in (
    "BatchMode=yes", "StrictHostKeyChecking=yes", "IdentitiesOnly=yes", "ForwardAgent=no",
    "ClearAllForwardings=yes", "ConnectTimeout=20", "ServerAliveInterval=15", "ServerAliveCountMax=3",
) for a in ("-o", o)]


class NoHost(Exception):
    pass


def find_host(machine, hosts):
    """(relay, user, port), read each time because ports can change when Macs join or leave."""
    path = os.path.expanduser(hosts)
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError as e:
        raise NoHost("can't read %s: %s" % (path, e.strerror))
    for line in lines:
        parts = line.split()
        if len(parts) >= 4 and parts[0] == machine:
            relay, user, port = parts[1:4]
            if not (SAFE.match(relay) and SAFE.match(user) and port.isdigit() and 0 < int(port) < 65536):
                raise NoHost("the entry for %s in %s isn't valid" % (machine, path))
            return relay, user, int(port)
    raise NoHost("%s isn't in %s; %s" % (machine, path, NO_PAIR))


def forward_options(port):
    """What lets a job reach one of this Mac's ports: the follower listens on its own 127.0.0.1:port, and what
    connects there reaches 127.0.0.1:port here. Only while this connection lasts, and only if the follower's
    authorized_keys line permits that port. ssh ends if the follower can't listen there."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise NoHost("a forwarded port must be a number from 1024 to 65535")
    return ["-o", "ExitOnForwardFailure=yes", "-R", "127.0.0.1:%d:127.0.0.1:%d" % (port, port)]


def own_users():
    """The followers this Mac connects to as OWN_USER. Without the file, or with one that can't be read, none."""
    try:
        with open(os.path.expanduser(OWN_USERS)) as f:
            names = json.load(f)
        return set(names) if isinstance(names, list) and all(isinstance(n, str) for n in names) else set()
    except (OSError, ValueError):
        return set()


def set_own_user(machine, own):
    path = os.path.expanduser(OWN_USERS)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".lock", "a") as lock:  # check asks every follower at once
        fcntl.flock(lock, fcntl.LOCK_EX)
        names = own_users()
        with open(path + ".new", "w") as f:
            json.dump(sorted(names | {machine} if own else names - {machine}), f)
        os.replace(path + ".new", path)


def denied(code, err):
    """Whether ssh ended because the follower itself, not the relay, turned this login down."""
    return code == 255 and re.search(r"(?m)^[^@\s]+@localhost: Permission denied \(", err) is not None


def ssh_argv(machine, remote, hosts=None, key=None, forward=None):
    """The ssh command that runs remote, a list of arguments, on the machine. With forward, a port of this Mac's
    is shared with the follower for as long as it runs (see forward_options); the relay hop never forwards."""
    if CONNECTIONS and machine not in CONNECTIONS:
        raise NoHost("%s isn't one of this Mac's followers; %s" % (machine, NO_PAIR))
    settings = CONNECTIONS.get(machine, SETTINGS)
    key, relay_user, known = key or settings["key"], settings["relay_user"], settings["known_hosts"]
    hosts = hosts or settings["hosts"]
    if settings["entry"] is not True or not hosts:
        raise NoHost(NO_PAIR)
    if os.path.basename(key) in ADMIN_KEYS or relay_user in ADMIN_LOGINS:
        raise NoHost("offload never uses Fleet's admin key or login; " + NO_PAIR)
    relay, user, port = find_host(machine, hosts)
    if machine in own_users():
        user = OWN_USER
    if not SAFE.match(relay_user):
        raise NoHost("relay_user in the config isn't valid")
    base = ["ssh"] + OPTIONS + ["-i", os.path.expanduser(key)]
    if known:
        path = os.path.expanduser(known)
        if not re.match(r"/[A-Za-z0-9_./-]+\Z", path):  # ssh would split it at spaces and expand % and ~
            raise NoHost("known_hosts in the config must be a plain full path")
        # Only this file counts, so a key saved anywhere else can't be used instead.
        base += ["-o", "UserKnownHostsFile=" + path, "-o", "GlobalKnownHostsFile=/dev/null"]
    proxy = " ".join(shlex.quote(a).replace("%", "%%") for a in base) + " -W %h:%p " + relay_user + "@" + relay
    last = base
    if forward is not None:
        at = base.index("ClearAllForwardings=yes")  # it would cancel the -R too
        last = base[:at - 1] + base[at + 1:] + forward_options(forward)
    return last + ["-o", "ProxyCommand=" + proxy, "-p", str(port), "%s@localhost" % user,
                   " ".join(shlex.quote(a) for a in remote)]


def popen(machine, remote, forward=None, **kw):
    return subprocess.Popen(ssh_argv(machine, remote, forward=forward), **kw)
