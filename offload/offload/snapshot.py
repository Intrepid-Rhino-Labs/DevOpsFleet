"""Decides which of a repo's files are copied, and reads them.

Each file is read once: the bytes that are hashed are the bytes that are sent. Likely secrets are left out
even when git tracks them. That catches accidents; it is not a guarantee.
"""
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import tarfile

TOPS = ("projects", "work")  # Fleet adds the folders a pair copies from, in tops
# Repos never copied, in any clone or worktree. Config can add more. Environment files are always left out
# (see read_once).
BLOCKED = ()
MAX_BYTES = 300 * 1024 * 1024
LFS = b"version https://git-lfs.github.com/spec/v1"


class Refused(Exception):
    """The job can't be sent; the message says why and never holds file contents."""


class Changed(Exception):
    """A file changed while it was being read."""


# ---- which repo ----

def find_repo(cwd, home=None, tops=TOPS, blocked=()):
    """(root, root relative to home) of the nearest git repo, refused unless it's inside one of tops."""
    home = os.path.realpath(home or os.path.expanduser("~"))
    d = os.path.realpath(cwd)
    while not os.path.lexists(os.path.join(d, ".git")):
        parent = os.path.dirname(d)
        if parent == d:
            raise Refused("%s is not in a git repo" % cwd)
        d = parent
    rel = os.path.relpath(d, home)
    parts = rel.split(os.sep)
    if parts[0] not in tops or len(parts) < 2:
        raise Refused("%s is not a repo inside %s" % (d, " or ".join("~/%s/" % t for t in tops)))
    for repo in all_blocked(blocked):
        if is_copy_of(d, rel, repo, home):
            raise Refused("%s isn't copied to another computer without its owner's approval" % repo)
    return d, rel


def all_blocked(more):
    """BLOCKED and any others. Nothing passed in can remove one of BLOCKED."""
    return tuple(dict.fromkeys(BLOCKED + tuple(more)))


def is_copy_of(root, rel, repo, home):
    """Whether root is this repo, one of its worktrees (wherever they are), or a clone of it."""
    main = os.path.join(home, repo)
    if rel == repo or rel.startswith((repo + "/", repo + "-worktrees/")):
        return True
    common = os.path.realpath(os.path.join(root, os.fsdecode(git(root, "rev-parse", "--git-common-dir")).rstrip("\n")))
    if common == os.path.join(os.path.realpath(main), ".git"):
        return True
    mine = remotes(root)
    if any(r.split("/")[-1] == os.path.basename(repo).lower() for r in mine):
        return True  # so the block still works if the main copy has moved
    return bool(mine) and os.path.lexists(os.path.join(main, ".git")) and bool(mine & remotes(main))


def remotes(root):
    """The host and path of every remote, whatever it's called, with the ones only pushed to. They're the same for
    ssh and https URLs, and have no sign-in details. Refused if git can't say: that isn't the same as none."""
    p = subprocess.run(["git", "-C", root, "config", "-z", "--get-regexp", r"^remote\..*\.(url|pushurl)$"],
                       env=git_env(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if p.returncode not in (0, 1):  # 1: there are none
        raise Refused("git can't read the remotes of %s" % root)
    found = set()
    for item in p.stdout.decode("utf-8", "replace").split("\0"):
        url = item.partition("\n")[2].strip().lower()
        url = re.sub(r"^[a-z0-9+.-]+://", "", url).split("@")[-1].replace(":", "/").rstrip("/")
        while url.endswith(".git"):  # both /x/app.git and /x/app/.git are the repo app
            url = url[:-4].rstrip("/")
        if url:
            found.add(url)
    return found


def git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def git(root, *args):
    p = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", root] + list(args),
                       env=git_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode:
        raise Refused("git %s failed: %s" % (args[0], p.stderr.decode("utf-8", "replace").strip()[:300]))
    return p.stdout


def list_paths(root):
    """(paths, nested repos): tracked files and new ones git doesn't ignore."""
    for rec in git(root, "ls-files", "-z", "--stage").split(b"\0"):
        if rec.startswith(b"160000 "):
            raise Refused("submodules aren't supported: %s" % os.fsdecode(rec.split(b"\t", 1)[1]))
    out = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    paths, nested = set(), []
    for raw in out.split(b"\0"):
        if not raw:
            continue
        p = os.fsdecode(raw)
        if p.endswith("/"):  # an untracked repo or worktree inside this one
            nested.append(p)
        elif ".git" not in [c.lower() for c in p.split("/")]:
            paths.add(p)
    return sorted(paths), sorted(nested)


# ---- likely secrets ----

ENV_OK = (".example", ".sample", ".template")
ENV_FILE = "environment file"
SECRET_EXT = (".pem", ".p8", ".p12", ".pfx", ".key", ".jks", ".keystore", ".ppk", ".kdbx",
              ".mobileprovision", ".provisionprofile")
SECRET_NAMES = {"google-services.json", "googleservice-info.plist", "keystore.properties", ".npmrc", ".netrc",
                ".pypirc", ".pgpass", ".htpasswd", ".git-credentials", ".envrc",
                "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
DATA_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".sql", ".txt",
            ".csv", ".xml", ".plist"}
DATA_WORD = re.compile(r"credential|secret|service[-_]?account")
BARE_NAME = re.compile(r"\.?(credentials?|secrets?)\Z")  # no extension: other names are usually scripts
MIGRATIONS = {"migration", "migrations"}  # their .sql is schema, named after what it changes
SECRET_DIRS = {".ssh", ".aws", ".gnupg"}


def secret_name(path):
    """Why this path looks like a secret, or None."""
    parts = path.lower().split("/")
    name = parts[-1]
    if SECRET_DIRS & set(parts[:-1]):
        return "in a credentials folder"
    if (name == ".env" or name.startswith(".env.") or name.endswith(".env")) and not name.endswith(ENV_OK):
        return ENV_FILE
    if name in SECRET_NAMES:
        return "credentials file"
    if name.endswith(SECRET_EXT):
        return "key, keystore or profile"
    if ".tfstate" in name or name.endswith((".tfvars", ".tfvars.json")):
        return "Terraform state or variables"
    stem, ext = os.path.splitext(name)
    if ext == ".sql" and MIGRATIONS & set(parts[:-1]):
        return None
    if BARE_NAME.match(name) or ext in DATA_EXT and DATA_WORD.search(stem):
        return "credentials data"
    return None


# A key needs a body after its header, so code that only mentions the header is still copied.
SECRET_CONTENT = [
    ("private key", re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,200}?[A-Za-z0-9+/=]{40}")),
    ("AWS access key", re.compile(rb"(?<![A-Za-z0-9])(?:AKIA|ASIA)(?![A-Z0-9]{9}EXAMPLE)[A-Z0-9]{16}(?![A-Za-z0-9])")),
    ("GitHub token", re.compile(rb"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60})")),
    ("GitLab token", re.compile(rb"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20}")),
    ("Anthropic or OpenAI key", re.compile(rb"(?<![A-Za-z0-9])sk-(?:ant|proj)-[A-Za-z0-9_-]{40}")),
    ("Slack token", re.compile(rb"(?<![A-Za-z0-9])xox[abeprs]-[0-9]{8,}-[A-Za-z0-9-]{16}")),
    ("Stripe live key", re.compile(rb"(?<![A-Za-z0-9])[sr]k_live_[A-Za-z0-9]{20}")),
    ("Google API key", re.compile(rb"(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{35}")),
    ("npm token", re.compile(rb"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
]


def secret_content(data):
    """The kind of secret this data seems to hold, or None. Never returns the value."""
    for kind, pattern in SECRET_CONTENT:
        if pattern.search(data):
            return kind
    return None


# ---- reading ----

def signature(st):
    return (st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_file(full):
    """(bytes, stat) of a regular file, never through a symlink; None when it isn't one."""
    try:
        fd = os.open(full, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise Changed("%s (%s)" % (full, e.strerror))
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode):
            return None
        data = f.read()
        if signature(before) != signature(os.fstat(f.fileno())) or len(data) != before.st_size:
            raise Changed(full)
    return data, before


class Snapshot:
    def __init__(self, root, rel):
        self.root, self.rel = root, rel
        self.blocked = BLOCKED
        self.manifest = {}  # path -> {"type": "file", "mode", "size", "sha256"} or {"type": "link", "target"}
        self.data = {}      # path -> bytes, for files
        self.omitted = []   # (path, why): likely secrets
        self.skipped = []   # (path, why): anything else that isn't copied
        self.head = None

    def digest(self):
        return hashlib.sha256(json.dumps(self.manifest, sort_keys=True).encode()).hexdigest()

    def write_tar(self, out, paths):
        """Streams these files to out. Links aren't sent: the worker makes them from the manifest."""
        with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            for p in paths:
                info = tarfile.TarInfo(p)
                info.size = len(self.data[p])
                info.mode = self.manifest[p]["mode"]
                tar.addfile(info, io.BytesIO(self.data[p]))


def read_once(root, rel, exceptions):
    snap = Snapshot(root, rel)
    p = subprocess.run(["git", "-C", root, "rev-parse", "-q", "--verify", "HEAD"],
                       env=git_env(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    snap.head = p.stdout.decode().strip() or None
    paths, nested = list_paths(root)
    snap.skipped += [(n, "nested repo") for n in nested]
    links, seen, total = {}, {}, 0
    for path in paths:
        full = os.path.join(root, path)
        parent = os.path.dirname(full)
        try:
            st = os.lstat(full)
        except (FileNotFoundError, NotADirectoryError):
            continue  # deleted, but still in the index
        if os.path.realpath(parent) != parent:
            snap.skipped.append((path, "its folder is a symlink"))
            continue
        why = secret_name(path)
        # An exception never lets an environment file through.
        allowed = "%s/%s" % (rel, path) in exceptions and why != ENV_FILE
        why = None if allowed else why
        if why:
            snap.omitted.append((path, why))
            continue
        if stat.S_ISLNK(st.st_mode):
            links[path] = os.readlink(full)
            seen[path] = signature(st)
            continue
        if not stat.S_ISREG(st.st_mode):
            snap.skipped.append((path, "not a regular file"))
            continue
        got = read_file(full)
        if got is None:
            raise Changed(full)
        data, st = got
        seen[path] = signature(st)
        if data.startswith(LFS):
            raise Refused("Git LFS isn't supported: %s" % path)
        why = None if allowed else secret_content(data)
        if why:
            snap.omitted.append((path, "contains what looks like: " + why))
            continue
        total += len(data)
        if total > MAX_BYTES:
            raise Refused("the repo's files come to over %d MB" % (MAX_BYTES // 1048576))
        snap.data[path] = data
        snap.manifest[path] = {"type": "file", "mode": 0o755 if st.st_mode & 0o100 else 0o644,
                               "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    add_links(snap, links)
    if list_paths(root) != (paths, nested):
        raise Changed("the list of files")
    for path, sig in seen.items():
        try:
            same = signature(os.lstat(os.path.join(root, path))) == sig
        except OSError:
            same = False
        if not same:
            raise Changed(path)
    return snap


def add_links(snap, links):
    """Keeps the links whose targets are inside the repo and copied too, including links to kept links."""
    folders = set()

    def add_folders(path):
        while "/" in path:
            path = path.rsplit("/", 1)[0]
            folders.add(path)

    for p in snap.manifest:
        add_folders(p)
    left = dict(links)
    while True:
        kept = []
        for path, target in left.items():
            to = os.path.normpath(os.path.join(os.path.dirname(path), target))
            real = os.path.realpath(os.path.join(snap.root, path))
            inside = real.startswith(snap.root + os.sep) and not os.path.isabs(target)
            if inside and (to in snap.manifest or to in folders):
                kept.append(path)
        if not kept:
            break
        for path in kept:
            snap.manifest[path] = {"type": "link", "target": left.pop(path)}
            add_folders(path)
    snap.skipped += [(p, "link to something that isn't copied") for p in sorted(left)]


def take(cwd, exceptions=(), home=None, tops=TOPS, blocked=()):
    """A Snapshot of cwd's repo. Retries once if files change while it reads them, then refuses."""
    root, rel = find_repo(cwd, home, tops, blocked)
    for attempt in (1, 2):
        try:
            snap = read_once(root, rel, frozenset(exceptions))
            snap.blocked = all_blocked(blocked)
            return snap
        except Changed as e:
            if attempt == 2:
                raise Refused("files kept changing while they were read: %s" % e)
