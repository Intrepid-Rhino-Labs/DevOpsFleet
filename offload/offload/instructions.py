"""Finds the instruction files Claude Code would load for a repo, so they can be copied unchanged.

Follows https://code.claude.com/docs/en/memory (read 2026-12-01). If something can't be reproduced on the
other Mac, this refuses and names it: a partial set of rules is worse than none.
"""
import hashlib
import os
import re

from . import snapshot
from .snapshot import Refused

NAMES = {"claude.md", "claude.local.md", "agents.md"}
DOT_NAMES = {"claude.md", "agents.md"}  # inside .claude
MANAGED = "/Library/Application Support/ClaudeCode/CLAUDE.md"
MACHINE = "rules/offload-machine.md"
MAX_HOPS = 4
# Not searched. Tracked files in them are still copied, as part of the repo.
SKIP = {".git", "node_modules", ".venv", "venv", ".terraform", "build", "dist", ".gradle", "Pods", "DerivedData",
        ".nuxt", ".output", ".next", "__pycache__"}

MACHINE_TEXT = """# This is {follower}{chip_text}

Written by `offload` on {leader_full}. Edits here stop the next sync.

- The CLAUDE.md files here are copies from {leader}. Their rules still apply, even when the hook or script that
  enforces one isn't on this Mac. In particular, never use `pkill`, `killall` or any other kill by name or pattern.
- {Leader}'s `~/.claude` hooks, skills, memory and settings, `~/shared` and `/Volumes/Overflow` aren't here. If a rule
  needs one, say so; don't recreate it.
- Repos under `~/offload/work` are filtered copies without `.git` or likely secrets, and the next sync overwrites
  changes to copied files. Make lasting changes on {leader}.
- Deploys, releases, signing, DNS changes, Terraform, database migrations and anything that needs credentials belong
  on {leader}.
- If you were started by `offload agent`, your changes go back to {leader} as a patch for review. Don't push, deploy
  or use credentials, and finish with a report.
"""


# What the note calls each Mac when the config doesn't say. Fleet writes the leader's names; offload adds each
# follower's name, and its chip when it has more than one.
NAMES_HERE = {"follower": "the follower", "chip": "", "leader": "the leader", "leader_full": "the leader Mac"}


def machine_text(names=None):
    """The note the other Mac gets about itself."""
    names = dict(NAMES_HERE, **(names or {}))
    chip_text = ", the %s Mac" % names["chip"] if names["chip"] else ""
    return MACHINE_TEXT.format(Leader=names["leader"][:1].upper() + names["leader"][1:], chip_text=chip_text, **names)


# ---- reading one file ----

def nearest_repo(path):
    d = os.path.dirname(path)
    while True:
        if os.path.lexists(os.path.join(d, ".git")):
            return d
        if os.path.dirname(d) == d:
            return None
        d = os.path.dirname(d)


def folders_up(d):
    """d and every folder above it, up to /."""
    out = [d]
    while os.path.dirname(d) != d:
        d = os.path.dirname(d)
        out.append(d)
    return out


def inside(path, folder):
    return path.startswith(folder.rstrip(os.sep) + os.sep)


class Finder:
    def __init__(self, home):
        self.home = os.path.realpath(home)
        self.claude = os.path.join(self.home, ".claude")
        self.user = {}     # path below ~/.claude -> bytes
        self.parents = {}  # path below home, above the repo -> bytes
        self.repo = {}     # path in the repo -> bytes
        self.snap = None
        self.top = None
        self.queue = []    # (full path, bytes, hops)
        self.seen = set()
        self.rule_folders = set()  # real paths, so circular links end

    def show(self, full):
        return "~/" + os.path.relpath(full, self.home) if inside(full, self.home) else full

    def read(self, full):
        """The file's bytes. A link is read as the real file, which must be somewhere that may be copied."""
        real = os.path.realpath(full)
        if inside(full, self.claude):
            if not inside(real, self.claude):
                raise Refused("%s links outside ~/.claude" % self.show(full))
        else:
            if not inside(real, os.path.join(self.home, self.top)):
                raise Refused("%s links outside ~/%s" % (self.show(full), self.top))
            owner = nearest_repo(real)
            if owner:
                for blocked in self.snap.blocked:
                    if snapshot.is_copy_of(owner, os.path.relpath(owner, self.home), blocked, self.home):
                        raise Refused("%s is part of %s, which isn't copied" % (self.show(full), blocked))
        why = snapshot.secret_name(os.path.relpath(real, self.home))
        got = None
        if not why:
            try:
                got = snapshot.read_file(real)
            except snapshot.Changed as e:
                raise Refused("couldn't read an instruction file: %s" % e)
            if got is None:
                raise Refused("%s isn't a regular file" % self.show(full))
            why = snapshot.secret_content(got[0])
        if why:
            raise Refused("%s may hold a secret (%s), and leaving it out would leave the rules incomplete"
                          % (self.show(full), why))
        return got[0]

    def add(self, full, hops=0):
        """Adds one file in the right place, and queues it to have its imports read."""
        if full in self.seen:
            return
        self.seen.add(full)
        if inside(full, self.claude):
            path = os.path.relpath(full, self.claude)
            if path.lower() == MACHINE:
                raise Refused("~/.claude/%s is reserved for the other Mac; rename it" % MACHINE)
            if not path.lower().endswith((".md", ".txt")):
                raise Refused("only .md and .txt files are copied from ~/.claude, not %s" % path)
            data = self.user[path] = self.read(full)
        elif self.snap and inside(full, self.snap.root):
            path = os.path.relpath(full, self.snap.root)
            if nearest_repo(full) != self.snap.root:
                raise Refused("%s belongs to another repo, so it isn't copied" % self.show(full))
            data = self.read(full)
            entry = self.snap.manifest.get(path)
            if entry and entry["type"] == "file":
                data = self.snap.data[path]  # exactly what's being sent
            self.repo[path] = data
        elif self.snap and inside(full, os.path.join(self.home, self.top)):
            owner = nearest_repo(full)
            # A worktree can be inside another repo, whose own rules then apply to it too.
            if owner and inside(owner, os.path.join(self.home, self.top)) and not inside(self.snap.root, owner):
                raise Refused("%s belongs to another repo, so it isn't copied" % self.show(full))
            data = self.parents[os.path.relpath(full, self.home)] = self.read(full)
        else:
            raise Refused("%s can't be put in the same place on the other Mac" % self.show(full))
        self.queue.append((full, data, hops))

    # ---- which files ----

    def add_folder(self, d):
        """The instruction files directly in d, and in its .claude folder."""
        self.add_named(d, NAMES)
        dot = os.path.join(d, ".claude")
        if dot == self.claude or not os.path.isdir(dot):
            return
        self.check_folder(dot)
        self.add_named(dot, DOT_NAMES)
        self.add_rules(os.path.join(dot, "rules"))

    def add_named(self, d, names):
        for name in sorted(os.listdir(d)):
            full = os.path.join(d, name)
            if name.lower() in names:
                if os.path.isfile(full):
                    self.add(full)
                elif os.path.islink(full):
                    raise Refused("%s is a broken link" % self.show(full))

    def check_folder(self, d):
        """Folders can't be links, unless the repo's copy keeps the link."""
        if os.path.islink(d):
            path = os.path.relpath(d, self.snap.root) if self.snap and inside(d, self.snap.root) else None
            if path is None or path not in self.snap.manifest:
                raise Refused("%s is a link to a folder, which isn't supported" % self.show(d))

    def add_rules(self, d):
        if not os.path.isdir(d):
            return
        real = os.path.realpath(d)
        if real in self.rule_folders:
            return
        self.check_folder(d)
        self.rule_folders.add(real)
        for name in sorted(os.listdir(d)):
            full = os.path.join(d, name)
            if os.path.isdir(full):
                self.add_rules(full)
            elif name.lower().endswith(".md") and os.path.isfile(full):
                self.add(full)

    def add_user(self):
        if os.path.lexists(MANAGED):
            raise Refused("%s exists, and managed instructions aren't copied" % MANAGED)
        if os.path.islink(self.claude):
            raise Refused("~/.claude is a link")
        if os.path.isdir(self.claude):
            self.add_named(self.claude, {"claude.md"})
            self.add_rules(os.path.join(self.claude, "rules"))

    def add_repo(self, snap):
        self.snap, self.top = snap, snap.rel.split(os.sep)[0]
        for path, why in snap.omitted:
            if is_instruction(path):
                raise Refused("%s may hold a secret (%s), and leaving it out would leave the rules incomplete"
                              % (path, why))
        # Claude reads every folder above the repo. Above the folders in tops there's nowhere to copy them to.
        for d in folders_up(self.home):
            for name in os.listdir(d):
                if name.lower() in NAMES:
                    raise Refused("%s loads for every repo here, but isn't copied" % os.path.join(d, name))
            dot = os.path.join(d, ".claude")
            if dot != self.claude and any(os.path.lexists(os.path.join(dot, n)) for n in ("CLAUDE.md", "AGENTS.md", "rules")):
                raise Refused("%s loads for every repo here, but isn't copied" % dot)
        parts = snap.rel.split(os.sep)
        for n in range(1, len(parts)):
            self.add_folder(os.path.join(self.home, *parts[:n]))
        # Only folders that something is sent from. Rules in any other, such as an ignored scratch folder, are for files
        # the other Mac doesn't get, so they can't stop the job either.
        sent = {snap.root}
        for path in snap.manifest:
            folder = os.path.dirname(os.path.join(snap.root, path))
            while folder not in sent:
                sent.add(folder)
                folder = os.path.dirname(folder)
        for d, dirs, _ in os.walk(snap.root):
            dirs[:] = sorted(n for n in dirs if n not in SKIP and n != ".claude" and os.path.join(d, n) in sent
                             and not os.path.lexists(os.path.join(d, n, ".git")))
            self.add_folder(d)
        # Tracked files in skipped folders are copied too, so their imports need checking.
        for path in sorted(snap.data):
            if is_instruction(path):
                self.add(os.path.join(snap.root, path))

    # ---- imports ----

    def follow_imports(self):
        while self.queue:
            full, data, hops = self.queue.pop(0)  # oldest first, so each file gets its shortest chain
            if hops == MAX_HOPS:
                continue
            for token in imports(data.decode("utf-8", "replace")):
                target = self.resolve(full, token)
                if target:
                    self.add(target, hops + 1)

    def resolve(self, full, token):
        """The imported file, or None if it doesn't exist here (so it doesn't load here either)."""
        anchored = token.startswith(("/", "~/"))
        for t in dict.fromkeys((token, token.rstrip(".,;:!?)]}'\""))):
            if not t:
                continue
            if anchored:
                target = os.path.normpath(os.path.join(self.home, t[2:]) if t.startswith("~/") else t)
            else:
                target = os.path.normpath(os.path.join(os.path.dirname(full), t))
                real = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(full)), t))
                if os.path.realpath(real) != os.path.realpath(target) and (os.path.isfile(real) or os.path.isfile(target)):
                    raise Refused("%s is a link, so its import of %s could mean two files" % (self.show(full), t))
            if os.path.isfile(target):
                if anchored and not inside(target, self.claude):
                    raise Refused("%s imports %s, which would be in a different place on the other Mac"
                                  % (self.show(full), t))
                return target
        return None


def is_instruction(path):
    parts = path.lower().split("/")
    if parts[-1] in NAMES:
        return True
    return parts[-1].endswith(".md") and any(parts[i:i + 2] == [".claude", "rules"] for i in range(len(parts) - 1))


IMPORT = re.compile(r"(?:^|(?<=\s))@((?:\\ |[^\s\\\"'`])(?:\\ |[^\s\\])*)")
FENCE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")


def imports(text):
    """The @paths in text, except in fenced code blocks and in code spans that fit on one line."""
    found, fence = [], None
    for line in text.splitlines():
        m = FENCE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not m.group(2).strip():
                fence = None
            continue
        if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            fence = m.group(1)
            continue
        found += [t.replace("\\ ", " ") for t in IMPORT.findall(SPAN.sub("` `", line))]
    return found


# ---- results ----

def entry(data):
    return {"type": "file", "mode": 0o644, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def collect(snap=None, home=None, names=None):
    """A Finder with every instruction file. Ones the repo's copy would miss are added to snap."""
    f = Finder(home or os.path.expanduser("~"))
    f.add_user()
    if snap:
        f.add_repo(snap)
    f.follow_imports()
    f.user[MACHINE] = machine_text(names).encode()
    for path, data in f.repo.items():
        kept = snap.manifest.get(path)
        if kept is None:
            folder = path
            while "/" in folder:
                folder = folder.rsplit("/", 1)[0]
                if folder in snap.manifest:  # a kept link to a folder that's copied under its real name
                    real = os.path.relpath(os.path.realpath(os.path.join(snap.root, path)), snap.root)
                    if real not in snap.manifest:
                        raise Refused("%s is behind a link, and its real file isn't copied" % path)
                    break
            else:
                snap.data[path], snap.manifest[path] = data, entry(data)
    if snap:
        snap.skipped = [s for s in snap.skipped if s[0] not in snap.manifest]
    return f
