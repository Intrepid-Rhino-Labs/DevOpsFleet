import base64
import hashlib
import io
import os
import tempfile
import unittest
from unittest import mock

import worker as w
from offload import instructions as ins
from offload import snapshot as s
from tests.test_snapshot import PRIVATE_KEY, Repo


class Find(Repo):
    def setUp(self):
        super().setUp()
        self.write("projects/CLAUDE.md", "top", root=self.home)
        self.write(".claude/CLAUDE.md", "user", root=self.home)
        patch = mock.patch.object(ins, "MANAGED", os.path.join(self.home, "no-managed-file"))
        patch.start()
        self.addCleanup(patch.stop)
        # What's above the temporary folder isn't part of the test: in an offload job, that's the real home.
        self.above = []
        patch = mock.patch.object(ins, "folders_up", lambda d: [d] + self.above)
        patch.start()
        self.addCleanup(patch.stop)

    def collect(self, root=None, blocked=()):
        self.snap = s.take(root or self.root, home=self.home, blocked=blocked)
        return ins.collect(self.snap, self.home)

    def refused(self, text, root=None, blocked=()):
        with self.assertRaisesRegex(s.Refused, text):
            self.collect(root, blocked)

    def test_user_parent_repo_nested_and_ignored_files(self):
        self.write(".claude/rules/a/b.md", "r", root=self.home)
        self.write(".claude/settings.json", "{}", root=self.home)
        self.write("projects/.claude/rules/top.md", root=self.home)
        self.write(".gitignore", "CLAUDE.local.md\nignored/\n")
        for p in ("CLAUDE.md", "CLAUDE.local.md", "sub/AGENTS.md", "sub/CLAUDE.local.md", "sub/.claude/CLAUDE.md", ".claude/rules/x/y.md",
                  "ignored/CLAUDE.md", "node_modules/pkg/CLAUDE.md", ".claude/rules/notes.txt"):
            self.write(p, p)
        f = self.collect()
        self.assertEqual(sorted(f.user), ["CLAUDE.md", "rules/a/b.md", ins.MACHINE])
        self.assertEqual(sorted(f.parents), ["projects/.claude/rules/top.md", "projects/CLAUDE.md"])
        for p in ("CLAUDE.md", "CLAUDE.local.md", "sub/AGENTS.md", "sub/CLAUDE.local.md", "sub/.claude/CLAUDE.md",
                  ".claude/rules/x/y.md"):
            self.assertEqual(f.repo[p], p.encode())
            self.assertEqual(self.snap.data[p], p.encode())
            self.assertIn(p, self.snap.manifest)
        self.assertNotIn("ignored/CLAUDE.md", self.snap.manifest)  # nothing else in that folder is sent

    def test_what_is_left_in_an_ignored_folder_cant_stop_a_job(self):
        self.write(".gitignore", ".scratch/\n")
        self.write("CLAUDE.md", "mine")
        self.write("src/a.py", "a")
        run = ".scratch/flow/runs/r1/ws"
        inner = self.repo("projects/app/%s/tinylib" % run)
        self.write("AGENTS.md", "theirs", root=inner)
        self.write(run + "/CLAUDE.md", "@tinylib/AGENTS.md")
        self.write(".scratch/keys/CLAUDE.md", PRIVATE_KEY)
        self.assertEqual(self.collect().repo, {"CLAUDE.md": b"mine"})
        # One a sent file imports still counts.
        self.write("CLAUDE.md", "@%s/CLAUDE.md" % run)
        self.refused("another repo")

    def test_instruction_files_above_the_home_folder_are_refused(self):
        with tempfile.TemporaryDirectory() as t:
            self.above = [os.path.realpath(t)]
            self.collect()
            for name in (".claude/CLAUDE.md", ".claude/rules/x.md", ".claude/AGENTS.md", "CLAUDE.md", "AGENTS.md"):
                path = self.write(name, root=t)
                self.refused("isn't copied")
                os.unlink(path)
                if name.startswith(".claude/rules"):
                    os.rmdir(os.path.dirname(path))
            self.collect()

    def test_linked_top_file_is_copied_as_the_real_file(self):
        docs = self.repo("work/Docs")
        app = self.repo("work/app")
        self.write("workspace/CLAUDE.md", "real", root=docs)
        os.symlink("Docs/workspace/CLAUDE.md", os.path.join(self.home, "work/CLAUDE.md"))
        self.assertEqual(self.collect(app).parents, {"work/CLAUDE.md": b"real"})
        self.write("workspace/x.md", root=docs)
        self.write("workspace/CLAUDE.md", "@x.md", root=docs)
        self.refused("could mean two files", app)

    def test_imports_follow_the_importing_file_up_to_four_hops_and_loops_end(self):
        self.write("CLAUDE.md", "See @docs/1.md.")
        for n in range(1, 6):
            self.write("docs/%d.md" % n, "@%d.md\n@../CLAUDE.md" % (n + 1))
        self.write(".gitignore", "docs/\n")
        self.assertEqual(sorted(self.collect().repo), ["CLAUDE.md"] + ["docs/%d.md" % n for n in range(1, 5)])

    def test_import_syntax(self):
        text = ("@a.md and @b\\ c.md, mail x@y.com `@span.md` ``@x`@y``\n```sh\n@fenced.md\n```\n"
                "~~~\n```\n@still.md\n~~~\n@\"quoted.md\"\n(@paren.md)\n- @last.md\n")
        self.assertEqual(ins.imports(text), ["a.md", "b c.md,", "last.md"])
        self.assertEqual(ins.imports("a ` b\n@x.md\nc ` d"), ["x.md"])  # when unsure, it's an import

    def test_missing_imports_are_ignored_and_user_imports_work(self):
        self.write("CLAUDE.md", "@missing.md @types/node @someone")
        self.write(".claude/CLAUDE.md", "@more.md @~/.claude/x/y.md", root=self.home)
        self.write(".claude/more.md", root=self.home)
        self.write(".claude/x/y.md", root=self.home)
        f = self.collect()
        self.assertEqual(sorted(f.repo), ["CLAUDE.md"])
        self.assertEqual(sorted(f.user), ["CLAUDE.md", "more.md", ins.MACHINE, "x/y.md"])

    def test_imports_that_cannot_be_reproduced_are_refused(self):
        self.write("notes.md", root=self.home)
        self.write(".claude/settings.json", "{}", root=self.home)
        other = self.repo("projects/other")
        self.write("o.md", root=other)
        self.write("in.md")
        for text, why in (("@~/notes.md", "different place"), ("@../../notes.md", "same place"),
                          ("@" + os.path.join(self.root, "in.md"), "different place"),
                          ("@../other/o.md", "another repo"), ("@~/.claude/settings.json", "only .md")):
            self.write("CLAUDE.md", text)
            self.refused(why)

    def test_nothing_from_a_nested_repo_or_a_blocked_one(self):
        nested = self.repo("projects/app/nested")
        self.write("CLAUDE.md", "theirs", root=nested)
        self.assertEqual(self.collect().repo, {})
        self.write("CLAUDE.md", "@nested/CLAUDE.md")
        self.refused("another repo")
        agents = self.repo("projects/agents")
        self.write("AGENTS.md", root=agents)
        os.unlink(os.path.join(self.root, "CLAUDE.md"))
        os.symlink("../agents/AGENTS.md", os.path.join(self.root, "CLAUDE.md"))
        self.assertIn("CLAUDE.md", self.collect().repo)  # agents isn't blocked by default
        self.refused("projects/agents", blocked=("projects/agents",))

    def test_worktree_inside_another_repo_gets_that_repos_rules(self):
        inner = self.repo("projects/app/.claude/worktrees/w")
        self.write("CLAUDE.md", "outer")
        self.write("CLAUDE.md", "inner", root=inner)
        f = self.collect(inner)
        self.assertEqual(f.parents, {"projects/CLAUDE.md": b"top", "projects/app/CLAUDE.md": b"outer"})
        self.assertEqual(f.repo, {"CLAUDE.md": b"inner"})

    def test_linked_rules_folder_is_followed_once(self):
        self.write("shared/r.md", "@extra.md")
        self.write("shared/extra.md")
        os.symlink(".", os.path.join(self.root, "shared/loop"))
        os.makedirs(os.path.join(self.root, ".claude"))
        os.symlink("../shared", os.path.join(self.root, ".claude/rules"))
        f = self.collect()
        self.assertIn(".claude/rules/extra.md", f.repo)  # the same file through the link or not
        self.write("x.md")
        self.write("shared/r.md", "@../x.md")  # .claude/x.md or x.md, depending on which folder it's read from
        self.refused("could mean two files")
        self.write("shared/r.md", "plain")
        self.collect()
        self.assertEqual(self.snap.manifest[".claude/rules"]["type"], "link")
        self.assertNotIn(".claude/rules/r.md", self.snap.manifest)
        os.unlink(os.path.join(self.root, ".claude/rules"))
        os.symlink(self.home, os.path.join(self.root, ".claude/rules"))
        self.refused("link to a folder")

    def test_secrets_block_the_copy_without_being_shown(self):
        self.write("CLAUDE.local.md", PRIVATE_KEY)
        self.write(".gitignore", "CLAUDE.local.md\n")
        with self.assertRaises(s.Refused) as e:
            self.collect()
        self.assertIn("may hold a secret", str(e.exception))
        self.assertNotIn("MIIE", str(e.exception))
        os.unlink(os.path.join(self.root, "CLAUDE.local.md"))
        self.write("CLAUDE.md", PRIVATE_KEY)  # left out of the repo's copy
        self.refused("may hold a secret")

    def test_files_that_cannot_be_copied_anywhere_are_refused(self):
        self.write("CLAUDE.md", root=self.home)
        self.refused("isn't copied")
        os.unlink(os.path.join(self.home, "CLAUDE.md"))
        self.write(".claude/" + ins.MACHINE, root=self.home)
        self.refused("reserved")
        os.unlink(os.path.join(self.home, ".claude", ins.MACHINE))
        os.symlink("nothing", os.path.join(self.root, "CLAUDE.md"))
        self.refused("broken link")
        self.write("no-managed-file", root=self.home)
        self.refused("managed")


class Above(unittest.TestCase):
    def test_the_real_check_goes_all_the_way_up(self):
        self.assertEqual(ins.folders_up("/Users/someone"), ["/Users/someone", "/Users", "/"])
        self.assertEqual(ins.folders_up("/"), ["/"])


class Receive(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.home = os.path.realpath(t.name)
        self.root = os.path.join(self.home, "offload")
        self.claude = os.path.join(self.home, ".claude")

    def sync(self, files, check=False):
        data = {p: base64.b64encode(d.encode()).decode() for p, d in files.items()}
        return w.sync_user(data, check, self.root, self.home)

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def read(self, path):
        with open(os.path.join(self.claude, path)) as f:
            return f.read()

    def test_user_files_are_added_replaced_restored_and_removed(self):
        self.assertEqual(self.sync({"CLAUDE.md": "1", "rules/a.md": "a"}, check=True)["write"], ["CLAUDE.md", "rules/a.md"])
        self.assertEqual(os.listdir(self.home), [])
        self.sync({"CLAUDE.md": "1", "rules/a.md": "a"})
        self.write(os.path.join(self.claude, "rules/theirs.md"), "keep")
        self.assertEqual(self.sync({"CLAUDE.md": "2"}), {"write": ["CLAUDE.md"], "remove": ["rules/a.md"]})
        self.assertEqual((self.read("CLAUDE.md"), self.read("rules/theirs.md")), ("2", "keep"))
        os.unlink(os.path.join(self.claude, "CLAUDE.md"))
        self.sync({"CLAUDE.md": "2"})
        self.assertEqual(self.sync({"CLAUDE.md": "2"}, check=True), {"write": [], "remove": []})

    def test_files_edited_there_stop_everything(self):
        self.write(os.path.join(self.claude, "CLAUDE.md"), "already here")
        with self.assertRaisesRegex(w.Refused, "CLAUDE.md"):
            self.sync({"CLAUDE.md": "1", "a.md": "a"})
        self.assertEqual((self.read("CLAUDE.md"), os.listdir(self.claude)), ("already here", ["CLAUDE.md"]))
        self.sync({"CLAUDE.md": "already here", "rules/a.md": "a"})  # the same content is fine
        self.write(os.path.join(self.claude, "rules/a.md"), "edited")
        for files in ({"CLAUDE.md": "2", "rules/a.md": "b"}, {"CLAUDE.md": "2"}):
            with self.assertRaisesRegex(w.Refused, "rules/a.md"):
                self.sync(files)
        self.assertEqual((self.read("CLAUDE.md"), self.read("rules/a.md")), ("already here", "edited"))

    def test_user_links_and_other_paths_are_refused(self):
        outside = os.path.join(self.home, "outside")
        self.write(os.path.join(outside, "x"), "x")
        os.makedirs(self.claude)
        os.symlink(outside, os.path.join(self.claude, "rules"))
        os.symlink(os.path.join(outside, "x"), os.path.join(self.claude, "CLAUDE.md"))
        for path in ("rules/a.md", "CLAUDE.md", "../a.md", "/a.md", "settings.json", "hooks/x.py"):
            with self.assertRaises(w.Refused, msg=path):
                self.sync({path: "1"})
        self.assertEqual(os.listdir(outside), ["x"])

    def test_parents_stay_above_the_repo(self):
        e = ins.entry(b"1")
        w.check_parents({"projects/CLAUDE.md": e, "projects/wt/CLAUDE.md": e, "projects/wt/apple/x.md": e}, "projects/wt/app")
        for path in ("projects/wt/app/CLAUDE.md", "projects/wt/app", "work/CLAUDE.md", "lock", "manifest.json",
                     "projects"):
            with self.assertRaises(w.Refused, msg=path):
                w.check_parents({path: e}, "projects/wt/app")

    def test_compare_reports_differences_and_extra_files_and_creates_nothing(self):
        key, rel, e = "d" * 16, "projects/wt/app", ins.entry(b"1")
        req = {"key": key, "rel": rel, "manifest": {"a": e}, "parents": {"projects/CLAUDE.md": e}}
        compare = lambda: w.compare(req, self.root, self.home)
        only_here = lambda r: [p for p in r["strays"] if p.startswith(self.home)]
        r = compare()
        self.assertEqual((r["repo"], r["parents"], only_here(r)), (["a"], ["projects/CLAUDE.md"], []))
        self.assertEqual(os.listdir(self.home), [])
        work, src, lock = w.open_workspace(key, rel, self.root)
        lock.close()
        above = s.Snapshot("/", "")
        above.data, above.manifest = {"projects/CLAUDE.md": b"1"}, req["parents"]
        out = io.BytesIO()
        above.write_tar(out, ["projects/CLAUDE.md"])
        w.apply(work, work, above.manifest, io.BytesIO(out.getvalue()), "parents.json")
        self.write(os.path.join(src, "a"), "1")
        os.chmod(os.path.join(src, "a"), 0o644)
        self.write(os.path.join(self.claude, "CLAUDE.md"), "the user file is expected")
        r = compare()
        self.assertEqual((r["repo"], r["parents"], only_here(r)), ([], [], []))
        extra = [os.path.join(work, "projects/wt/AGENTS.md"), os.path.join(work, "projects/.claude/rules/x/y.md"),
                 os.path.join(work, "CLAUDE.md"), os.path.join(self.home, "CLAUDE.local.md")]
        for path in extra:
            self.write(path, "extra")
        self.assertEqual(sorted(only_here(compare())), sorted(extra))


class SeveralLeaders(unittest.TestCase):
    setUp, write = Receive.setUp, Receive.write

    def primary(self, name):
        self.write(os.path.join(self.root, "primary"), name + "\n")

    def sync(self, leader, files, check=False):
        req = w.for_leader({"leader": leader}, self.root)
        return w.sync_user({p: base64.b64encode(d.encode()).decode() for p, d in files.items()}, check, self.root,
                           self.home, req["shared"])

    def text(self, leader, path="CLAUDE.md"):
        with open(os.path.join(w.claude_home(w.shared_leader(leader, self.root), self.root, self.home), path)) as f:
            return f.read()

    def test_without_the_file_whoever_asks_is_the_only_leader(self):
        self.assertEqual([w.shared_leader(n, self.root) for n in (None, "m5", "intel")], ["", "", ""])
        req = {"key": "a" * 16, "leader": "m5"}
        self.assertEqual(w.for_leader(req, self.root), dict(req, shared=""))

    def test_the_primary_keeps_its_place_and_the_others_get_their_own(self):
        self.primary("m5")
        self.assertEqual([w.shared_leader(n, self.root) for n in (None, "m5", "intel")], ["", "", "intel"])
        keys = [w.for_leader({"key": "a" * 16, "leader": n}, self.root)["key"] for n in ("m5", "intel", "mini")]
        self.assertEqual((keys[0], len(set(keys))), ("a" * 16, 3))
        self.assertRegex(keys[1], r"\A[0-9a-f]{16}\Z")
        self.primary("")  # nobody is
        self.assertEqual(w.shared_leader("m5", self.root), "m5")

    def test_bad_names_and_keys_are_refused(self):
        self.primary("m5")
        for name in ("", "..", ".x", "a/b", "a b", "a\n", 1, ["m5"], "x" * 65):
            with self.assertRaises(w.Refused, msg=name):
                w.for_leader({"leader": name}, self.root)
        for key in ("../x", 1, None, "A" * 16):
            with self.assertRaises(w.Refused, msg=key):
                w.for_leader({"leader": "intel", "key": key}, self.root)
        os.unlink(os.path.join(self.root, "primary"))
        os.mkdir(os.path.join(self.root, "primary"))
        with self.assertRaisesRegex(w.Refused, "primary leader can't be read"):
            w.shared_leader("m5", self.root)

    def test_leaders_never_change_each_others_instructions(self):
        self.primary("m5")
        self.sync("m5", {"CLAUDE.md": "m5's", "rules/a.md": "a"})
        self.sync("intel", {"CLAUDE.md": "intel's"})
        self.sync("mini", {"CLAUDE.md": "mini's"})
        self.assertEqual([self.text(n) for n in ("m5", "intel", "mini")], ["m5's", "intel's", "mini's"])
        self.assertEqual(self.text("m5", "rules/a.md"), "a")
        for n in ("m5", "intel"):
            files = {"CLAUDE.md": n + "'s", **({"rules/a.md": "a"} if n == "m5" else {})}
            self.assertEqual(self.sync(n, files, check=True), {"write": [], "remove": []})
        self.write(os.path.join(self.root, "leaders/intel/claude/CLAUDE.md"), "edited")
        with self.assertRaisesRegex(w.Refused, "~/offload/leaders/intel/claude/CLAUDE.md"):
            self.sync("intel", {"CLAUDE.md": "2"})

    def test_a_new_primary_takes_over_the_home_folder(self):
        self.primary("m5")
        self.sync("m5", {"CLAUDE.md": "m5's", "rules/a.md": "a"})
        self.sync("intel", {"CLAUDE.md": "intel's"})
        self.primary("intel")
        self.sync("intel", {"CLAUDE.md": "intel's"})
        self.assertEqual((self.text("intel"), os.listdir(os.path.join(self.claude, "rules"))), ("intel's", []))
        self.sync("m5", {"CLAUDE.md": "m5's"})
        self.assertEqual((self.text("m5"), self.text("intel")), ("m5's", "intel's"))

    def test_an_agent_reads_its_own_leaders_instructions(self):
        self.primary("m5")
        self.sync("m5", {"CLAUDE.md": "m5's words"})
        self.sync("intel", {"CLAUDE.md": "intel's words", "rules/r.md": "intel's rule"})
        src = os.path.join(self.home, "copy")
        os.makedirs(src)
        req = {"agent": {"prompt": "p"}, "sub": "", "shared": "intel"}
        for shared, has, lacks in (("intel", ("intel's words", "intel's rule"), "m5's"), ("", ("m5's words",), "intel's")):
            d = tempfile.mkdtemp(dir=self.home)
            with mock.patch.object(w, "agent_settings", lambda *a: {}):
                w.prepare_agent(d, dict(req, shared=shared), src, self.root, self.home)
            with open(os.path.join(d, "agent", "rules.md")) as f:
                text = f.read()
            for words in has:
                self.assertIn(words, text)
            self.assertNotIn(lacks, text)


if __name__ == "__main__":
    unittest.main()
