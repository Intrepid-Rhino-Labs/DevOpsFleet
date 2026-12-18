import os
import shutil
import subprocess
import tempfile
import unittest

SOURCE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Install(unittest.TestCase):
    """Runs the real script from a temporary repo, with a temporary home."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.home = os.path.join(os.path.realpath(t.name), "home")
        self.repo = os.path.join(os.path.realpath(t.name), "repo")
        self.here = os.path.join(self.repo, "offload")
        os.makedirs(self.home)
        shutil.copytree(SOURCE, self.here, ignore=shutil.ignore_patterns("__pycache__", "tests"))
        self.env = dict({k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, HOME=self.home,
                        GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
        self.git("init", "-q")
        self.commit()

    def git(self, *args):
        subprocess.run(["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@example.com"] + list(args),
                       env=self.env, check=True, stdout=subprocess.DEVNULL)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "x")

    def install(self):
        p = subprocess.run([os.path.join(self.here, "install")], env=self.env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT)
        return p.returncode, p.stdout.decode()

    def path(self, name):
        return os.path.join(self.home, name)

    def test_installs_updates_and_does_not_depend_on_the_checkout(self):
        for _ in range(2):
            code, text = self.install()
            self.assertEqual(code, 0, text)
        first = os.path.realpath(self.path(".local/bin/offload"))
        with open(os.path.join(self.here, "skill/SKILL.md"), "a") as f:
            f.write("second version\n")
        code, text = self.install()
        self.assertEqual((code, "commit the changes" in text), (1, True))
        self.commit()
        self.assertEqual(self.install()[0], 0)
        self.assertNotEqual(os.path.realpath(self.path(".local/bin/offload")), first)
        self.assertTrue(os.path.exists(first))  # a command that's already running keeps its version
        shutil.rmtree(self.repo)  # like switching to a branch without it
        with open(self.path(".claude/skills/offload/SKILL.md")) as f:
            self.assertIn("second version", f.read())
        p = subprocess.run([self.path(".local/bin/offload"), "--help"], env=self.env, stdout=subprocess.PIPE)
        self.assertEqual((p.returncode, b"sync-instructions" in p.stdout), (0, True))
        versions = os.listdir(self.path(".local/share/fleet-offload"))
        self.assertEqual((len(versions), [v for v in versions if v.startswith(".")]), (3, []))  # two, and current
        self.assertEqual([n for d in (".local/bin", ".claude/skills") for n in os.listdir(self.path(d))],
                         ["offload", "offload"])

    def test_replaces_an_old_link_but_never_a_real_file(self):
        os.makedirs(self.path(".claude/skills"))
        os.makedirs(self.path("old-skill"))
        os.symlink(self.path("old-skill"), self.path(".claude/skills/offload"))
        self.assertEqual(self.install()[0], 0)
        self.assertTrue(os.path.exists(self.path(".claude/skills/offload/SKILL.md")))
        self.assertEqual(os.listdir(self.path("old-skill")), [])
        os.unlink(self.path(".local/bin/offload"))
        with open(self.path(".local/bin/offload"), "w") as f:
            f.write("mine")
        code, text = self.install()
        self.assertEqual((code, "isn't a link" in text), (1, True))
        with open(self.path(".local/bin/offload")) as f:
            self.assertEqual(f.read(), "mine")


if __name__ == "__main__":
    unittest.main()
