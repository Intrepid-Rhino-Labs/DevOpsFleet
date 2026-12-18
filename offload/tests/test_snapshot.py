import os
import subprocess
import tempfile
import unittest
from unittest import mock

from offload import snapshot as s

KEY_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
PRIVATE_KEY = "-----BEGIN " + "PRIVATE KEY-----\n" + KEY_BODY + "\n"


class Repo(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.home = os.path.realpath(t.name)
        self.root = self.repo("projects/app")

    def repo(self, rel):
        root = os.path.join(self.home, rel)
        os.makedirs(root)
        self.git(root, "init", "-q")
        return root

    def git(self, root, *args):
        subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@example.com",
                        "-c", "commit.gpgsign=false"] + list(args), check=True, stdout=subprocess.DEVNULL)

    def write(self, path, text="x", root=None):
        full = os.path.join(root or self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(text)
        return full

    def add(self):
        self.git(self.root, "add", "-A", "-f")

    def take(self, **kw):
        return s.take(self.root, home=self.home, **kw)


class Files(Repo):
    def test_edited_untracked_deleted_and_ignored(self):
        self.write("edited", "old")
        self.write("deleted")
        self.add()
        self.git(self.root, "commit", "-qm", "x")
        self.write("edited", "new")
        os.unlink(os.path.join(self.root, "deleted"))
        self.write(".gitignore", "ignored/\n")
        self.write("ignored/file")
        self.write("untracked")
        snap = self.take()
        self.assertEqual(sorted(snap.manifest), [".gitignore", "edited", "untracked"])
        self.assertEqual(snap.data["edited"], b"new")
        self.assertEqual(len(snap.head), 40)

    def test_repo_without_commits(self):
        self.write("a")
        self.assertIsNone(self.take().head)

    def test_odd_names_and_modes(self):
        for name in ("a b", "new\nline", "quote\"'", "-dash", "ünï"):
            self.write(name)
        os.chmod(self.write("run.sh"), 0o700)
        os.chmod(self.write("private"), 0o600)
        m = self.take().manifest
        self.assertEqual(len(m), 7)
        self.assertIn("new\nline", m)
        self.assertEqual((m["run.sh"]["mode"], m["private"]["mode"]), (0o755, 0o644))

    def test_links(self):
        self.write("dir/file")
        self.write(".env", "A=1")
        outside = self.write("outside", root=self.home)
        for name, target in (("ok", "dir/file"), ("dirlink", "dir"), ("chain", "ok"), ("gone", "nothing"),
                             ("toenv", ".env"), ("abs", outside), ("up", "../../outside"),
                             ("loop1", "loop2"), ("loop2", "loop1")):
            os.symlink(target, os.path.join(self.root, name))
        snap = self.take()
        self.assertEqual(sorted(p for p, e in snap.manifest.items() if e["type"] == "link"),
                         ["chain", "dirlink", "ok"])
        self.assertEqual(sorted(p for p, _ in snap.skipped), ["abs", "gone", "loop1", "loop2", "toenv", "up"])

    def test_tracked_file_behind_a_linked_folder_is_not_read(self):
        self.write("d/file", "inside")
        self.add()
        os.unlink(os.path.join(self.root, "d/file"))
        os.rmdir(os.path.join(self.root, "d"))
        self.write("elsewhere/file", "outside", root=self.home)
        os.symlink(os.path.join(self.home, "elsewhere"), os.path.join(self.root, "d"))
        self.assertNotIn(b"outside", self.take().data.values())

    def test_fifo_is_not_opened(self):
        path = self.write("f")
        self.add()
        os.unlink(path)
        os.mkfifo(path)
        self.assertEqual(self.take().skipped, [("f", "not a regular file")])

    def test_nested_repo_is_skipped(self):
        self.write("mine")
        nested = self.repo("projects/app/nested")
        self.write("theirs", root=nested)
        self.git(nested, "add", "-A")
        self.git(nested, "commit", "-qm", "x")
        snap = self.take()
        self.assertEqual(list(snap.manifest), ["mine"])
        self.assertEqual(snap.skipped, [("nested/", "nested repo")])

    def test_submodule_and_lfs_are_refused(self):
        self.write("big.bin", "version https://git-lfs.github.com/spec/v1\noid sha256:0\n")
        with self.assertRaisesRegex(s.Refused, "LFS"):
            self.take()
        self.git(self.root, "update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",sub")
        with self.assertRaisesRegex(s.Refused, "submodules"):
            self.take()

    def test_changing_files_retry_once_then_refuse(self):
        path = self.write("a")
        real, calls = s.list_paths, []

        def list_paths(root, times):
            calls.append(1)
            if len(calls) % 2 == 0 and len(calls) // 2 <= times:  # the check after reading
                with open(path, "a") as f:
                    f.write("more")
            return real(root)

        with mock.patch.object(s, "list_paths", lambda root: list_paths(root, 1)):
            self.assertEqual(self.take().data["a"], b"xmore")
        calls.clear()
        with mock.patch.object(s, "list_paths", lambda root: list_paths(root, 2)):
            with self.assertRaisesRegex(s.Refused, "kept changing"):
                self.take()

    def test_total_size_limit(self):
        self.write("a", "x" * 100)
        with mock.patch.object(s, "MAX_BYTES", 50), self.assertRaisesRegex(s.Refused, "over"):
            self.take()

    def test_git_state_is_unchanged(self):
        self.write("a")
        self.add()
        index = os.path.join(self.root, ".git/index")
        os.utime(os.path.join(self.root, "a"), (1, 1))  # makes a normal git status refresh the index
        with open(index, "rb") as f:
            before = f.read(), os.stat(index).st_mtime_ns
        self.take()
        with open(index, "rb") as f:
            self.assertEqual((f.read(), os.stat(index).st_mtime_ns), before)


class FindRepo(Repo):
    def test_where_repos_may_be(self):
        self.repo("work/x")
        self.repo("shared/x")
        self.repo("projects/wt/deep")
        sub = os.path.join(self.root, "sub")
        os.makedirs(sub)
        find = lambda rel: s.find_repo(os.path.join(self.home, rel), self.home)[1]
        self.assertEqual(find("projects/app/sub"), "projects/app")
        self.assertEqual(find("projects/wt/deep"), "projects/wt/deep")
        self.assertEqual(find("work/x"), "work/x")
        self.git(os.path.join(self.home, "projects"), "init", "-q")
        os.makedirs(os.path.join(self.home, "projects/plain"))
        for rel in ("shared/x", "projects", "projects/plain", "work"):
            with self.assertRaises(s.Refused, msg=rel):
                find(rel)

    def test_link_into_ventures_does_not_allow_another_repo(self):
        os.symlink(self.repo("elsewhere"), os.path.join(self.home, "projects/link"))
        with self.assertRaises(s.Refused):
            s.find_repo(os.path.join(self.home, "projects/link"), self.home)

    def test_git_environment_is_ignored(self):
        other = self.repo("projects/other")
        self.write("theirs", root=other)
        self.write("mine")
        with mock.patch.dict(os.environ, GIT_DIR=os.path.join(other, ".git"), GIT_WORK_TREE=other):
            self.assertEqual(list(self.take().manifest), ["mine"])


class Blocked(Repo):
    """A repo blocked in the config is refused in every clone and worktree. agents is used as the example."""
    BLOCK = ("projects/agents",)

    def refused(self, rel):
        with self.assertRaisesRegex(s.Refused, "approval", msg=rel):
            s.take(os.path.join(self.home, rel), home=self.home, blocked=self.BLOCK)

    def test_agents_and_its_worktrees_anywhere(self):
        agents = self.repo("projects/agents")
        self.write("a", root=agents)
        self.git(agents, "add", "-A")
        self.git(agents, "commit", "-qm", "x")
        os.makedirs(os.path.join(self.home, "projects/agents/sub"))
        self.git(agents, "worktree", "add", "-q", os.path.join(self.home, "projects/elsewhere"))
        self.git(agents, "worktree", "add", "-q", os.path.join(self.home, "work/renamed"))
        self.repo("projects/agents-worktrees/x")
        for rel in ("projects/agents", "projects/agents/sub", "projects/elsewhere", "work/renamed",
                    "projects/agents-worktrees/x"):
            self.refused(rel)

    def test_clones_by_origin_even_without_the_main_copy(self):
        clone = self.repo("projects/clone")
        self.git(clone, "remote", "add", "origin", "git@github.com:someone/agents.git")
        self.refused("projects/clone")
        agents = self.repo("projects/agents")
        self.git(agents, "remote", "add", "origin", "https://user:pw@github.com/someone/Renamed.git")
        other = self.repo("projects/other")
        self.git(other, "remote", "add", "origin", "ssh://git@github.com/someone/renamed")
        self.refused("projects/other")

    def test_clones_by_any_remote_and_any_form_of_its_address(self):
        for n, url in enumerate(("/x/agents/.git", "/x/agents/.git/", "/x/agents.git", "/x/agents/", "file:///x/agents/.git",
                                 "ssh://git@h:22/someone/AGENTS.git", "git@h:agents", "https://u:p@h/someone/agents.git/",
                                 "../agents/.git", "/x/agents.git/.git")):
            for key in ("remote.origin.url", "remote.upstream.url", "remote.a.b.url", "remote.up.pushurl"):
                rel = "projects/c%d-%s" % (n, key.replace(".", "-"))
                clone = self.repo(rel)
                self.git(clone, "config", "remote.other.url", "git@h:me/app.git")
                self.git(clone, "config", key, url)
                self.refused(rel)

    def test_a_second_address_for_one_remote_counts(self):
        clone = self.repo("projects/two")
        self.git(clone, "config", "--add", "remote.origin.url", "git@h:me/app.git")
        self.git(clone, "config", "--add", "remote.origin.url", "git@h:someone/agents.git")
        self.refused("projects/two")

    def test_settings_git_cannot_read_are_refused_not_taken_as_no_remotes(self):
        clone = self.repo("projects/odd")
        self.assertEqual(s.remotes(clone), set())
        real = s.subprocess.run

        def run(argv, **kw):
            return mock.Mock(returncode=128, stdout=b"") if "--get-regexp" in argv else real(argv, **kw)

        with mock.patch.object(s.subprocess, "run", run), self.assertRaisesRegex(s.Refused, "remotes"):
            s.find_repo(clone, self.home, blocked=self.BLOCK)

    def test_similar_names_are_allowed(self):
        hosts = self.repo("projects/agents-hosts")
        self.git(hosts, "remote", "add", "origin", "git@github.com:someone/agents-hosts.git")
        self.assertEqual(s.find_repo(hosts, self.home, blocked=self.BLOCK)[1], "projects/agents-hosts")


class Secrets(Repo):
    def test_names(self):
        for p in (".env", ".env.production", "a/prod.env", ".ENV", ".envrc", "k.pem", "k.p8", "k.p12", "k.key",
                  "x.jks", "x.keystore", "x.mobileprovision", "id_ed25519", ".npmrc", "a/.netrc", ".aws/config",
                  "terraform.tfstate", "terraform.tfstate.backup", "prod.tfvars", "a.auto.tfvars.json",
                  "google-services.json", "ios/GoogleService-Info.plist", "fcm-credentials.json", "credentials",
                  "db/dev-credentials.sql", "my-service-account.json", "client_secret.json", "keystore.properties", "secrets", ".secret", "db/secrets.sql"):
            self.assertIsNotNone(s.secret_name(p), p)
        for p in (".env.example", ".env.sample", ".env.template", "server/connectors/credentials.ts",
                  "features/claude-credentials.md", "secrets.py", "environment.ts", "keystore.properties.example",
                  "key.ts", "package.json", "main.tf", "env.d.ts", "monkey.json",
                  "db/migration/V102__user_escrow_wrap_secret.sql", "server/migrations/0016_secrets.sql",
                  "ec2/fleet-set-github-secret"):
            self.assertIsNone(s.secret_name(p), p)

    def test_contents(self):
        tokens = {
            "private key": [PRIVATE_KEY, PRIVATE_KEY.replace("PRIVATE", "RSA PRIVATE"),
                            PRIVATE_KEY.replace("\n", "\\n")],
            "AWS access key": ["AK" + "IA" + "Q" * 16],
            "GitHub token": ["gh" + "p_" + "a1" * 18, "github" + "_pat_" + "a" * 60],
            "GitLab token": ["gl" + "pat-" + "a" * 20],
            "Anthropic or OpenAI key": ["sk-" + "ant-" + "a" * 40, "sk-" + "proj-" + "a" * 40],
            "Slack token": ["xo" + "xb-123456789-" + "a" * 16],
            "Stripe live key": ["sk" + "_live_" + "a" * 20],
            "Google API key": ["AI" + "za" + "a" * 35],
            "npm token": ["np" + "m_" + "a" * 36],
        }
        self.assertEqual(set(tokens), {kind for kind, _ in s.SECRET_CONTENT})
        for kind, values in tokens.items():
            for v in values:
                self.assertEqual(s.secret_content(("x = '%s'" % v).encode()), kind, kind)
        for ok in ("if '-----BEGIN " + "PRIVATE KEY-----' in text:\n    pass", "AKIA" + "IOSFODNN7EXAMPLE",
                   "npm_config_cache", "sk-ant-..."):
            self.assertIsNone(s.secret_content(ok.encode()), ok)

    def test_tracked_secrets_are_left_out_and_named_without_values(self):
        self.write(".env", "PASSWORD=hunter2")
        self.write("src/config.ts", "const k = `" + PRIVATE_KEY + "`")
        self.write("credentials.ts", "export {}")
        self.write("credentials.json", "{}")
        self.add()
        snap = self.take()
        self.assertEqual(list(snap.manifest), ["credentials.ts"])
        self.assertEqual([p for p, _ in snap.omitted], [".env", "credentials.json", "src/config.ts"])
        self.assertNotIn("hunter2", repr((snap.omitted, snap.skipped)))
        self.assertNotIn(KEY_BODY, repr((snap.omitted, snap.skipped)))

    def test_migrations_are_still_checked_for_secret_contents(self):
        self.write("db/migrations/1_secrets.sql", PRIVATE_KEY)
        self.assertEqual([p for p, _ in self.take().omitted], ["db/migrations/1_secrets.sql"])

    def test_exceptions_match_only_the_exact_path(self):
        self.write("test/key.pem", PRIVATE_KEY)
        self.write("key.pem", PRIVATE_KEY)
        self.assertEqual(list(self.take(exceptions=["projects/app/test/key.pem"]).manifest), ["test/key.pem"])
        for e in ("key.pem", "test/key.pem", "projects/app/test", "projects/other/key.pem", "projects/app/*"):
            self.assertEqual(list(self.take(exceptions=[e]).manifest), [], e)

    def test_an_exception_never_lets_an_environment_file_through(self):
        for name in (".env", ".env.test", "web/.env.local", "prod.env"):
            self.write(name, "TOKEN=abc")
        self.write(".env.example", "TOKEN=")
        exceptions = ["projects/app/" + n for n in (".env", ".env.test", "web/.env.local", "prod.env")]
        snap = self.take(exceptions=exceptions)
        self.assertEqual(list(snap.manifest), [".env.example"])
        self.assertEqual(sorted(p for p, _ in snap.omitted), [".env", ".env.test", "prod.env", "web/.env.local"])


class Agents(Repo):
    """A repo once blocked by name is copied now. Its environment files are still left out."""
    def test_agents_its_worktrees_and_clones_are_copied_without_their_environment_files(self):
        agents = self.repo("projects/agents")
        for name, text in ((".env", "KEY=1"), (".env.test", "KEY=2"), ("package.json", "{}"), (".nvmrc", "24.22.2")):
            self.write(name, text, root=agents)
        self.write("node_modules/x/index.js", root=agents)
        self.write(".gitignore", "node_modules/\n", root=agents)
        self.git(agents, "add", "package.json", ".nvmrc", ".gitignore")
        self.git(agents, "commit", "-qm", "x")
        self.git(agents, "worktree", "add", "-q", os.path.join(self.home, "projects/agents-worktrees/w"))
        clone = self.repo("projects/clone")
        self.git(clone, "remote", "add", "origin", "git@github.com:someone/agents.git")
        snap = s.take(agents, home=self.home)
        self.assertEqual(snap.blocked, ())
        self.assertEqual(sorted(snap.manifest), [".gitignore", ".nvmrc", "package.json"])
        self.assertEqual(sorted(p for p, _ in snap.omitted), [".env", ".env.test"])
        tree = s.take(os.path.join(self.home, "projects/agents-worktrees/w"), home=self.home)
        self.assertEqual(sorted(tree.manifest), [".gitignore", ".nvmrc", "package.json"])
        self.assertEqual(s.take(clone, home=self.home).rel, "projects/clone")


if __name__ == "__main__":
    unittest.main()
