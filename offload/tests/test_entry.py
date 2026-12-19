import hashlib
import os
import re
import shlex
import subprocess
import tempfile
import unittest
from unittest import mock

import entry
import worker
from offload import remote, transport

ENTRY = entry.__file__
SHA = "a" * 64


class Entry(unittest.TestCase):
    """Runs the real script the way sshd would, with a temporary home."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.home = os.path.realpath(t.name)
        self.bin = os.path.join(self.home, "offload", "bin")

    def ask(self, request, data=b""):
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin"}
        if request is not None:
            env["SSH_ORIGINAL_COMMAND"] = request
        p = subprocess.run(["/usr/bin/python3", "-I", ENTRY], input=data, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
        return p.returncode, p.stdout, p.stderr

    def put(self, code):
        sha = hashlib.sha256(code).hexdigest()
        return sha, self.ask("offload install " + sha, code)[0]

    def test_everything_else_is_refused_and_nothing_runs(self):
        made = os.path.join(self.home, "made")
        sha, rc = self.put(b"print('ran')")
        self.assertEqual(rc, 0)
        for request in (None, "", "sh", "bash -i", "touch " + made, "scp -t .", "/usr/libexec/sftp-server", "offload",
                        "offload run", "offload run %s" % sha, "offload run %s shell" % sha,
                        "offload run %s status; touch %s" % (sha, made), "offload run %s status\ntouch %s" % (sha, made),
                        "offload run %s status\n" % sha, "offload run %s $(touch %s)" % (sha, made),
                        "offload run %s status extra" % sha, " offload run %s status" % sha,
                        "offload  run %s status" % sha, "offload run %s status" % sha.upper(),
                        "offload run ../../x status", "offload install " + sha[:-1], "offload install %s x" % sha,
                        "offload 'run' %s status" % sha, "python3 -c 'print(1)'", "offload run %s release" % sha,
                        "offload run %s setup --here" % sha, "offload run %s release --here" % sha,
                        "offload run %s setup --here --workhorse" % sha,
                        "offload run %s setup --here --workhorse-undo" % sha):
            rc, out, _ = self.ask(request, b"print('ran')")
            self.assertEqual((rc, out), (entry.REFUSED, b""), request)
        self.assertFalse(os.path.exists(made))

    def test_installs_only_a_matching_worker_and_runs_only_that(self):
        self.assertEqual(self.ask("offload run %s status" % SHA)[0], entry.MISSING)
        rc, _, err = self.ask("offload install " + SHA, b"print('ran')")
        self.assertEqual((rc, b"damaged" in err, os.listdir(self.bin)), (1, True, []))
        sha, rc = self.put(b"import sys\nprint(sys.argv[1:], __name__)")
        self.assertEqual(rc, 0)
        self.assertEqual(self.ask("offload run %s status" % sha)[:2], (0, b"['status'] __main__\n"))
        with open(os.path.join(self.bin, "worker-%s.py" % sha), "a") as f:
            f.write("\nprint('changed')")
        self.assertEqual(self.ask("offload run %s status" % sha)[:2], (entry.MISSING, b""))

    def test_a_worker_that_is_too_big_is_refused(self):
        code = b"#" * (entry.MAX_WORKER + 1)
        self.assertEqual((self.put(code)[1], os.listdir(self.bin)), (1, []))

    def test_links_and_folders_others_can_change_are_refused(self):
        code = b"print('ran')"
        sha, _ = self.put(code)
        path = os.path.join(self.bin, "worker-%s.py" % sha)
        os.rename(path, os.path.join(self.home, "real.py"))
        os.symlink(os.path.join(self.home, "real.py"), path)
        self.assertEqual(self.ask("offload run %s status" % sha)[:2], (entry.MISSING, b""))
        self.assertEqual(self.put(code)[1], 0)  # replaces the link, not the file it points to
        self.assertFalse(os.path.islink(path))
        os.chmod(self.bin, 0o777)
        self.assertEqual(self.ask("offload run %s status" % sha)[:2], (entry.REFUSED, b""))
        os.chmod(self.bin, 0o700)
        os.rename(os.path.join(self.home, "offload"), os.path.join(self.home, "moved"))
        os.symlink("moved", os.path.join(self.home, "offload"))
        self.assertEqual(self.ask("offload run %s status" % sha)[:2], (entry.REFUSED, b""))

    def test_its_commands_are_the_workers(self):
        # Every worker command but release, which is done on the follower itself.
        self.assertEqual(sorted(entry.COMMANDS), sorted(set(worker.COMMANDS) - {"release"}))


class Leader(unittest.TestCase):
    """The leader's requests are what the entry script accepts, and the real worker runs through it."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.home = os.path.realpath(t.name)
        self.asked = []

        def popen(machine, argv, forward=None, **kw):
            self.assertIsNone(forward)  # these calls never share a port
            request = " ".join(shlex.quote(a) for a in argv)  # as transport.ssh_argv sends it
            self.asked.append(request)
            env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": request}
            return subprocess.Popen(["/usr/bin/python3", "-I", ENTRY], env=env, **kw)

        for patch in (mock.patch.object(transport, "popen", popen), mock.patch.dict(transport.SETTINGS, entry=True),
                      mock.patch.object(remote.local, "QUIET", os.path.join(self.home, "quiet.json"))):
            patch.start()
            self.addCleanup(patch.stop)

    def test_calls_install_then_run_the_worker(self):
        self.assertEqual(remote.call("m", "status", {"job": "0" * 12})["job"]["state"], "missing")
        self.assertEqual([re.sub("[0-9a-f]{64}", "SHA", a) for a in self.asked],
                         ["offload run SHA status", "offload install SHA", "offload run SHA status"])
        p = remote.popen("m", "follow")
        out, _ = p.communicate(remote.frame({"job": "0" * 12}))
        self.assertIn(b'"missing"', out)


if __name__ == "__main__":
    unittest.main()
