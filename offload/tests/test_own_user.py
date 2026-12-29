"""A follower that runs offload as a macOS user of its own: what it refuses, and how its leader reaches it."""
import io
import json
import os
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

import worker as w
from offload import cli, remote, transport
from tests import test_jobs, test_tools

SAYS = "which is never signed in at its screen"


class Follower(unittest.TestCase):
    stop_all, start, wait, run_job, path = (
        test_jobs.Jobs.stop_all, test_jobs.Jobs.start, test_jobs.Jobs.wait, test_jobs.Jobs.run_job, test_jobs.Jobs.path)

    def setUp(self):
        test_jobs.Jobs.setUp(self)
        self.on = os.path.join(self.root, "on")
        patch = mock.patch.object(w, "OWN_USER", self.on)
        patch.start()
        self.addCleanup(patch.stop)

    def turn_on(self):
        with open(self.on, "w"):
            pass

    def check(self, *needs):
        body = json.dumps({"needs": needs, "limits": test_jobs.LIMITS}).encode()
        out = io.StringIO()
        with mock.patch.object(w, "ROOT", self.root), mock.patch.object(w, "readings", lambda root=None: dict(test_jobs.OK)), \
                mock.patch.object(w, "tool_ready", lambda need, root: need != "ui"), \
                mock.patch.object(w, "xcode_version", lambda root: "27.3 (27C47)"):
            w.main(["machine"], io.BytesIO(struct.pack(">Q", len(body)) + body), out)
        reply = json.loads(out.getvalue())
        return reply["refusals"], reply["readings"]["has"]

    def test_off_nothing_is_refused_or_said_that_wasnt_before(self):
        self.assertEqual(self.check("ui"), (["it doesn't have ui"], mock.ANY))
        self.assertEqual(self.check("ios", "xcode")[0], [])
        self.assertEqual(self.check()[1], {})

    def test_check_and_run_refuse_what_needs_the_screen_and_say_why(self):
        self.turn_on()
        for need in ("ui", "ios"):
            (why,), _ = self.check(need)
            self.assertIn(SAYS, why)
            now = self.run_job("touch ran", needs=[need], settings={"OWN_USER": self.on})
            self.assertEqual((now["state"], SAYS in now["note"]), ("refused", True))
            self.assertFalse(os.path.exists(self.path(now["job"], "job.json")))  # refused before anything of it was made
        self.assertEqual(self.check("xcode")[0], [])
        self.assertIs(self.check()[1]["own_user"], True)

    def test_a_job_that_needs_no_screen_runs(self):
        self.turn_on()
        self.assertEqual(self.run_job("true", settings={"OWN_USER": self.on})["state"], "passed")


class Setup(unittest.TestCase):
    """setup's rows, and setup --here, on a Mac test_tools makes up."""

    def setUp(self):
        self.mac = test_tools.Tools("test_setup_here_runs_only_the_steps_this_mac_needs_in_order")
        self.mac.setUp()
        self.addCleanup(self.mac.doCleanups)
        on = os.path.join(self.mac.root, "on")
        patch = mock.patch.object(w, "OWN_USER", on)
        patch.start()
        self.addCleanup(patch.stop)
        with open(on, "w"):
            pass

    def test_what_nobody_can_change_there_holds_up_no_setup(self):
        rows = self.mac.system(stat=(True, "root"))
        self.assertEqual({n for n, r in rows.items() if r[0] == "optional"}, {"ui", "ios", "claude token"})
        self.assertEqual({r[0] for r in rows.values()}, {"ready", "optional"})
        self.assertIn(SAYS, rows["ui"][1])
        self.assertIn("offload token --on", rows["claude token"][1])  # not a file in a home folder nobody opens

    def test_what_a_person_must_do_names_fleets_own_copy_of_the_worker(self):
        rows = self.mac.system(**{"xcode-select": (True, "/Library/Developer/CommandLineTools"), "ios": False})
        self.assertEqual(rows["on that mac"][1], "/usr/bin/python3 -I /Applications/Fleet.app/Contents/Resources/"
                                                 "offload/worker.py setup --here")

    def test_setup_here_does_xcodes_steps_and_refuses_the_screens(self):
        for flag in ("--ui", "--ios", "--workhorse"):
            code, ran, out = self.mac.here([flag], {})
            self.assertEqual((code, ran, SAYS in out), (75, [], True))
        code, ran, out = self.mac.here([], {"selected": True, "licence": True})
        self.assertEqual((code, len(ran), out.splitlines()[-1]), (0, 1, "offload: setup here ready"))
        self.assertNotIn("claude-token", out)


class Leader(unittest.TestCase):
    """ssh is a stand-in that lets in only the login the follower has now."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        hosts = os.path.join(t.name, "hosts")
        with open(hosts, "w") as f:
            f.write("mini 1.2.3.4 someone 2224\nother 1.2.3.4 else 2225\n")
        self.takes, self.asked, self.relay = "someone", [], True
        for patch in (mock.patch.object(transport, "OWN_USERS", os.path.join(t.name, "cache", "own-user.json")),
                      mock.patch.dict(transport.SETTINGS, hosts=hosts), mock.patch.object(transport, "popen", self.popen),
                      mock.patch.object(remote.local, "QUIET", os.path.join(t.name, "quiet.json"))):
            patch.start()
            self.addCleanup(patch.stop)

    def popen(self, machine, argv, forward=None, **kw):
        login = transport.ssh_argv(machine, argv)[-2]
        self.asked.append(login)
        say = "echo '%s@localhost: Permission denied (publickey).' >&2; exit 255" % login.split("@")[0]
        if not self.relay:
            say = "echo 'offload@1.2.3.4: Permission denied (publickey).' >&2; exit 255"
        elif login == self.takes + "@localhost":
            say = """echo '{"ok": true}'"""
        return subprocess.Popen(["/bin/sh", "-c", "cat > /dev/null; " + say], **kw)

    def call(self, machine="mini"):
        self.asked.clear()
        remote.call(machine, "status", {"job": "0" * 12})
        return self.asked

    def test_off_it_asks_once_as_the_login_in_hosts(self):
        self.assertEqual(self.call(), ["someone@localhost"])
        self.assertFalse(os.path.exists(os.path.dirname(transport.OWN_USERS)))  # and leaves no file

    def test_it_follows_the_owners_choice_both_ways_and_remembers_it(self):
        self.takes = "_fleetoffload"
        self.assertEqual(self.call(), ["someone@localhost", "_fleetoffload@localhost"])
        self.assertEqual(self.call(), ["_fleetoffload@localhost"])
        self.assertEqual(transport.ssh_argv("mini", ["x"], forward=54329)[-2], "_fleetoffload@localhost")  # follow, too
        self.assertEqual(transport.ssh_argv("other", ["x"])[-2], "else@localhost")
        self.takes = "someone"
        self.assertEqual(self.call(), ["_fleetoffload@localhost", "someone@localhost"])
        self.assertEqual(self.call(), ["someone@localhost"])

    def test_a_refusal_of_both_is_the_first_ones_and_changes_nothing(self):
        self.takes = "nobody"
        with self.assertRaisesRegex(remote.Lost, "someone@localhost: Permission denied"):
            self.call()
        self.assertEqual(transport.own_users(), set())

    def test_only_the_followers_own_refusal_is_asked_again(self):
        self.relay = False
        with self.assertRaisesRegex(remote.Lost, "offload@1.2.3.4"):
            self.call()
        self.assertEqual(len(self.asked), 1)

    def test_what_a_person_is_told(self):
        out = io.StringIO()
        r = dict(test_jobs.OK, chip="arm64", has={"own_user": True})
        with mock.patch("sys.stdout", out):
            cli.show("mini", r)
        self.assertIn("offload is a user of its own there", out.getvalue())
        args, config = mock.Mock(job="0" * 12, on="mini"), {"followers": {"mini": {}}}
        with self.assertRaisesRegex(ValueError, "ls -t ~/offload/bin/worker"):
            cli.cmd_release(args, config)
        transport.set_own_user("mini", True)
        with self.assertRaisesRegex(ValueError, "sudo -H -u _fleetoffload .*Fleet.app/.*/worker.py release --here 0{12}"):
            cli.cmd_release(args, config)


if __name__ == "__main__":
    unittest.main()
