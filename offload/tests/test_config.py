import argparse
import json
import os
import shutil
import shlex
import tempfile
import unittest
from unittest import mock

from offload import cli, instructions, snapshot, transport
from tests.test_snapshot import Repo


class Config(unittest.TestCase):
    def load(self, value):
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "config.json")
            with open(path, "w") as f:
                f.write(value if isinstance(value, str) else json.dumps(value))
            return cli.load_config(path)

    def test_defaults_name_no_ones_macs(self):
        config = cli.load_config("/no/such/config.json")
        self.assertEqual(config, self.load({}))
        self.assertEqual((config["machine"], config["followers"], config["tops"], config["blocked"], config["exceptions"]),
                         ("", {}, ["projects", "work"], [], []))
        with self.assertRaisesRegex(ValueError, "no followers yet"):
            cli.target(argparse.Namespace(on=None), config)
        self.assertEqual(config["connection"],
                         {"key": "~/.ssh/fleet_offload_ed25519", "relay_user": "offload",
                          "known_hosts": "~/.config/offload/known_hosts", "hosts": "~/.config/offload/hosts",
                          "entry": True})
        self.assertTrue(instructions.machine_text(config["names"]).startswith("# This is the follower\n"))
        # A follower whose chip is known keeps the heading it has had: a changed note is replaced on the next sync.
        named = dict(config["names"], follower="mini", chip="Intel")
        self.assertTrue(instructions.machine_text(named).startswith("# This is mini, the Intel Mac\n"))

    def test_settings_are_merged_and_defaults_are_not_changed(self):
        before = json.dumps(cli.DEFAULTS, sort_keys=True)
        config = self.load({"machine": "mini", "tops": ["code"], "connection": {"relay_user": "pairs"},
                            "names": {"follower": "mini", "chip": "Apple silicon"}, "local": {"load": 8}})
        self.assertEqual((config["connection"]["relay_user"], config["connection"]["key"]),
                         ("pairs", "~/.ssh/fleet_offload_ed25519"))
        self.assertEqual((config["local"]["load"], config["local"]["memory_free"]), (8, 40))
        self.assertTrue(instructions.machine_text(config["names"]).startswith("# This is mini, the Apple silicon Mac\n"))
        self.assertEqual(json.dumps(cli.DEFAULTS, sort_keys=True), before)

    def test_unsafe_settings_are_refused(self):
        for bad in ("{", [], {"tops": []}, {"tops": "projects"}, {"tops": [""]}, {"tops": ["."]}, {"tops": [".."]},
                    {"tops": ["/"]}, {"tops": [".ssh"]}, {"tops": ["a/b"]}, {"tops": ["Library"]}, {"tops": [1]},
                    {"blocked": ["app"]}, {"blocked": ["../x/y"]}, {"blocked": ["a/../b"]}, {"blocked": ["/a/b"]},
                    {"blocked": [None]}, {"names": {"other": "x"}}, {"names": {"follower": "a\nb"}},
                    {"names": {"follower": ""}}, {"connection": {"key": None}}, {"connection": {"port": "1"}},
                    {"connection": {"entry": "yes"}}, {"connection": {"entry": 1}}, {"connection": {"entry": None}},
                    {"connection": []}, {"forwards": 54329}, {"forwards": [22]}, {"forwards": [70000]},
                    {"forwards": ["54329"]}, {"forwards": [True]}, {"forwards": [54329.0]}):
            with self.assertRaises(ValueError, msg=bad):
                self.load(bad)

    def test_no_port_is_shared_unless_listed_and_listening(self):
        self.assertEqual(cli.load_config("/no/such/config.json")["forwards"], [])
        config = self.load({"forwards": [54329]})
        with mock.patch.object(cli, "listening", lambda port: True):
            cli.check_forward(54329, config)
            with self.assertRaisesRegex(ValueError, "isn't in forwards"):
                cli.check_forward(5432, config)
        with mock.patch.object(cli, "listening", lambda port: False):
            with self.assertRaisesRegex(ValueError, "nothing on this Mac listens"):
                cli.check_forward(54329, config)
        asked = []
        with mock.patch.object(cli, "listening", lambda port: True), \
                mock.patch.object(cli, "ask_fleet", lambda port, follower: asked.append((port, follower))):
            # Asked even when this Mac shares it: the follower may not allow it yet (as with 0.2.22).
            cli.check_forward(54329, config, "big")
            cli.check_forward(5432, config, "big")
        self.assertEqual(asked, [(54329, "big"), (5432, "big")])

        def no_fleet(port, follower):
            raise cli.NoFleet("Fleet's agent didn't pick up the ask")
        with mock.patch.object(cli, "listening", lambda port: True), mock.patch.object(cli, "ask_fleet", no_fleet):
            cli.check_forward(54329, config, "big")  # set by hand here: goes ahead without Fleet
            with self.assertRaisesRegex(ValueError, "didn't pick up"):
                cli.check_forward(5432, config, "big")


class AskFleet(unittest.TestCase):
    """A port that isn't shared yet is asked for through Fleet's agent, which writes the answer back."""

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home)
        patch = mock.patch.dict(os.environ, {"HOME": self.home})
        patch.start()
        self.addCleanup(patch.stop)
        self.path = os.path.join(self.home, ".cache/offload/forward-asks/big-5432.json")
        self.clock = 0

    def run_ask(self, answers, wait=180, picked_up=20):
        """answers: what Fleet's agent writes, one per pass."""
        seen = []

        def sleep(_):
            with open(self.path) as f:
                seen.append(json.load(f))
            self.clock += 2
            if answers:
                with open(self.path, "w") as f:
                    json.dump(dict({"follower": "big", "port": 5432}, **answers.pop(0)), f)

        cli.ask_fleet(5432, "big", wait=wait, picked_up=picked_up, sleep=sleep, now=lambda: self.clock)
        return seen

    def test_it_waits_until_the_port_is_opened_then_tidies_up(self):
        seen = self.run_ask([{"asked": True, "state": "pending"}, {"asked": True, "state": "pending"},
                             {"asked": True, "state": "allowed"}])
        self.assertEqual(seen[0], {"follower": "big", "port": 5432})
        self.assertFalse(os.path.exists(self.path))

    def test_a_refusal_says_why(self):
        with self.assertRaisesRegex(ValueError, "Allow port forwarding is off"):
            self.run_ask([{"asked": True, "state": "refused", "why": "Allow port forwarding is off for this link on Fleet's dashboard"}])
        self.assertFalse(os.path.exists(self.path))
        with self.assertRaisesRegex(ValueError, "Fleet didn't open port 5432 to big: the plan does more"):
            self.run_ask([{"asked": True, "state": "failed", "why": "the plan does more"}])

    def test_no_fleet_agent_or_no_answer_in_time(self):
        with self.assertRaisesRegex(ValueError, "Is Fleet running on this Mac"):
            self.run_ask([])
        with self.assertRaisesRegex(ValueError, "after 1 minutes .busy"):
            self.run_ask([{"asked": True, "state": "busy"}] * 40, wait=60)

    def test_a_relay_that_cant_answer_is_named_not_taken_for_fleet_missing(self):
        trouble = "the relay refused (503): the saved offload links can't be read"
        with self.assertRaisesRegex(ValueError, r"after 1 minutes: Fleet's agent can't get an answer from the relay "
                                                r"\(the relay refused \(503\)"):
            self.run_ask([{"trouble": trouble}] * 40, wait=60)


class Folders(Repo):
    def take(self, rel, **kw):
        return snapshot.take(os.path.join(self.home, rel), home=self.home, **kw)

    def test_only_the_configured_folders(self):
        self.write("a", root=self.repo("code/app"))
        self.assertEqual(self.take("code/app", tops=("code",)).rel, "code/app")
        for rel, tops in (("code/app", ("projects",)), ("projects/app", ("code",))):
            with self.assertRaisesRegex(snapshot.Refused, "not a repo inside ~/%s/" % tops[0]):
                self.take(rel, tops=tops)

    def test_config_can_block_repos_and_nothing_is_blocked_by_default(self):
        self.repo("projects/agents")
        self.assertEqual(self.take("projects/app").blocked, ())
        self.assertEqual(self.take("projects/agents").rel, "projects/agents")
        with self.assertRaisesRegex(snapshot.Refused, "projects/agents isn't copied"):
            self.take("projects/agents", blocked=("projects/agents",))
        with self.assertRaisesRegex(snapshot.Refused, "projects/app isn't copied"):
            self.take("projects/app", blocked=("projects/app",))

    def test_instruction_files_from_a_block_the_config_added_are_refused(self):
        other = self.repo("projects/private")
        self.write("rules.md", root=other)
        os.symlink("../private/rules.md", os.path.join(self.root, "CLAUDE.md"))
        snap = self.take("projects/app", blocked=("projects/private",))
        finder = instructions.Finder(self.home)
        finder.snap, finder.top = snap, "projects"
        with self.assertRaisesRegex(snapshot.Refused, "part of projects/private"):
            finder.read(os.path.join(self.root, "CLAUDE.md"))


class Connection(unittest.TestCase):
    def argv(self, **settings):
        with tempfile.NamedTemporaryFile("w") as f, mock.patch.dict(transport.SETTINGS, settings):
            f.write("mini 1.2.3.4 sam 2230 5910\n")
            f.flush()
            argv = transport.ssh_argv("mini", ["true"], f.name)
        proxy = next(a for a in argv if a.startswith("ProxyCommand="))[len("ProxyCommand="):]
        return argv, shlex.split(proxy)

    def test_the_pairs_login_key_and_known_hosts_are_used_on_both_hops(self):
        argv, hop = self.argv(relay_user="offload", key="/k/pair", known_hosts="/k/known")
        self.assertEqual(hop[-1], "offload@1.2.3.4")
        for one in (argv, hop):
            self.assertEqual(one[one.index("-i") + 1], "/k/pair")
            for option in ("UserKnownHostsFile=/k/known", "GlobalKnownHostsFile=/dev/null", "StrictHostKeyChecking=yes"):
                self.assertIn(option, one)

    def test_by_default_it_is_the_pairs_connection(self):
        argv, hop = self.argv()
        self.assertEqual(hop[-1], "offload@1.2.3.4")
        for one in (argv, hop):
            self.assertEqual(one[one.index("-i") + 1], os.path.expanduser("~/.ssh/fleet_offload_ed25519"))
            self.assertIn("UserKnownHostsFile=" + os.path.expanduser("~/.config/offload/known_hosts"), one)

    def test_fleets_admin_key_and_login_and_unlimited_keys_are_never_used(self):
        for settings in ({"key": "~/.ssh/tunnelkit-admin"}, {"key": "/k/tunnelkit-admin.pem"}, {"relay_user": "ubuntu"},
                         {"relay_user": "root"}, {"entry": False}, {"hosts": None}):
            with self.assertRaisesRegex(transport.NoHost, "only through a link", msg=settings):
                with mock.patch.dict(transport.SETTINGS, settings):
                    transport.ssh_argv("mini", ["true"], None if settings == {"hosts": None} else "/no/hosts")

    def test_a_pairs_own_machine_list_is_used(self):
        with tempfile.NamedTemporaryFile("w") as f, mock.patch.dict(transport.SETTINGS, {"hosts": f.name}):
            f.write("mini 5.6.7.8 kim 2240\n")
            f.flush()
            argv = transport.ssh_argv("mini", ["true"])
        self.assertIn("kim@localhost", argv)
        self.assertEqual(argv[argv.index("-p") + 1], "2240")
        self.assertTrue(next(a for a in argv if a.startswith("ProxyCommand=")).endswith("@5.6.7.8"))
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "config.json")
            with open(path, "w") as f:
                json.dump({"connection": {"hosts": "~/.config/offload/hosts"}}, f)
            self.assertEqual(cli.load_config(path)["connection"]["hosts"], "~/.config/offload/hosts")

    def test_unsafe_values_are_refused(self):
        for bad in ({"relay_user": "-oProxyCommand=x"}, {"relay_user": "a b"}, {"relay_user": "a;b"},
                    {"known_hosts": "/a b"}, {"known_hosts": "/a%h"}, {"known_hosts": "relative"}):
            with self.assertRaises(transport.NoHost, msg=bad):
                self.argv(**bad)


if __name__ == "__main__":
    unittest.main()
