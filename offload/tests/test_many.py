"""One leader, many followers: the config, the connection to each, choosing one, and finding a job again."""
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from offload import cli, instructions, jobs, local, remote, transport


def conn(name):
    return {"key": "~/.ssh/fleet_offload_%s_ed25519" % name, "relay_user": "offload", "entry": True,
            "known_hosts": "~/.config/offload/%s.known_hosts" % name, "hosts": "~/.config/offload/%s.hosts" % name}


TWO = {"followers": {"intel": conn("intel"), "mini": conn("mini")}}


def readings(load=0.2, memory_free=60, jobs_=0, chip="arm64"):
    return {"chip": chip, "power": "AC Power", "load": load, "memory_free": memory_free, "disk_free_gb": 100,
            "jobs": jobs_}


class Config(unittest.TestCase):
    def load(self, value):
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "config.json")
            with open(path, "w") as f:
                json.dump(value, f)
            return cli.load_config(path)

    def test_each_follower_has_its_own_connection(self):
        config = self.load(TWO)
        self.assertEqual(sorted(config["followers"]), ["intel", "mini"])
        self.assertEqual(config["followers"]["mini"], conn("mini"))

    def test_the_one_pair_layout_is_one_follower(self):
        config = self.load({"machine": "mini", "connection": {"relay_user": "offload"}})
        self.assertEqual(list(config["followers"]), ["mini"])
        self.assertEqual(config["followers"]["mini"]["key"], "~/.ssh/fleet_offload_ed25519")

    def test_a_missing_setting_gets_its_default_and_a_bad_one_is_refused(self):
        self.assertEqual(self.load({"followers": {"mini": {"key": "/k/mini"}}})["followers"]["mini"]["relay_user"], "offload")
        for bad in ({"followers": {"a b": conn("x")}}, {"followers": {"mini": "x"}}, {"followers": []},
                    {"followers": {"mini": dict(conn("mini"), port="22")}},
                    {"followers": {"mini": dict(conn("mini"), entry="yes")}},
                    {"followers": {"mini": dict(conn("mini"), key="")}}):
            with self.assertRaises(ValueError, msg=bad):
                self.load(bad)


class Connections(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.followers = {}
        for name, port in (("intel", 2224), ("mini", 2225)):
            hosts = os.path.join(self.dir.name, name + ".hosts")
            with open(hosts, "w") as f:
                f.write("%s relay.example me %d\n" % (name, port))
            self.followers[name] = dict(conn(name), key="/k/" + name, known_hosts="/k/%s.known" % name, hosts=hosts)
        patch = mock.patch.dict(transport.CONNECTIONS, self.followers, clear=True)
        patch.start()
        self.addCleanup(patch.stop)

    def test_each_follower_is_reached_with_its_own_key_files_and_port(self):
        for name, port in (("intel", "2224"), ("mini", "2225")):
            argv = transport.ssh_argv(name, ["true"])
            self.assertEqual(argv[argv.index("-i") + 1], "/k/" + name)
            self.assertIn("UserKnownHostsFile=/k/%s.known" % name, argv)
            self.assertEqual(argv[argv.index("-p") + 1], port)

    def test_a_mac_that_isnt_a_follower_is_never_reached(self):
        with self.assertRaisesRegex(transport.NoHost, "isn't one of this Mac's followers"):
            transport.ssh_argv("other", ["true"])

    def test_one_followers_hosts_file_never_reaches_another(self):
        transport.CONNECTIONS["mini"] = dict(self.followers["mini"], hosts=self.followers["intel"]["hosts"])
        with self.assertRaises(transport.NoHost):
            transport.ssh_argv("mini", ["true"])

    def test_fleets_admin_key_is_refused_for_any_follower(self):
        transport.CONNECTIONS["mini"] = dict(self.followers["mini"], key="~/.ssh/tunnelkit-admin")
        with self.assertRaisesRegex(transport.NoHost, "admin"):
            transport.ssh_argv("mini", ["true"])


class Choosing(unittest.TestCase):
    config = {"followers": {"intel": conn("intel"), "mini": conn("mini")}, "remote": {}, "names": {"follower": "x", "chip": "Intel"}}

    def answers(self, **per):
        def call(machine, command, request, **kw):
            got = per[machine]
            if isinstance(got, Exception):
                raise got
            return {"readings": got[0], "refusals": got[1]}
        with mock.patch.object(remote, "call", call):
            return cli.ask_all(self.config, [])

    def test_the_follower_with_the_most_room_that_would_take_it(self):
        a = self.answers(intel=(readings(load=0.1, chip="x86_64"), []), mini=(readings(load=0.5), []))
        self.assertEqual(cli.best(a), "intel")
        a = self.answers(intel=(readings(load=0.1), ["no go"]), mini=(readings(load=0.5), []))
        self.assertEqual(cli.best(a), "mini")
        a = self.answers(intel=(readings(load=0.3, memory_free=30), []), mini=(readings(load=0.3, memory_free=70), []))
        self.assertEqual(cli.best(a), "mini")

    def test_a_follower_whose_cpu_is_idle_now_comes_before_one_with_a_lower_load_average(self):
        idle, busy = dict(readings(load=9.0), cpu_busy=0.05), dict(readings(load=0.4), cpu_busy=0.6)
        self.assertEqual(cli.best(self.answers(intel=(busy, []), mini=(idle, []))), "mini")
        # If one doesn't say, the load average decides, as before.
        self.assertEqual(cli.best(self.answers(intel=(readings(load=0.4), []), mini=(idle, []))), "intel")

    def test_none_when_every_follower_refuses_or_cant_be_reached(self):
        a = self.answers(intel=remote.Failed("unreachable"), mini=(readings(), ["memory pressure is 2"]))
        self.assertIsNone(cli.best(a))
        self.assertEqual(cli.refusals(a), ["intel: unreachable", "mini: memory pressure is 2"])

    def test_a_job_names_its_follower_and_that_followers_chip(self):
        args = mock.Mock(on=None, needs=[])
        with mock.patch.object(cli, "ask_all", return_value={"intel": (readings(chip="x86_64"), []), "mini": (None, ["x"])}):
            chosen = cli.choose(args, self.config)
        self.assertEqual((chosen["machine"], chosen["names"]["follower"], chosen["names"]["chip"]), ("intel", "intel", "Intel"))
        with mock.patch.object(cli, "ask_all", return_value={"intel": (None, ["busy"]), "mini": (None, ["off"])}):
            with self.assertRaisesRegex(ValueError, "no follower would take it now: intel: busy; mini: off"):
                cli.choose(args, self.config)

    def test_on_skips_the_choice_and_must_name_a_follower(self):
        with mock.patch.object(cli, "ask_all") as asked, \
                mock.patch.object(remote, "call", return_value={"readings": readings(chip="arm64")}):
            chosen = cli.choose(mock.Mock(on="mini", needs=[]), self.config)
            asked.assert_not_called()
        self.assertEqual((chosen["machine"], chosen["names"]["chip"]), ("mini", "Apple silicon"))
        with self.assertRaisesRegex(ValueError, "isn't one of this Mac's followers"):
            cli.choose(mock.Mock(on="other", needs=[]), self.config)

    def test_one_follower_keeps_the_configured_note(self):
        one = dict(self.config, followers={"intel": conn("intel")})
        with mock.patch.object(remote, "call") as call:
            chosen = cli.for_follower(one, "intel")
            call.assert_not_called()
        self.assertEqual(chosen["names"], {"follower": "intel", "chip": "Intel"})

    def test_check_names_the_follower_or_says_wait(self):
        def check(answers):
            out = io.StringIO()
            with mock.patch.object(local, "readings", return_value={"load": 9, "memory_free": 10, "pressure": 2, "swap_rising": False}), \
                    mock.patch.object(local, "busy", return_value=["load is 9"]), \
                    mock.patch.object(local, "quiet_now", return_value=(None, "")), \
                    mock.patch.object(cli, "ask_all", return_value=answers), redirect_stdout(out):
                cli.cmd_check(mock.Mock(needs=[], there=False), dict(self.config, local={}))
            return out.getvalue().splitlines()
        lines = check({"intel": (readings(load=0.6, chip="x86_64"), []), "mini": (readings(load=0.2), [])})
        self.assertEqual(lines[-1], "offload: mini")
        self.assertTrue(any(line.startswith("intel (x86_64)") for line in lines))
        lines = check({"intel": (None, ["unreachable"]), "mini": (readings(), ["on battery"])})
        self.assertEqual(lines[-1], "offload: wait")
        self.assertIn("intel: unreachable", "\n".join(lines))
        lines = check({})  # the skill can be there before the first follower is ready, or after the last is removed
        self.assertEqual(lines[-1], "offload: wait")
        self.assertIn("no follower is set up", "\n".join(lines))


class JobIndex(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "offload", "jobs.json")
        patch = mock.patch.object(jobs, "INDEX", self.path)
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_job_is_found_again_by_its_id(self):
        jobs.remember("aaaaaaaaaaaa", "intel", now=1000)
        jobs.remember("bbbbbbbbbbbb", "mini", now=1001)
        self.assertEqual((jobs.where("aaaaaaaaaaaa"), jobs.where("bbbbbbbbbbbb"), jobs.where("cccccccccccc")),
                         ("intel", "mini", None))
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_old_jobs_are_forgotten_and_a_damaged_file_is_no_record(self):
        jobs.remember("aaaaaaaaaaaa", "intel", now=1000)
        jobs.remember("bbbbbbbbbbbb", "mini", now=1000 + jobs.KEEP)
        self.assertEqual((jobs.where("aaaaaaaaaaaa"), jobs.where("bbbbbbbbbbbb")), (None, "mini"))
        with open(self.path, "w") as f:
            f.write("{")
        self.assertIsNone(jobs.where("bbbbbbbbbbbb"))
        jobs.remember("cccccccccccc", "intel")  # and it can be written again
        self.assertEqual(jobs.where("cccccccccccc"), "intel")

    def test_status_fetch_and_cancel_go_to_the_jobs_follower(self):
        config = {"followers": {"intel": conn("intel"), "mini": conn("mini")}}
        jobs.remember("aaaaaaaaaaaa", "mini")
        self.assertEqual(cli.target(mock.Mock(on=None), config, "aaaaaaaaaaaa"), "mini")
        self.assertEqual(cli.target(mock.Mock(on="intel"), config, "aaaaaaaaaaaa"), "intel")
        with self.assertRaisesRegex(ValueError, "no record of job bbbbbbbbbbbb; say which follower with --on: intel, mini"):
            cli.target(mock.Mock(on=None), config, "bbbbbbbbbbbb")
        one = {"followers": {"intel": conn("intel")}}
        self.assertEqual(cli.target(mock.Mock(on=None), one, "bbbbbbbbbbbb"), "intel")
        calls = []
        with mock.patch.object(remote, "call", lambda m, c, r, **kw: calls.append((m, c)) or {"job": {"state": "passed", "exit": 0}}), \
                redirect_stdout(io.StringIO()) as out:
            cli.cmd_status(mock.Mock(on=None, job="aaaaaaaaaaaa"), config)
        self.assertEqual(calls, [("mini", "status")])
        self.assertEqual(out.getvalue().splitlines()[-1], "offload: job=aaaaaaaaaaaa state=passed exit=0 on=mini")


class Shown(unittest.TestCase):
    def test_a_followers_line_names_its_xcode_and_a_stopped_colima(self):
        r = {"chip": "arm64", "power": "AC Power", "battery": None, "load": 0.5, "memory_free": 60, "disk_free_gb": 300,
             "jobs": 0}
        for has, end in (({}, "0 jobs"), (None, "0 jobs"),
                         ({"xcode": "27.3 (27C47)", "macos": "27.3"}, "0 jobs, Xcode 27.3 (27C47), macOS 27.3"),
                         ({"xcode": None, "macos": "27.3", "colima": "stopped"},
                          "0 jobs, macOS 27.3, its Colima is stopped (a Docker job starts it first)")):
            with redirect_stdout(io.StringIO()) as out:
                cli.show("mini", dict(r, has=has) if has is not None else r)
            self.assertTrue(out.getvalue().strip().endswith(end), out.getvalue())


    def test_a_followers_line_says_how_busy_its_cpu_is_now(self):
        r = {"chip": "arm64", "power": "AC Power", "battery": None, "load": 3.25, "memory_free": 60, "disk_free_gb": 300,
             "jobs": 0}
        for more, want in (({"cpu_busy": 0.06}, "load 3.25 per thread (CPU 6% busy), 60%"), ({"cpu_busy": None}, "load 3.25 per thread, 60%"),
                           ({}, "load 3.25 per thread, 60%")):
            with redirect_stdout(io.StringIO()) as out:
                cli.show("mini", dict(r, **more))
            self.assertIn(want, out.getvalue())


class Setup(unittest.TestCase):
    def run_setup(self, rows):
        args = mock.Mock(on="mini", check=True)
        config = {"followers": {"mini": conn("mini")}}
        with mock.patch.object(remote, "call", return_value={"tools": rows}), redirect_stdout(io.StringIO()) as out:
            return cli.cmd_setup(args, config), out.getvalue()

    def test_the_last_line_says_what_is_left_and_only_ready_passes(self):
        ready = [["node 22.23.3", "ready", "v22.23.3"], ["docker (colima)", "ready", "starts with a Docker job"],
                 ["java 21.0.13.1", "installed", "openjdk 21.0.13.1\nOpenJDK Runtime Environment"]]
        code, out = self.run_setup(ready)
        self.assertIn("java 21.0.13.1   installed  openjdk 21.0.13.1\n", out)
        self.assertNotIn("Runtime", out)
        self.assertEqual((code, out.splitlines()[-1]), (0, "offload: setup mini ready"))
        code, out = self.run_setup(ready + [["xcode", "needs you", "install Xcode"], ["claude token", "needs you", "x"],
                                            ["on that mac", "needs you", "python3 … setup --here"]])
        self.assertEqual((code, out.splitlines()[-1]), (1, "offload: setup mini needs-you xcode,claude-token"))
        self.assertIn("on that mac      needs you  python3 … setup --here", out)
        # Fleet takes any exit but 0 as a failed setup or update, and only agents need a token.
        code, out = self.run_setup(ready + [["claude token", "optional", "for agents from your Mac"]])
        self.assertEqual((code, out.splitlines()[-1]), (0, "offload: setup mini ready"))
        self.assertIn("claude token     optional   for agents from your Mac", out)
        code, out = self.run_setup(ready + [["java 21.0.13.1", "missing", "download failed"], ["xcode", "needs you", "x"]])
        self.assertEqual((code, out.splitlines()[-1]), (1, "offload: setup mini missing java-21.0.13.1"))


class Token(unittest.TestCase):
    def run_token(self, typed="", tty=True, **kw):
        calls = []
        args = mock.Mock(on="mini", remove=kw.get("remove", False))
        with mock.patch.object(remote, "call", lambda m, c, r, **k: calls.append((m, c, r)) or {"token": "saved"}), \
                mock.patch.object(cli.getpass, "getpass", lambda ask: typed), mock.patch.object(cli.sys, "stdin") as stdin, \
                redirect_stdout(io.StringIO()) as out:
            stdin.isatty.return_value = tty
            try:
                cli.cmd_token(args, {"followers": {"mini": conn("mini")}})
            except ValueError as e:
                return calls, str(e)
        return calls, out.getvalue()

    def test_a_person_types_it_and_it_is_never_shown(self):
        calls, out = self.run_token("sk-ant-\n oat01-abc\n")
        self.assertEqual(calls, [("mini", "setup", {"token": "sk-ant-oat01-abc"})])
        self.assertNotIn("sk-ant", out)
        self.assertTrue(out.endswith("offload: token saved on mini\n"))
        self.assertEqual(self.run_token("x", tty=False)[0], [])
        self.assertEqual(self.run_token(" ")[0], [])
        self.assertEqual(self.run_token(tty=False, remove=True)[0], [("mini", "setup", {"token": None})])


class BatterySetting(unittest.TestCase):
    def load(self, remote):
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "config.json")
            with open(path, "w") as f:
                json.dump({"remote": remote}, f)
            return cli.load_config(path)

    def test_battery_min_defaults_to_25_and_must_be_a_percentage(self):
        self.assertEqual(self.load({})["remote"]["battery_min"], 25)
        self.assertEqual(self.load({"battery_min": 50})["remote"]["battery_min"], 50)
        for bad in (-1, 102, "25", True, None):
            with self.assertRaisesRegex(ValueError, "battery_min"):
                self.load({"battery_min": bad})

    def test_check_shows_the_charge_on_battery(self):
        with redirect_stdout(io.StringIO()) as out:
            cli.show("mini", dict(readings(), power="Battery Power", battery=80))
            cli.show("intel", dict(readings(), battery=None))
        self.assertIn("mini (arm64): Battery Power 80%, load", out.getvalue())
        self.assertIn("intel (arm64): AC Power, load", out.getvalue())


class WhichLeader(unittest.TestCase):
    def test_every_request_names_this_mac_if_fleet_named_it(self):
        names = lambda n: {"names": dict(instructions.NAMES_HERE, leader_full=n)}
        self.assertEqual(cli.leader_name(names("juddson-s-macbook-pro")), "juddson-s-macbook-pro")
        for other in (instructions.NAMES_HERE["leader_full"], "x" * 65, "a/b"):
            self.assertIsNone(cli.leader_name(names(other)), other)
        sent = lambda: json.loads(remote.frame({"job": "1"})[8:])
        with mock.patch.object(remote, "LEADER", "m5"):
            self.assertEqual(sent(), {"job": "1", "leader": "m5"})
        with mock.patch.object(remote, "LEADER", None):
            self.assertEqual(sent(), {"job": "1"})
