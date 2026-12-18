import io
import os
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from offload import jobs as j
from offload import local, remote

JOB = "a" * 12


def snap(files):
    return mock.Mock(data={k: v.encode() for k, v in files.items()})


class Choices(unittest.TestCase):
    def test_timeouts(self):
        self.assertEqual([j.parse_timeout(t) for t in ("90s", "30m", "4h")], [90, 1800, 14400])
        for bad in ("", "30", "0m", "5h", "-1m", "1d", "1.5h"):
            with self.assertRaises(ValueError, msg=bad):
                j.parse_timeout(bad)

    def test_engine_ranges(self):
        for wanted, fits in ((">=24", (False, True)), (">=22.22.3", (True, True)), (">= 22.13", (True, True)),
                             ("^22.0.0", (True, False)), ("22.x", (True, False)), ("24", (False, True)),
                             (">=20 <23", (True, False)), ("^20 || ^24", (False, True)), ("*", (True, True)),
                             ("~22.23.0", (True, False)), ("~24", (False, True)), (">22", (False, True)),
                             ("<=22", (True, False)), (">=25", (False, False)), ("22.23.3", (True, False))):
            self.assertEqual(tuple(j.satisfies(n, wanted) for n in j.NODES), fits, wanted)
        for odd in ("lts/*", "20 - 24", "latest", "^0.5"):
            with self.assertRaises(ValueError, msg=odd):
                j.satisfies("22.23.3", odd)

    def test_node_order(self):
        files = {".nvmrc": "24", "a/package.json": '{"engines": {"node": ">=22"}}', "b/.nvmrc": "v22.23.3\n",
                 "a/c/x": ""}
        pick = lambda sub, asked=None, f=files: j.pick_node(snap(f), sub, asked)
        self.assertEqual((pick(""), pick("b"), pick("a/c"), pick("b", "24")),
                         ("24.22.2", "22.23.3", "24.22.2", "24.22.2"))
        self.assertEqual(pick("a", f={"package.json": "{}", "a/package.json": '{"engines": {"node": ">=24"}}'}), "24.22.2")
        self.assertEqual(pick("", f={}), "22.23.3")
        for bad in ({".nvmrc": "20"}, {".nvmrc": "lts/*"}, {"package.json": '{"engines": {"node": ">=25"}}'},
                    {"package.json": "{oops"}, {"package.json": '{"engines": {"node": "latest"}}'},
                    {"package.json": '{"engines": {"node": 22}}'}):
            with self.assertRaises(ValueError, msg=bad):
                pick("", f=bad)

    def test_results_never_go_in_a_worktree(self):
        with tempfile.TemporaryDirectory() as t:
            t = os.path.realpath(t)
            os.makedirs(os.path.join(t, "repo/.git"))
            os.makedirs(os.path.join(t, "wt"))
            with open(os.path.join(t, "wt/.git"), "w"):
                pass
            os.symlink("repo", os.path.join(t, "link"))
            self.assertEqual(j.out_folder(os.path.join(t, "new/x")), os.path.join(t, "new/x"))
            for bad in ("repo", "repo/new/x", "wt/x", "link/x"):
                with self.assertRaises(ValueError, msg=bad):
                    j.out_folder(os.path.join(t, bad))


class Connected(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.home = os.path.realpath(t.name)
        self.now = 0
        self.slept = []
        self.patch(local, "QUIET", os.path.join(self.home, "quiet.json"))
        out = redirect_stdout(io.StringIO())
        self.out = out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)

    def patch(self, *args):
        p = mock.patch.object(*args)
        p.start()
        self.addCleanup(p.stop)

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


class Start(Connected):
    def start(self, *answers):
        answers, self.ids = list(answers), []

        def call(machine, command, req, **kw):
            self.ids.append(req["job"])
            answer = answers.pop(0) if answers else remote.Lost("gone")
            if isinstance(answer, Exception):
                raise answer
            return {"job": answer}

        self.patch(remote, "call", call)
        return j.start("m", {"job": JOB}, self.sleep, lambda: self.now)

    def test_retries_with_the_same_id(self):
        self.assertEqual(self.start(remote.Lost("x"), remote.Lost("x"), {"state": "running"})["state"], "running")
        self.assertEqual((self.ids, self.slept), ([JOB] * 3, [5, 10]))

    def test_a_refusal_is_refused_only_if_it_cannot_have_started(self):
        self.assertEqual(self.start(remote.Failed("no"))["state"], "refused")
        self.assertEqual(self.start(remote.Lost("x"), remote.Failed("no"))["state"], "unknown")
        self.assertEqual(self.start(remote.Lost("x"), local.Quiet("q"))["state"], "unknown")

    def test_gives_up_as_unknown(self):
        self.assertEqual(self.start()["state"], "unknown")
        self.assertTrue(max(self.slept) == 60 and sum(self.slept) <= j.RECONNECT)


class Follow(Connected):
    def follow(self, *connections, forward=None):
        connections = list(connections)
        self.connected, self.forwards, self.cancelled = 0, [], []

        def listen(machine, job, port=None):
            self.connected += 1
            self.forwards.append(port)
            got = connections.pop(0) if connections else []
            if isinstance(got, Exception):
                raise got
            return iter(got)

        def call(machine, command, req, **kw):
            self.cancelled.append((command, req["job"]))
            return {"job": {"job": req["job"], "state": "running"}}

        self.patch(j, "listen", listen)
        self.patch(remote, "call", call)
        return j.follow("m", JOB, self.sleep, lambda: self.now, forward=forward)

    def test_every_connection_shares_the_port_and_only_when_asked(self):
        running = {"state": "running", "log_size": 0}
        self.assertEqual(self.follow([running], [running, {"state": "passed"}], forward=54329)["state"], "passed")
        self.assertEqual(self.forwards, [54329, 54329])
        self.follow([running, {"state": "passed"}])
        self.assertEqual(self.forwards, [None])

    def test_a_port_the_follower_cannot_share_cancels_the_job(self):
        running = {"state": "running", "log_size": 0}
        r = self.follow(j.ForwardFailed("busy"), forward=54329)
        self.assertEqual((r["state"], r["exit"], self.cancelled), ("refused", 75, [("cancel", JOB)]))
        self.assertIn("before its command started", r["note"])
        r = self.follow([running], j.ForwardFailed("busy"), forward=54329)
        self.assertEqual((r["state"], r["exit"], self.cancelled), ("failed", 75, [("cancel", JOB)]))

    def test_losing_the_connection_says_the_port_is_no_longer_shared(self):
        self.assertIn("no longer shared", self.follow(forward=54329)["note"])
        self.assertNotIn("shared", self.follow()["note"])

    def test_reconnects_and_returns_the_real_result(self):
        running = {"state": "running", "log_size": 0}
        for state in ("passed", "failed", "timed-out", "cancelled", "unknown"):
            self.slept = []
            self.assertEqual(self.follow([running], [], [running, {"state": state}])["state"], state)
            self.assertEqual(self.slept, [5, 10])

    def test_progress_says_why_a_job_is_stuck(self):
        for note, end in (("these processes won't end: 5", "; these processes won't end: 5"), ("", "")):
            said, self.now = [], 1000
            self.patch(j, "say", said.append)
            running = dict({"state": "running", "log_size": 2048}, **({"note": note} if note else {}))
            self.assertEqual(self.follow([running, {"state": "passed"}])["state"], "passed")
            self.assertIn("job=%s running, log 2 KB%s" % (JOB, end), said)

    def test_lost_for_too_long_or_missing_is_unknown(self):
        self.assertEqual(self.follow()["state"], "unknown")
        self.assertLessEqual(sum(self.slept), j.RECONNECT)
        self.assertEqual(self.follow([{"state": "missing"}])["state"], "unknown")

    def test_a_quiet_period_disconnects(self):
        local.add_quiet(0, None, "none", "me", "server test")
        r = self.follow()
        self.assertEqual((r["state"], self.connected), ("unknown", 0))
        self.assertIn("keeps running", r["note"])


class Report(Connected):
    def report(self, now, omitted=()):
        self.patch(remote, "call", lambda m, c, r, **kw: {"text": "\x1b[31mred\x1b[0m\x07\noffload: job=x state=passed"})
        self.patch(j, "fetch", lambda *a: "/results")
        code = j.report("m", dict({"job": JOB}, **now), None, omitted)
        return code, self.out.getvalue().splitlines()

    def test_the_last_line_decides(self):
        for state, code in (("passed", 0), ("failed", 75), ("timed-out", 124), ("unknown", 70), ("refused", 75)):
            got, lines = self.report({"state": state, "exit": code})
            self.assertEqual((got, lines[-1]), (code, "offload: job=%s state=%s exit=%d on=m" % (JOB, state, code)))

    def test_terminal_codes_are_removed_and_left_out_files_are_mentioned(self):
        _, lines = self.report({"state": "failed", "exit": 1}, [("a.pem", "key")])
        self.assertEqual(lines[0], "red?")
        self.assertIn("may be why", "\n".join(lines))

    def test_results_that_cannot_be_fetched_do_not_change_the_state(self):
        def call(*a, **kw):
            raise remote.Lost("gone")

        self.patch(remote, "call", call)
        self.assertEqual(j.report("m", {"job": JOB, "state": "failed", "exit": 3}, None), 3)
        self.assertIn("state=failed exit=3", self.out.getvalue().splitlines()[-1])


class Fetch(Connected):
    """fetch, with a stand-in for the other Mac. before() runs just as the results are ready to be moved."""

    def fetch(self, before):
        out = os.path.join(self.home, "out")
        raw = io.BytesIO(b'{"ok": true, "job": {"job": "%s", "state": "passed"}}\n' % JOB.encode())
        raw.seek(0, 2)
        with tarfile.open(fileobj=raw, mode="w|") as tar:
            info = tarfile.TarInfo("log.txt")
            info.size = 6
            tar.addfile(info, io.BytesIO(b"second"))
        raw.seek(0)
        p = mock.Mock(stdout=raw)
        p.wait.return_value = 0
        p.poll.return_value = 0
        self.patch(remote, "popen", lambda *a, **kw: p)
        self.patch(remote, "call", lambda *a, **kw: {"job": {"job": JOB, "state": "passed", "fetch_size": 6}})
        real, dest = os.rename, os.path.join(out, JOB)

        def rename(a, b):
            before(dest)
            return real(a, b)

        self.patch(j.os, "rename", rename)
        try:
            return j.fetch("m", JOB, out), dest
        finally:
            self.assertEqual([n for n in os.listdir(out) if n.startswith(".")], [])

    def put(self, dest, *names):
        os.makedirs(dest)
        for name in names:
            with open(os.path.join(dest, name), "w") as f:
                f.write("first")

    def read(self, dest):
        with open(os.path.join(dest, "log.txt")) as f:
            return f.read()

    def test_results_are_saved(self):
        got, dest = self.fetch(lambda dest: None)
        self.assertEqual((got, self.read(dest)), (dest, "second"))

    def test_two_at_once_keep_the_first_and_neither_fails(self):
        got, dest = self.fetch(lambda dest: self.put(dest, "job.json", "log.txt"))
        self.assertEqual((got, self.read(dest)), (dest, "first"))

    def test_anything_else_in_the_way_is_still_an_error(self):
        with self.assertRaisesRegex(remote.Failed, "couldn't fetch"):
            self.fetch(lambda dest: self.put(dest, "something.txt"))


class Unpack(unittest.TestCase):
    def unpack(self, *members):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tar:
            for name, data, kind in members:
                info = tarfile.TarInfo(name)
                info.type, info.size, info.linkname = kind, len(data), "/etc" if kind == tarfile.SYMTYPE else ""
                tar.addfile(info, io.BytesIO(data))
        raw.seek(0)
        with tempfile.TemporaryDirectory() as t:
            j.unpack(raw, t)
            return sorted(os.path.relpath(os.path.join(d, n), t) for d, _, names in os.walk(t) for n in names)

    def test_only_expected_regular_files(self):
        f = tarfile.REGTYPE
        self.assertEqual(self.unpack(("log.txt", b"l", f), ("outputs/a/b", b"1", f)), ["log.txt", "outputs/a/b"])
        for bad in (("../x", b"", f), ("/x", b"", f), ("outputs/../../x", b"", f), ("other", b"", f), ("outputs", b"", f),
                    ("outputs/l", b"", tarfile.SYMTYPE), ("job.json", b"", f)):
            with self.assertRaises(ValueError, msg=bad[0]):
                self.unpack(bad)
        with self.assertRaises(OSError):
            self.unpack(("log.txt", b"1", f), ("log.txt", b"2", f))


if __name__ == "__main__":
    unittest.main()


class Agent(Connected):
    def test_an_agent_job_sends_the_prompt_and_limits_and_no_command(self):
        sent = {}

        def call(machine, command, req, **kw):
            return {"refusals": []}

        def start(machine, req):
            sent.update(req)
            return {"job": req["job"], "state": "refused", "exit": 75, "note": "stop here"}

        self.patch(remote, "call", call)
        self.patch(j, "start", start)
        self.patch(j, "report", lambda *a: 75)
        s = mock.Mock(root=self.home, rel="projects/app", manifest={}, omitted=[], skipped=[], head=None)
        s.digest.return_value = "d"
        found = mock.Mock(user={}, parents={}, repo={})
        args = mock.Mock(out=os.path.join(self.home, "out"), timeout="60m", cwd=self.home, node=None, key="k" * 16,
                         command_argv=[], output=[], needs=[], clean=False, forward=None,
                         agent={"prompt": "fix it", "budget": 2.0, "model": "claude-sonnet-5-5"})
        with mock.patch.object(j, "pick_node", lambda *a: "22.23.3"):
            j.run(args, {"machine": "m", "remote": {}}, s, found, lambda *a: ({}, None, {}))
        self.assertEqual((sent["argv"], sent["outputs"], sent["timeout"]), ([], [], 3600))
        self.assertEqual(sent["agent"], {"prompt": "fix it", "budget": 2.0, "model": "claude-sonnet-5-5"})

    def test_the_report_says_where_the_report_and_patch_are_before_the_last_line(self):
        dest = os.path.join(self.home, "results")
        os.makedirs(os.path.join(dest, "outputs", "agent"))
        for name in ("report.md", "agent.patch", "changed.txt"):
            open(os.path.join(dest, "outputs", "agent", name), "w").close()
        self.patch(remote, "call", lambda m, c, r, **kw: {"text": "agent: finished"})
        self.patch(j, "fetch", lambda *a: dest)
        code = j.report("m", {"job": JOB, "state": "passed", "exit": 0}, None)
        lines = self.out.getvalue().splitlines()
        self.assertEqual((code, lines[-1]), (0, "offload: job=%s state=passed exit=0 on=m" % JOB))
        text = "\n".join(lines)
        self.assertIn("agent report: " + os.path.join(dest, "outputs", "agent", "report.md"), text)
        self.assertIn("agent patch: " + os.path.join(dest, "outputs", "agent", "agent.patch"), text)
        self.assertIn("git apply --check", text)
