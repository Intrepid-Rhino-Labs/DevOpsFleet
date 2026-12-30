"""Runs real, short jobs under a temporary folder. Every process they start is their own."""
import fcntl
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

import worker as w

REL = "projects/app"
OK = {"power": "AC Power", "load": 0.1, "memory_free": 80, "disk_free_gb": 100, "jobs": 0}
LIMITS = {"load": 0.75, "memory_free": 25, "disk_free_gb": 20}

# start runs in a process of its own, as it does over ssh, so the supervisor isn't related to the tests.
START = """
import json, sys
sys.path.insert(0, %r)
import worker as w
req, root, settings = json.load(sys.stdin)
if settings.pop("TUNNEL_READY", None):
    w.tunnel_ready = lambda port, root: True  # stands in for the leader's ssh session holding the port
desktop = settings.pop("FAKE_COLIMA", None)
if desktop is not None:  # a Colima that starts by making a file, beside a Docker Desktop that's running or not
    import os
    def run_colima(program, args, r):
        with open(os.path.join(r, "colima-ran"), "a") as f:
            f.write("%%s %%s\\n" %% (args[0], w.lock_busy(os.path.join(r, "docker.lock"))))
        open(os.path.join(r, "colima-up"), "w").close()
    w.run_colima = run_colima
    w.DOCKER = "/bin/sh"  # whether this Mac has a docker client must not matter
    w.docker_ready = lambda r: os.path.exists(os.path.join(r, "colima-up"))
    w.desktop_running = lambda: desktop
    w.container_ids = lambda r: {}
for name, value in settings.items():
    setattr(w, name, value)
w.readings = lambda root=None: dict(%r, jobs=sum(w.slot_busy(root, n) for n in range(w.SLOTS)))
w.strays = lambda *a: []
print(json.dumps(w.start(req, root)["job"]))
""" % (os.path.dirname(os.path.abspath(w.__file__)), OK)


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


class Jobs(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = os.path.realpath(t.name)
        self.count = 0
        self.started = []
        self.addCleanup(self.stop_all)

    def stop_all(self):
        for job in self.started:
            w.cancel(job, self.root)
        for job in self.started:
            self.wait(job)

    def start(self, script, key="a" * 16, job=None, settings=(), **kw):
        self.count += 1
        job = job or "%012x" % self.count
        req = dict({"job": job, "key": key, "rel": REL, "sub": "", "argv": ["/bin/bash", "-c", script], "manifest": {},
                    "parents": {}, "user": {}, "needs": [], "limits": LIMITS, "timeout": 60, "outputs": [],
                    "node": None, "info": {}}, **kw)
        caller = dict(os.environ, ONLY_ON_THE_M5="leak", SSH_AUTH_SOCK="leak")
        p = subprocess.run([sys.executable, "-c", START], input=json.dumps([req, self.root, dict(settings)]).encode(),
                           stdout=subprocess.PIPE, env=caller, timeout=30)
        self.started.append(job)
        return json.loads(p.stdout)

    def wait(self, job, seconds=30):
        end = time.time() + seconds
        while time.time() < end:
            now = w.status(job, self.root)
            if now["state"] != "running":
                return now
            time.sleep(0.05)
        self.fail("job %s is still running" % job)

    def run_job(self, script, **kw):
        return self.wait(self.start(script, **kw)["job"])

    def path(self, job, name):
        return os.path.join(self.root, "jobs", job, name)

    def log(self, job):
        return w.log_tail(job, 100, self.root)

    def until(self, check, seconds=15):
        end = time.time() + seconds
        while time.time() < end:
            if check():
                return
            time.sleep(0.05)
        self.fail("timed out waiting")

    def pid_from_log(self, job):
        self.until(lambda: self.log(job).strip().isdigit())
        return int(self.log(job))

    def test_exit_codes_including_the_tools_own(self):
        for code in (0, 1, 70, 75, 124, 130):
            r = self.run_job("exit %d" % code)
            self.assertEqual((r["state"], r["exit"]), ("failed" if code else "passed", code))
        r = self.run_job("kill -KILL $$")
        self.assertEqual((r["state"], r["exit"]), ("failed", 137))

    def test_missing_command_fails(self):
        r = self.run_job("", argv=["/no/such/command"])
        self.assertEqual(r["state"], "failed")
        self.assertNotEqual(r["exit"], 0)

    def test_the_same_id_never_runs_twice(self):
        for _ in range(3):
            self.start("echo ran; sleep 0.5", job="f" * 12)
        self.wait("f" * 12)
        self.start("echo ran", job="f" * 12)
        self.assertEqual(self.log("f" * 12), "ran")

    def test_environment_is_clean_and_kill_by_name_is_blocked(self):
        # Only these variables are printed, never the whole environment.
        r = self.run_job('echo "m5=[$ONLY_ON_THE_M5] ssh=[$SSH_AUTH_SOCK] ci=[$CI] docker=[$DOCKER_HOST]"; '
                         'echo "tmp=[$TMPDIR]"; pkill -f x; echo code=$?; killall x; echo code=$?')
        log = self.log(r["job"])
        self.assertIn("m5=[] ssh=[] ci=[1] docker=[unix://%s/no-docker.sock]" % self.root, log)
        self.assertIn("tmp=[%s]" % self.path(r["job"], "tmp"), log)
        self.assertEqual(log.count("code=126"), 2)
        self.assertFalse(os.path.exists(self.path(r["job"], "tmp")))

    def free_port(self):
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def test_a_forwarding_job_waits_for_the_leaders_port_and_gets_its_number(self):
        port = self.free_port()
        r = self.run_job('echo "port=[$OFFLOAD_FORWARD_PORT]"', forward=port, settings={"TUNNEL_READY": True})
        self.assertEqual((r["state"], self.log(r["job"])), ("passed", "port=[%d]" % port))
        r = self.run_job("echo ran", forward=port, settings={"FORWARD_WAIT": 1})
        self.assertEqual((r["state"], r["exit"], self.log(r["job"])), ("failed", 1, ""))
        self.assertIn("never shared", r["note"])
        r = self.run_job('echo "port=[$OFFLOAD_FORWARD_PORT]"')
        self.assertEqual(self.log(r["job"]), "port=[]")

    def test_a_forwarding_job_is_refused_a_bad_busy_or_taken_port(self):
        import socket
        for bad in (22, 70000, "54329", True):
            r = self.start("echo ran", forward=bad)
            self.assertEqual(r["state"], "refused", bad)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        self.addCleanup(s.close)
        r = self.start("echo ran", forward=s.getsockname()[1], settings={"TUNNEL_READY": True})
        self.assertEqual(r["state"], "refused")
        self.assertIn("already listens", r["note"])
        port = self.free_port()
        with open(os.path.join(self.root, "forward-%d.lock" % port), "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            r = self.start("echo ran", forward=port, settings={"TUNNEL_READY": True})
        self.assertEqual(r["state"], "refused")
        self.assertIn("another job", r["note"])

    def test_the_tunnel_counts_only_when_this_users_sshd_holds_the_port(self):
        uid = str(os.getuid())
        for text, ready in (("p1\ncsshd-session\nu%s\n" % uid, True), ("p1\ncsshd\nu%s\n" % uid, True),
                            ("p1\ncpostgres\nu%s\n" % uid, False), ("p1\ncsshd-session\nu0\n", False),
                            ("p1\ncsshd\nu%s\np2\ncnc\nu%s\n" % (uid, uid), False), ("", False)):
            with mock.patch.object(w, "output", lambda *a, **kw: (True, text)):
                self.assertEqual(w.tunnel_ready(54329, self.root), ready, text)
        with mock.patch.object(w, "output", lambda *a, **kw: (False, "")):
            self.assertFalse(w.tunnel_ready(54329, self.root))

    def test_docker_jobs_need_our_colima_and_run_one_at_a_time(self):
        r = self.start("true", needs=["docker"])
        self.assertEqual((r["state"], "Colima and Lima aren't installed" in r["note"]), ("refused", True))
        with open(os.path.join(self.root, "docker.lock"), "a") as f, mock.patch.object(w, "docker_ready", lambda root: True):
            self.assertEqual(w.refusals(OK, ["docker"], LIMITS, self.root), [])
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertEqual(w.refusals(OK, ["docker"], LIMITS, self.root), ["it's already running a Docker job"])

    def test_a_docker_job_starts_a_stopped_colima_while_it_holds_the_lock(self):
        for path in ("tools/colima-1/colima", "tools/lima-1/.offload-tool.json"):
            os.makedirs(os.path.dirname(os.path.join(self.root, path)))
            with open(os.path.join(self.root, path), "w"):
                pass
        ran, desktop = os.path.join(self.root, "colima-ran"), [True]
        with mock.patch.object(w, "docker_ready", lambda root: os.path.exists(os.path.join(root, "colima-up"))), \
                mock.patch.object(w, "desktop_running", lambda: desktop[0]), mock.patch.object(w, "DOCKER", "/bin/sh"):
            self.assertEqual(w.refusals(OK, ["docker"], LIMITS, self.root),
                             ["Docker Desktop is running, and the two shouldn't run together"])
            r = self.start("true", needs=["docker"], settings={"FAKE_COLIMA": True})
            self.assertEqual((r["state"], os.path.exists(ran)), ("refused", False), r)
            self.assertIn("Docker Desktop is running", r["note"])
            desktop[0] = False
            self.assertEqual(w.refusals(OK, ["docker"], LIMITS, self.root), [])  # stopped isn't a reason any more
            self.assertEqual(w.has(["docker"], self.root), {"colima": "stopped"})
            r = self.wait(self.start("true", needs=["docker"], key="c" * 16, settings={"FAKE_COLIMA": False})["job"])
            self.assertEqual(r["state"], "passed", r)
            with open(ran) as f:
                # Started once, with the lock held: nobody else could start or stop it, or begin a Docker job.
                self.assertEqual(f.read(), "start True\n")
            self.assertEqual(w.has(["docker"], self.root), {})
            r = self.wait(self.start("true", needs=["docker"], key="d" * 16, settings={"FAKE_COLIMA": False})["job"])
            self.assertEqual(r["state"], "passed", r)
            with open(ran) as f:
                self.assertEqual(f.read(), "start True\n")  # already up, so it isn't started again

    def test_children_left_behind_are_ended(self):
        r = self.run_job("sleep 60 & echo $!")
        self.assertEqual(r["state"], "passed")
        self.assertFalse(alive(int(self.log(r["job"]))))

    def test_only_the_leader_that_started_a_job_can_cancel_it(self):
        job = self.start("sleep 60", leader="m5")["job"]
        self.until(lambda: w.status(job, self.root).get("leader") == "m5")
        with self.assertRaisesRegex(w.Refused, "m5's"):
            w.cancel(job, self.root, "intel")
        self.assertEqual(w.status(job, self.root)["state"], "running")
        w.cancel(job, self.root, "m5")
        self.assertEqual(self.wait(job)["state"], "cancelled")

    def test_cancel_stops_the_whole_group_even_if_it_ignores_term_and_nothing_else(self):
        other = self.start("sleep 60 & echo $!; wait", key="b" * 16)["job"]
        unrelated = subprocess.Popen(["/bin/sleep", "60"])
        self.addCleanup(unrelated.wait)
        self.addCleanup(unrelated.kill)
        job = self.start("trap '' TERM; (trap '' TERM; while :; do sleep 0.2; done) & echo $!; "
                         "while :; do sleep 0.2; done", settings={"GRACE": 1})["job"]
        child, others_child = self.pid_from_log(job), self.pid_from_log(other)
        self.assertEqual(w.cancel(job, self.root)["state"], "running")
        r = self.wait(job)
        self.assertEqual((r["state"], r["exit"]), ("cancelled", 130))
        self.assertFalse(alive(child))
        self.assertTrue(alive(others_child))
        self.assertIsNone(unrelated.poll())
        self.assertEqual(w.status(other, self.root)["state"], "running")

    def test_timeout_and_log_limit(self):
        r = self.run_job("sleep 60", timeout=1)
        self.assertEqual((r["state"], r["exit"]), ("timed-out", 124))
        r = self.run_job("while :; do echo xxxxxxxxxxxxxxxxxxxxxx; sleep 0.01; done", settings={"MAX_LOG": 100})
        self.assertEqual(r["state"], "failed")
        self.assertIn("log reached", r["note"])

    def test_if_the_supervisor_dies_the_job_ends_unknown_and_frees_its_locks(self):
        job = self.start("sleep 60 & echo $!; wait")["job"]
        child = self.pid_from_log(job)
        with open(self.path(job, "pids.json")) as f:
            os.kill(json.load(f)["supervisor"], signal.SIGKILL)  # this test's own process
        self.until(lambda: not alive(child))
        r = self.wait(job)
        self.assertEqual((r["state"], r["exit"]), ("unknown", 70))
        self.assertEqual(self.run_job("true")["state"], "passed")

    def test_if_the_holder_dies_the_job_ends_unknown(self):
        job = self.start("sleep 60 & echo $!; wait")["job"]
        child = self.pid_from_log(job)
        with open(self.path(job, "pids.json")) as f:
            os.kill(json.load(f)["holder"], signal.SIGKILL)  # this test's own process
        self.assertEqual(self.wait(job)["state"], "unknown")
        self.until(lambda: not alive(child))

    def test_a_damaged_result_is_never_a_pass(self):
        r = self.run_job("true")
        with open(self.path(r["job"], "result.json"), "w") as f:
            f.write('{"state": "pas')
        self.until(lambda: w.status(r["job"], self.root)["state"] == "unknown")

    def test_busy_workspace_and_third_job_are_refused(self):
        self.assertEqual(self.start("sleep 60")["state"], "running")
        r = self.start("true")
        self.assertEqual((r["state"], r["exit"]), ("refused", 75))
        self.assertIn("in use", r["note"])
        self.assertEqual(self.start("sleep 60", key="b" * 16)["state"], "running")
        self.assertIn("already running 2", self.start("true", key="c" * 16)["note"])

    def test_a_copy_that_does_not_match_is_refused(self):
        e = {"type": "file", "mode": 0o644, "size": 1, "sha256": "0" * 64}
        self.assertIn("don't match", self.start("true", manifest={"a": e})["note"])
        self.assertIn("don't match", self.start("true", user={"no-such-offload-test-file.md": "0" * 64})["note"])

    def test_bad_requests_are_refused(self):
        for bad in ({"sub": "../x"}, {"sub": "missing"}, {"argv": []}, {"timeout": 99999}, {"outputs": ["../*"]},
                    {"outputs": ["/etc/*"]}, {"node": "1.2.3"}, {"needs": ["docker"]}):
            self.assertEqual(self.start("true", **bad)["state"], "refused", bad)

    def test_outputs_are_saved_fetched_and_never_follow_links(self):
        job = self.run_job("mkdir -p out/sub; echo 1 > out/a; echo 2 > out/sub/b; echo no > other; "
                           "ln -s /etc/hosts out/link; ln -s /etc linked",
                           outputs=["out", "linked/hosts", "none*"])
        self.assertEqual((job["state"], job["outputs"]), ("passed", ["out/a", "out/sub/b"]))
        self.assertIn("linked/hosts, none*", job["note"])
        self.run_job("echo changed > out/a")  # a later job can't change saved outputs
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, write_through=True)
        w.fetch(job["job"], out, self.root)
        raw.seek(0)
        self.assertEqual(json.loads(raw.readline())["job"]["state"], "passed")
        with tarfile.open(fileobj=raw, mode="r|") as tar:
            files = {m.name: tar.extractfile(m).read() for m in tar}
        self.assertEqual(files, {"log.txt": b"", "outputs/out/a": b"1\n", "outputs/out/sub/b": b"2\n"})

    def test_too_much_output_is_not_saved(self):
        r = self.run_job("echo 123456789 > big", outputs=["big"], settings={"MAX_OUTPUTS": 5})
        self.assertEqual((r["outputs"], "over" in r["note"]), ([], True))

    def test_follow_ends_with_the_result(self):
        job = self.start("sleep 1; exit 3")["job"]
        out = io.StringIO()
        w.follow(job, out, self.root)
        lines = [json.loads(x)["job"]["state"] for x in out.getvalue().splitlines()]
        self.assertEqual((lines[0], lines[-1]), ("running", "failed"))

    def test_unknown_jobs_and_bad_ids(self):
        self.assertEqual(w.status("0" * 12, self.root)["state"], "missing")
        self.assertEqual(w.cancel("0" * 12, self.root)["state"], "missing")
        self.assertEqual(os.listdir(self.root), [])
        for job in ("", "../x", "g" * 12, "0" * 11, None):
            with self.assertRaises(w.Refused):
                w.status(job, self.root)


class Accept(unittest.TestCase):
    def test_each_limit_refuses_by_itself(self):
        why = lambda needs=(), **kw: w.refusals(dict(OK, **kw), needs, LIMITS, "/nonexistent")
        self.assertEqual(why(), [])
        self.assertEqual(why(load=0.75, memory_free=25, disk_free_gb=20, jobs=1), [])
        for bad in ({"power": "Battery Power"}, {"power": None}, {"load": 0.76}, {"memory_free": 24},
                    {"memory_free": None}, {"disk_free_gb": 19}, {"jobs": 2}):
            self.assertEqual(len(why(**bad)), 1, bad)
        for need in ("docker", "go-9.9.9", "python", "made-up", "../x"):
            self.assertEqual(len(why([need])), 1, need)

    def test_a_load_thats_over_doesnt_refuse_while_the_cpu_is_idle(self):
        why = lambda **kw: w.refusals(dict(OK, **kw), (), LIMITS, "/nonexistent")
        self.assertEqual(why(load=16.7, cpu_busy=0.06), [])  # what's left of a simulator that has shut down
        self.assertEqual(why(load=3.25, cpu_busy=0.92), ["its load is 3.25 per thread, and its CPU is 92% busy"])
        self.assertEqual(why(load=0.76, cpu_busy=0.75), [])  # each is a limit of its own, not included
        self.assertEqual(len(why(load=0.76, cpu_busy=0.76)), 1)
        self.assertEqual(why(load=0.1, cpu_busy=1.0), [])  # a busy moment alone never refused, and doesn't now
        self.assertEqual(why(load=3.25, cpu_busy=None), ["its load is 3.25 per thread"])  # it couldn't be read
        self.assertEqual(why(load=3.25), ["its load is 3.25 per thread"])
        self.assertEqual(len(why(load=16.7, cpu_busy=0.06, memory_free=24)), 1)  # nothing else is let through

    def test_the_cpu_reading_is_a_share_and_none_when_it_cant_be_read(self):
        busy = w.cpu_busy(0.2)
        self.assertTrue(0 <= busy <= 1, busy)
        with mock.patch.object(w.time, "sleep"):
            for ticks, want in (([[10, 10, 80, 0], [40, 20, 120, 0]], 0.5), ([[1, 1, 1, 0], [1, 1, 1, 0]], None),
                                ([None, [1, 1, 1, 0]], None), ([[1, 1, 1, 0], None], None),
                                ([[2**32 - 10, 0, 2**32 - 30, 0], [10, 0, 30, 0]], 0.25)):  # the counters wrapped
                with mock.patch.object(w, "cpu_ticks", side_effect=ticks):
                    self.assertEqual(w.cpu_busy(), want, ticks)
        with mock.patch.object(w.LIBC, "host_processor_info", return_value=5):
            self.assertIsNone(w.cpu_ticks())

    def test_real_readings_work_here(self):
        with tempfile.TemporaryDirectory() as root:
            now = w.readings(root)
        self.assertIn(now["power"], ("AC Power", "Battery Power"))
        self.assertTrue(0 < now["memory_free"] <= 100)
        self.assertEqual(now["jobs"], 0)


class CleanUp(unittest.TestCase):
    def test_only_old_unlocked_folders_with_our_files_are_removed(self):
        with tempfile.TemporaryDirectory() as root:
            def make(kind, name, files, old=True):
                d = os.path.join(root, kind, name)
                os.makedirs(d)
                for n in files:
                    with open(os.path.join(d, n), "w"):
                        pass
                    if old:
                        os.utime(os.path.join(d, n), (1, 1))
                return d

            gone = [make("jobs", "1" * 12, ["alive"]), make("work", "1" * 16, ["lock", w.MARKER])]
            kept = [make("jobs", "2" * 12, ["alive"], old=False), make("work", "2" * 16, ["lock", w.MARKER], old=False),
                    make("jobs", "notes", ["alive"]), make("jobs", "3" * 12, ["other"]),
                    make("work", "3" * 16, ["lock"]), make("work", "4" * 16, ["lock", w.MARKER]),
                    make("outside", "x", ["alive", "lock", w.MARKER])]
            os.symlink(kept[-1], os.path.join(root, "jobs", "5" * 12))
            os.symlink(kept[-1], os.path.join(root, "work", "5" * 16))
            with open(os.path.join(root, "work", "4" * 16, "lock")) as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                w.clean_up(root)
            self.assertEqual([os.path.exists(d) for d in gone], [False, False])
            self.assertEqual([d for d in kept if not os.path.exists(d)], [])
            self.assertEqual(len(os.listdir(kept[-1])), 3)

    def test_making_room_removes_the_least_recently_used_first(self):
        with tempfile.TemporaryDirectory() as root:
            now, sizes = time.time(), {}

            def make(name, days_ago, gb, files=("lock", w.MARKER)):
                d = os.path.join(root, "work", name)
                os.makedirs(d)
                for n in files:
                    with open(os.path.join(d, n), "w"):
                        pass
                t = now - days_ago * 86400
                os.utime(os.path.join(d, "lock") if "lock" in files else d, (t, t))
                sizes[d] = gb
                return d

            oldest, older, old = make("1" * 16, 9, 4), make("2" * 16, 5, 4), make("3" * 16, 3, 4)
            recent = make("4" * 16, 0.5, 30)
            held = make("5" * 16, 10, 30)
            stranger = make("6" * 16, 20, 30, files=("lock",))

            def free():
                return 10 + sum(gb for d, gb in sizes.items() if not os.path.exists(d))

            with open(os.path.join(held, "lock")) as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                w.make_room(root, 20, free)
            # 10 free, wanting 20 + 5: the oldest two go (18), the held one is skipped, and the third makes 22,
            # still short, but the one used half a day ago stays, as does a folder that isn't a workspace.
            self.assertEqual([os.path.exists(d) for d in (oldest, older, old, recent, held, stranger)],
                             [False, False, False, True, True, True])

    def test_making_room_does_nothing_with_room_to_spare_or_no_limit(self):
        with tempfile.TemporaryDirectory() as root:
            d = os.path.join(root, "work", "1" * 16)
            os.makedirs(d)
            for n in ("lock", w.MARKER):
                with open(os.path.join(d, n), "w"):
                    pass
                os.utime(os.path.join(d, n), (1, 1))
            for need in (20, None, "20", True):
                w.make_room(root, need, lambda: 20)
            self.assertTrue(os.path.exists(d))
            w.make_room(root, 21, lambda: 20)
            self.assertFalse(os.path.exists(d))

    def test_clean_workspace_keeps_the_lock_and_does_not_follow_links(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            root = os.path.realpath(root)
            with open(os.path.join(outside, "x"), "w"):
                pass
            work, src, lock = w.open_workspace("a" * 16, REL, root)
            with lock:
                os.symlink(outside, os.path.join(src, "link"))
                os.symlink(outside, os.path.join(work, "link"))
                w.clean_workspace(work)
            self.assertEqual(sorted(os.listdir(work)), sorted(["lock", w.MARKER]))
            self.assertEqual(os.listdir(outside), ["x"])

    def test_a_workspace_removed_while_opening_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            root = os.path.realpath(root)
            real = fcntl.flock

            def flock(f, how):
                real(f, how)
                os.unlink(f.name)

            with mock.patch.object(w.fcntl, "flock", flock), self.assertRaisesRegex(w.Refused, "cleaned up"):
                w.open_workspace("a" * 16, REL, root)


if __name__ == "__main__":
    unittest.main()


class Battery(unittest.TestCase):
    LIMITS = {"load": 0.75, "memory_free": 25, "disk_free_gb": 20}

    def why(self, power, battery, **limits):
        now = dict(OK, power=power, battery=battery)
        return w.refusals(now, [], dict(self.LIMITS, **limits))

    def test_on_battery_a_job_runs_only_at_or_above_the_set_charge(self):
        self.assertEqual(self.why("Battery Power", 25), [])  # 25% from a leader that doesn't say
        self.assertEqual(self.why("Battery Power", 24), ["it's on battery at 24%, below 25%"])
        self.assertEqual(self.why("Battery Power", 60, battery_min=80), ["it's on battery at 60%, below 80%"])
        self.assertEqual(self.why("Battery Power", 1, battery_min=0), [])
        self.assertEqual(self.why("Battery Power", 100, battery_min=101), ["it's on battery at 100%, below 101%"])
        self.assertEqual(self.why("Battery Power", None), ["it's on battery, and its charge can't be read"])
        self.assertEqual(self.why("AC Power", 3), [])
        self.assertEqual(self.why(None, 90), ["its power source can't be read"])

    def test_the_charge_is_read_from_pmset(self):
        batt = ("Now drawing from 'Battery Power'\n -InternalBattery-0 (id=16384099)\t87%; discharging; "
                "20:00 remaining present: true\n")
        with mock.patch.object(w, "output", lambda argv, root, *a, **k: (True, batt)):
            now = w.readings(tempfile.mkdtemp())
        self.assertEqual((now["power"], now["battery"]), ("Battery Power", 87))
        with mock.patch.object(w, "output", lambda argv, root, *a, **k: (True, "Now drawing from 'AC Power'\n")):
            now = w.readings(tempfile.mkdtemp())
        self.assertEqual((now["power"], now["battery"]), ("AC Power", None))
