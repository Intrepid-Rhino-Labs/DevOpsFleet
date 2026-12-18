"""Forces the awkward moments in a job's life: each test pauses one process at one exact point, using files in the
job's temporary folder, so nothing depends on lucky timing. Pauses end by themselves, so a failure can't hang."""
import errno
import fcntl
import json
import os
import signal
import subprocess
import sys
import time
import unittest
from unittest import mock

import worker as w
from tests import test_jobs as j

# Runs before start, in its process, and so in everything it forks.
PATCHES = """
import os, signal, time, subprocess as sp
root_dir = os.path.realpath(root)
def there(name): return os.path.exists(os.path.join(root_dir, name))
def mark(name, text=""):
    with open(os.path.join(root_dir, name), "a") as f: f.write(text)
def pause(name, most=20):
    mark(name + ".reached")
    for _ in range(int(most * 100)):
        if there(name + ".go"): return
        time.sleep(0.01)
def pause_write(start, name):
    real = os.write
    def write(fd, data):
        if data.startswith(start): pause(name)
        return real(fd, data)
    os.write = write
def pause_exec(match, name, most=20):
    # In the forked child, just before exec: how today's Popen starts programs, and plain fork and exec.
    execve, init = os.execve, sp.Popen.__init__
    def new_execve(path, argv, env):
        if match in path: pause(name, most)
        return execve(path, argv, env)
    def new_init(self, argv, *a, **k):
        if match in argv[0]:
            before = k.get("preexec_fn")
            k["preexec_fn"] = lambda: (pause(name, most), before and before())
        init(self, argv, *a, **k)
    os.execve, sp.Popen.__init__ = new_execve, new_init
"""


class Lifecycle(unittest.TestCase):
    setUp, stop_all, wait, path, log, until = (
        j.Jobs.setUp, j.Jobs.stop_all, j.Jobs.wait, j.Jobs.path, j.Jobs.log, j.Jobs.until)
    pid_from_log = j.Jobs.pid_from_log

    def start(self, script, patch="", settings=(), **kw):
        self.count += 1
        job = "%012x" % self.count
        req = dict({"job": job, "key": "a" * 16, "rel": j.REL, "sub": "", "argv": ["/bin/bash", "-c", script],
                    "manifest": {}, "parents": {}, "user": {}, "needs": [], "limits": j.LIMITS, "timeout": 60,
                    "outputs": [], "node": None, "info": {}}, **kw)
        before, last = j.START.rsplit("print(", 1)
        code = before + PATCHES + patch + "\nprint(" + last
        self.started.append(job)
        p = subprocess.run([sys.executable, "-c", code], stdout=subprocess.PIPE, timeout=40,
                           input=json.dumps([req, self.root, dict(settings)]).encode())
        self.assertEqual(p.returncode, 0)
        return job

    def reached(self, name):
        self.until(lambda: os.path.exists(os.path.join(self.root, name + ".reached")))

    def go(self, name):
        open(os.path.join(self.root, name + ".go"), "a").close()

    def supervisor(self, job):
        """This test's own supervisor, checked again just before it's signalled."""
        self.until(lambda: os.path.exists(self.path(job, "pids.json")))
        with open(self.path(job, "pids.json")) as f:
            pid = json.load(f)["supervisor"]
        out = subprocess.run(["/bin/ps", "-o", "command=", "-p", str(pid)], stdout=subprocess.PIPE).stdout.decode()
        self.assertIn("root_dir = os.path.realpath(root)", out)
        return pid

    def busy(self, job):
        return w.lock_busy(self.path(job, "alive")) and w.slot_busy(self.root, 0)

    # ---- before the command starts ----

    def stopped_while_paused(self, patch, name, state, **kw):
        job = self.start("echo started", patch, **kw)
        self.reached(name)
        if state == "cancelled":
            w.cancel(job, self.root)
        r = self.wait(job, 8)  # while it's still paused
        self.go(name)
        self.until(lambda: not self.busy(job))
        time.sleep(0.3)  # a command that was going to start would have by now
        self.assertEqual((r["state"], self.log(job)), (state, ""))
        return r

    def test_cancel_and_the_limit_work_before_ready(self):
        self.stopped_while_paused('pause_write(b"ready", "a")', "a", "cancelled")
        self.stopped_while_paused('pause_write(b"ready", "b")', "b", "timed-out", timeout=1)

    def test_cancel_works_before_the_holder_has_its_own_group(self):
        patch = """
calls, real_setsid = [], os.setsid
def setsid():
    calls.append(1)
    if len(calls) == 2: pause("s")  # the first is the supervisor's
    real_setsid()
os.setsid = setsid
"""
        self.stopped_while_paused(patch, "s", "cancelled")

    def test_a_holder_that_is_never_ready_ends_the_job(self):
        r = self.stopped_while_paused('pause_write(b"ready", "r")', "r", "unknown", settings={"READY": 1})
        self.assertEqual(r["exit"], 70)
        self.assertIn("never started", r["note"])

    def test_cancel_after_ready_is_sent_but_not_read(self):
        job = self.start("echo started; sleep 5", """
real_read = os.read
def read(fd, n):
    if n == 4096 and not there("u.reached"): pause("u")
    return real_read(fd, n)
os.read = read
""")
        self.reached("u")
        time.sleep(0.5)  # time for a holder that doesn't wait for "go" to start the command
        w.cancel(job, self.root)
        self.go("u")
        self.assertEqual((self.wait(job)["state"], self.log(job)), ("cancelled", ""))

    # ---- starting programs ----

    def test_cancel_and_the_limit_work_if_caffeinate_never_launches(self):
        job = self.start("sleep 30", 'pause_exec("caffeinate", "c")')
        self.reached("c")
        w.cancel(job, self.root)
        self.assertEqual(self.wait(job, 8)["state"], "cancelled")
        self.go("c")
        job = self.start("sleep 30", 'pause_exec("caffeinate", "d")', key="b" * 16, timeout=1)
        self.reached("d")
        self.assertEqual(self.wait(job, 8)["state"], "timed-out")
        self.go("d")

    def test_a_command_stuck_launching_ends_if_the_supervisor_dies(self):
        job = self.start("echo started", 'pause_exec("taskpolicy", "t")')
        self.reached("t")
        os.kill(self.supervisor(job), signal.SIGKILL)
        try:
            self.until(lambda: not w.lock_busy(self.path(job, "alive")), 8)
        finally:
            self.go("t")
        time.sleep(0.5)
        self.assertEqual((w.status(job, self.root)["state"], self.log(job)), ("unknown", ""))

    def test_helpers_have_a_limit_that_covers_launching_and_get_no_locks(self):
        code = """
import fcntl, json, sys
sys.path.insert(0, %r)
import worker as w
root = sys.argv[1]
""" % os.path.dirname(os.path.abspath(w.__file__)) + PATCHES + """
real_pause = pause
def pause(name, most=20):
    mark("fds", json.dumps(sorted(os.fstat(int(n)).st_ino for n in os.listdir("/dev/fd")
                                  if os.path.exists("/dev/fd/" + n))))
    real_pause(name, most)
pause_exec("echo", "e", 6)
lock = open(root + "/lock", "a")
fcntl.flock(lock, fcntl.LOCK_EX)
begun = time.monotonic()
ok, text = w.output(["/bin/echo", "hi"], root, 1)
print(json.dumps([ok, time.monotonic() - begun, os.fstat(lock.fileno()).st_ino]))
"""
        out = subprocess.run([sys.executable, "-c", code, self.root], stdout=subprocess.PIPE, timeout=30).stdout
        ok, took, lock = json.loads(out)
        with open(os.path.join(self.root, "fds")) as f:
            self.assertNotIn(lock, json.load(f))
        self.assertEqual((ok, took < 4), (False, True), took)

    def test_helpers_give_their_output_or_why_they_failed(self):
        self.assertEqual(w.output(["/bin/echo", "hi"], self.root), (True, "hi"))
        self.assertEqual(w.output(["/bin/bash", "-c", "echo a; echo b >&2; exit 3"], self.root), (False, "a\nb"))
        self.assertEqual(w.output(["/bin/bash", "-c", "echo 123456"], self.root, keep=3), (True, "456"))
        ok, text = w.output(["/no/such/program"], self.root)
        self.assertEqual((ok, "No such file" in text), (False, True), text)

    # ---- signals, clocks and ending ----

    def test_an_ignored_sigchld_does_not_matter(self):
        for script, state in (("true", "passed"), ("exit 3", "failed")):
            job = self.start(script, "signal.signal(signal.SIGCHLD, signal.SIG_IGN)")
            self.assertEqual(self.wait(job)["state"], state)

    def test_the_group_ends_if_the_supervisor_dies_as_the_command_does(self):
        job = self.start("sleep 60 & echo $!", 'pause_write(b"exit ", "x")')
        child = self.pid_from_log(job)
        self.reached("x")
        os.kill(self.supervisor(job), signal.SIGKILL)
        time.sleep(0.5)
        self.go("x")
        try:
            self.until(lambda: not j.alive(child), 5)
        except AssertionError:
            out = subprocess.run(["/bin/ps", "-o", "command=", "-p", str(child)], stdout=subprocess.PIPE).stdout
            if out.strip() == b"sleep 60":
                os.kill(child, signal.SIGKILL)  # the one this test started
            raise

    def test_the_limit_does_not_follow_the_wall_clock(self):
        patch = """
real_time = time.time
time.time = lambda: real_time() + (7200 if there("later") else -7200 if there("earlier") else 0)
"""
        job = self.start("echo started; sleep 2", patch)
        self.until(lambda: self.log(job))
        open(os.path.join(self.root, "later"), "w").close()
        self.assertEqual(self.wait(job)["state"], "passed")
        os.unlink(os.path.join(self.root, "later"))
        job = self.start("echo started; sleep 20", patch, timeout=2)
        self.until(lambda: self.log(job))
        open(os.path.join(self.root, "earlier"), "w").close()
        self.assertEqual(self.wait(job, 10)["state"], "timed-out")

    def test_the_holder_is_reaped_only_after_its_group_is_clean_and_then_never_signalled(self):
        job = self.start("sleep 60 & true", """
def record(name):
    real = getattr(w, name)
    def call(*a, **k):
        mark("order", name + " ")
        return real(*a, **k)
    setattr(w, name, call)
for name in ("members", "reap", "save_outputs", "finish"): record(name)
real_killpg = os.killpg
def killpg(pid, sig):
    mark("order", "kill ")
    real_killpg(pid, sig)
os.killpg = killpg
""")
        self.assertEqual(self.wait(job)["state"], "passed")
        with open(os.path.join(self.root, "order")) as f:
            order = f.read().split()
        self.assertEqual(order[-3:], ["reap", "save_outputs", "finish"])
        self.assertEqual(order[-7:-3], ["kill", "members", "kill", "members"])

    def test_something_that_will_not_end_keeps_the_job_running_and_locked(self):
        job = self.start("true", """
real_members = w.members
w.listing_works = lambda: True  # it uses the listing too, and would rightly refuse the job
w.members = lambda pgid: real_members(pgid) + ([] if there("m.go") else [(999999, 2)])
""", settings={"STUCK": 0})
        self.until(lambda: "999999" in w.status(job, self.root).get("note", ""))
        time.sleep(1)
        now = w.status(job, self.root)
        self.assertEqual((now["state"], now["phase"], self.busy(job)), ("running", "ending its processes", True))
        self.assertFalse(os.path.exists(self.path(job, "result.json")))
        self.go("m")
        self.assertEqual(self.wait(job)["state"], "passed")

    def test_a_job_is_refused_if_the_listing_is_wrong(self):
        job = self.start("echo started", "real = w.members\nw.members = lambda pgid: real(pgid) + [(999999, 2)]")
        r = self.wait(job)
        self.assertEqual((r["state"], r["exit"], self.log(job)), ("refused", 75, ""))
        self.assertIn("can't reliably see", r["note"])

    def test_if_the_holders_id_may_not_be_its_own_nothing_more_is_signalled_and_the_locks_are_kept(self):
        job = self.start("sleep 60 & true", """
w.listing_works = lambda: True
w.members = lambda pgid: []
real_killpg = os.killpg
def killpg(pid, sig):
    mark("kills", "%d " % sig)
    real_killpg(pid, sig)
os.killpg = killpg
""")
        self.until(lambda: w.status(job, self.root).get("phase") == "stuck")
        time.sleep(1)
        now = w.status(job, self.root)
        self.assertEqual((now["state"], self.busy(job)), ("running", True))
        self.assertIn("isn't in its process group", now["note"])
        with open(os.path.join(self.root, "kills")) as f:
            self.assertEqual(f.read().split(), [str(int(signal.SIGTERM)), str(int(signal.SIGKILL))])
        os.kill(self.supervisor(job), signal.SIGKILL)  # so that this test can end
        self.assertEqual(self.wait(job)["state"], "unknown")

    def test_a_full_disk_does_not_change_what_happens(self):
        job = self.start("echo hi", """
real_json = w.write_json
def write_json(path, value):
    if path.endswith("phase.json"): raise OSError(28, "No space left on device")
    real_json(path, value)
w.write_json = write_json
""")
        self.assertEqual((self.wait(job)["state"], self.log(job)), ("passed", "hi"))

    def test_status_says_what_a_job_is_doing_and_since_when(self):
        job = self.start("true", """
real_save = w.save_outputs
def save(*a):
    pause("save")
    return real_save(*a)
w.save_outputs = save
""")
        self.reached("save")
        now = w.status(job, self.root)
        self.assertEqual((now["state"], now["phase"]), ("running", "saving its outputs"))
        self.assertNotIn("no progress", now.get("note", ""))
        with mock.patch.object(w, "QUIET", -1):
            self.assertIn("no progress since", w.status(job, self.root)["note"])
        self.go("save")
        r = self.wait(job)
        self.assertEqual((r["state"], r["note"], "phase" in r), ("passed", "", False))
        job = self.start("sleep 60")
        self.until(lambda: w.status(job, self.root).get("phase") == "running its command")
        with mock.patch.object(w, "QUIET", -1):  # a long command isn't stuck
            self.assertNotIn("no progress", w.status(job, self.root).get("note", ""))


class Group(unittest.TestCase):
    """end_group, with the kernel's answers made up."""

    def end(self, *steps):
        """Each step is (killpg's error or None, what members returns or raises)."""
        left, calls = list(steps), []

        def killpg(pid, sig):
            calls.append("kill")
            self.assertEqual((pid, sig), (50, signal.SIGKILL))
            if left[0][0]:
                raise OSError(left[0][0], "x")

        def members(pid):
            calls.append("list")
            found = left[0][1]
            if isinstance(found, Exception):
                raise found
            return found

        def sleep(_):
            left.pop(0)

        with mock.patch.object(w.os, "killpg", killpg), mock.patch.object(w, "members", members), \
                mock.patch.object(w.time, "sleep", sleep):
            try:
                w.end_group(50, lambda note: None)
                return calls, "clean", len(left)
            except w.Lost:
                return calls, "lost", len(left)

    Z, LIVE = (50, 5), (51, 2)

    def test_it_takes_two_clean_passes_in_a_row(self):
        p, clean, busy = errno.EPERM, (errno.EPERM, [self.Z, (51, 5)]), (errno.EPERM, [self.Z, self.LIVE])
        calls, how, left = self.end((None, [self.Z]), busy, clean, busy, clean, clean, clean)
        self.assertEqual((how, calls.count("kill"), left), ("clean", 6, 1))
        for bad in ((p, OSError("x")), (None, [self.Z]), (p, [(50, 2)])):  # each restarts the count
            calls, how, left = self.end(clean, bad, clean, clean, clean)
            self.assertEqual((how, calls.count("kill"), left), ("clean", 4, 1), bad)

    def test_it_stops_signalling_once_the_id_may_not_be_ours(self):
        for step in ((errno.ESRCH, []), (errno.EPERM, []), (errno.EPERM, [self.LIVE])):
            calls, how, _ = self.end(step, (None, []))
            self.assertEqual((how, calls.count("kill")), ("lost", 1), step)

    def test_the_real_listing_shows_live_processes_and_zombies(self):
        r, wr = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.setsid()
            os.close(wr)
            os.read(r, 1)
            os._exit(0)
        os.close(r)
        end = time.time() + 5
        while not w.members(pid) and time.time() < end:
            time.sleep(0.01)
        live = w.members(pid)
        os.close(wr)
        while (pid, w.ZOMBIE) not in w.members(pid) and time.time() < end:
            time.sleep(0.01)
        dead = w.members(pid)
        os.waitpid(pid, 0)
        self.assertEqual(([p for p, s in live], live[0][1] != w.ZOMBIE), ([pid], True))
        self.assertEqual((dead, w.members(pid)), ([(pid, w.ZOMBIE)], []))
        self.assertTrue(w.listing_works())

    def test_jobs_are_refused_if_the_listing_cannot_be_trusted(self):
        for found in ([], [(1, 2)]):
            with mock.patch.object(w, "members", lambda pid: found):
                self.assertFalse(w.listing_works())
        with mock.patch.object(w, "members", side_effect=OSError("x")):
            self.assertFalse(w.listing_works())
