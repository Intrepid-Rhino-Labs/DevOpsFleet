"""A job's slot, workspace and Docker stay blocked while something from it could still be changing files."""
import json
import os
import signal
import subprocess
import time
import unittest
from unittest import mock

import worker as w
from tests import test_jobs as j
from tests import test_lifecycle as life

DOCKER = """
w.docker_ready = lambda root: True
"""


class Base(unittest.TestCase):
    setUp, stop_all, wait, path, log, until, pid_from_log = (
        j.Jobs.setUp, j.Jobs.stop_all, j.Jobs.wait, j.Jobs.path, j.Jobs.log, j.Jobs.until, j.Jobs.pid_from_log)
    start, reached, go, supervisor, busy = (
        life.Lifecycle.start, life.Lifecycle.reached, life.Lifecycle.go, life.Lifecycle.supervisor, life.Lifecycle.busy)

    def at(self, name):
        return os.path.join(self.root, name)

    def write(self, name, text=""):
        with open(self.at(name), "w") as f:
            f.write(text)

    def read(self, name):
        with open(self.at(name)) as f:
            return f.read()

    def note(self, job):
        return w.status(job, self.root).get("note", "")


class Containers(Base):
    """Docker jobs, with a stand-in docker that lists what's in a file: an id, a state and a name on each line."""

    def docker_job(self, script, listed="", patch="", **kw):
        self.write("containers", listed)
        self.write("docker", "#!/bin/sh\n[ -e '%s' ] && exit 1\ncat '%s'\n" % (self.at("fail"), self.at("containers")))
        os.chmod(self.at("docker"), 0o755)
        return self.start(script, DOCKER + patch, settings={"DOCKER": self.at("docker"), "SETTLE": 1}, needs=["docker"], **kw)

    def adds(self, state, cid="c1"):
        return "echo '%s %s left' > '%s'" % (cid, state, self.at("containers"))

    def stays_locked(self, job, *words):
        self.until(lambda: all(x in self.note(job) for x in words))
        time.sleep(1.5)  # well past SETTLE
        self.assertEqual((w.status(job, self.root)["state"], self.busy(job)), ("running", True))
        self.assertTrue(w.lock_busy(self.at("docker.lock")))
        self.assertFalse(os.path.exists(self.path(job, "result.json")))

    def test_a_container_that_could_still_change_files_keeps_the_locks(self):
        for n, state in enumerate(("running", "paused", "restarting", "created", "something-new")):
            job = self.docker_job(self.adds(state), key="%016x" % n)
            self.stays_locked(job, "left", "c1")
            self.write("containers")  # someone dealt with it
            self.assertEqual(self.wait(job)["state"], "passed")
            self.until(lambda: not self.busy(job))

    def test_containers_that_cannot_be_listed_afterwards_keep_the_locks(self):
        job = self.docker_job("touch '%s'" % self.at("fail"))
        self.stays_locked(job, "can't be listed")
        os.unlink(self.at("fail"))
        self.assertEqual(self.wait(job)["state"], "passed")

    def test_nothing_starts_if_containers_cannot_be_listed_first(self):
        self.write("fail")
        job = self.docker_job("echo started")
        r = self.wait(job)
        self.assertEqual((r["state"], r["exit"], self.log(job)), ("unknown", 70, ""))
        self.assertIn("never started", r["note"])

    def test_a_stopped_one_is_only_reported(self):
        for n, state in enumerate(("exited", "dead")):
            r = self.wait(self.docker_job(self.adds(state), key="%016x" % n))
            self.assertEqual((r["state"], "containers left over: left (c1)" in r["note"]), ("passed", True), r["note"])
        r = self.wait(self.docker_job("true", listed="c0 running other\n", key="e" * 16))  # there before: not this job's
        self.assertEqual((r["state"], r["note"]), ("passed", ""))

    def test_one_the_job_started_again_counts(self):
        job = self.docker_job(self.adds("running", "c0"), listed="c0 exited left\n")
        self.stays_locked(job, "left", "c0")
        self.write("containers")
        self.assertEqual(self.wait(job)["state"], "passed")

    def test_cancelling_does_not_release_them_early(self):
        job = self.docker_job(self.adds("running") + "; sleep 60")
        self.until(lambda: "c1" in self.read("containers"))
        w.cancel(job, self.root)
        self.stays_locked(job, "left")
        self.write("containers")
        self.assertEqual(self.wait(job)["state"], "cancelled")


class Markers(Base):
    def both_die(self, script="sleep 60 & echo $!; wait", **kw):
        """Ends this test's own holder and supervisor without letting the holder end its group."""
        job = self.start(script, **kw)
        child = self.pid_from_log(job)
        supervisor = self.supervisor(job)
        with open(self.path(job, "pids.json")) as f:
            holder = json.load(f)["holder"]
        out = subprocess.run(["/bin/ps", "-o", "ppid=", "-p", str(holder)], stdout=subprocess.PIPE).stdout
        self.assertEqual(int(out), supervisor)
        os.kill(holder, signal.SIGSTOP)
        os.kill(supervisor, signal.SIGKILL)
        os.kill(holder, signal.SIGKILL)
        self.addCleanup(self.end_child, child, holder)
        self.until(lambda: not w.lock_busy(self.path(job, "alive")))
        self.assertTrue(j.alive(child))
        return job, child, holder

    def end_child(self, child, group):
        """Ends this test's own survivors, checked first."""
        out = subprocess.run(["/bin/ps", "-axo", "pid=,pgid=,command="], stdout=subprocess.PIPE).stdout.decode()
        for line in out.splitlines():
            pid, pgid, command = line.split(None, 2)
            if int(pgid) == group and (command == "sleep 60" or command.startswith("/bin/bash -c sleep 60")):
                os.kill(int(pid), signal.SIGKILL)

    def again(self, key="a" * 16):
        job = self.start("sleep 0.2", key=key)
        return self.wait(job)

    def test_if_both_die_what_the_job_used_stays_blocked_until_it_is_safe(self):
        job, child, holder = self.both_die()
        now = w.status(job, self.root)
        self.assertEqual((now["state"], now["exit"]), ("unknown", 70))
        self.assertIn("may still be running", now["note"])
        self.assertNotIn("it ended", now["note"])
        r = self.again()
        self.assertEqual(r["state"], "refused")
        self.assertIn(job, r["note"])
        with self.assertRaisesRegex(w.Refused, job):  # copying files there is refused too
            w.open_workspace("a" * 16, j.REL, self.root)
        self.assertEqual(self.again("b" * 16)["state"], "passed")  # the other slot and workspace are fine
        self.assertTrue(w.slot_busy(self.root, 0))
        self.assertFalse(w.slot_busy(self.root, 1))
        self.end_child(child, holder)
        self.until(lambda: not w.members(holder))
        self.assertEqual(self.again()["state"], "passed")
        self.assertIn("ended without a result", w.status(job, self.root)["note"])

    def test_release_clears_it_only_for_a_job_that_is_not_running(self):
        running = self.start("sleep 60", key="c" * 16)
        self.until(lambda: w.status(running, self.root).get("phase") == "running its command")
        with self.assertRaisesRegex(w.Refused, "still running"):
            w.release(running, self.root)
        w.cancel(running, self.root)
        self.wait(running)
        with self.assertRaisesRegex(w.Refused, "nothing to release"):
            w.release(running, self.root)
        job, child, holder = self.both_die()
        self.assertEqual(self.again()["state"], "refused")
        w.release(job, self.root)
        self.assertTrue(j.alive(child))  # it only clears the marker
        self.assertEqual(self.again()["state"], "passed")

    def test_nothing_starts_unless_the_marker_is_saved_and_a_finished_job_has_none(self):
        job = self.start("ls '%s'; true" % self.at("unsure"))
        self.assertEqual((self.wait(job)["state"], job + ".json" in self.log(job)), ("passed", True))
        self.until(lambda: not self.busy(job))
        self.assertEqual(os.listdir(self.at("unsure")), [])
        job = self.start("echo started", """
real_json = w.write_json
def write_json(path, value):
    if "/unsure/" in path: raise OSError(28, "No space left on device")
    real_json(path, value)
w.write_json = write_json
""")
        r = self.wait(job)
        self.assertEqual((r["state"], r["exit"], self.log(job)), ("unknown", 70, ""))
        self.assertIn("never started", r["note"])

    def test_cleaning_up_keeps_everything_a_marker_covers(self):
        job, child, holder = self.both_die()
        old = time.time() - 100 * 86400
        for p in (self.path(job, "alive"), self.at("work/%s/lock" % ("a" * 16))):
            os.utime(p, (old, old))
        w.clean_up(self.root)
        self.assertTrue(os.path.exists(self.path(job, "alive")) and os.path.exists(self.at("work/" + "a" * 16)))
        w.release(job, self.root)
        w.clean_up(self.root)
        self.assertFalse(os.path.exists(self.path(job, "alive")) or os.path.exists(self.at("work/" + "a" * 16)))


class MarkerChecks(Base):
    """What a marker's check says, with the Mac's answers made up. "" means it's safe."""

    def check(self, found=(), boot="b1", docker=False, before=None, after=None, left=0.1, **kw):
        marker = dict({"job": "0" * 12, "slot": 0, "key": "a" * 16, "docker": docker, "holder": 50, "boot": "b1",
                       "before": before or {}}, **kw)
        lists = list(found) if isinstance(found, list) else [found] * 99

        def members(pid):
            self.assertEqual(pid, 50)
            answer = lists.pop(0) if len(lists) > 1 else lists[0]
            if isinstance(answer, Exception):
                raise answer
            return list(answer)

        with mock.patch.object(w, "members", members), mock.patch.object(w, "boot_id", lambda: boot), \
                mock.patch.object(w, "container_ids", lambda root: after), mock.patch.object(w, "TICK", 0.01), \
                mock.patch.object(w, "LEFT", left), mock.patch.object(w.os, "kill", side_effect=AssertionError), \
                mock.patch.object(w.os, "killpg", side_effect=AssertionError):  # it never signals anything
            return w.why_unsure(marker, self.root)

    def test_processes(self):
        self.assertEqual(self.check(), "")
        self.assertEqual(self.check([[(50, 5)], [(50, 5)], [], []], left=30), "")  # it was just ending; a slow Mac must not run out of time
        self.assertIn("51", self.check([[(51, 2)]]))
        self.assertIn("51", self.check([[], [(51, 2)]]))  # both checks must be empty
        self.assertNotEqual(self.check([[(50, 5)]]), "")  # even a zombie: the id may be someone else's by now
        self.assertNotEqual(self.check([OSError("x")]), "")

    def test_restarts(self):
        self.assertEqual(self.check([[(51, 2)]], boot="b2"), "")  # that id is another program's now
        self.assertNotEqual(self.check(boot=None), "")
        self.assertNotEqual(self.check([[]], boot="b2", docker=True), "")  # but containers can start again
        self.assertIn("c1", self.check(boot="b2", docker=True, after={"c1": ["left", "running"]}))
        self.assertEqual(self.check(boot="b2", docker=True, after={}), "")

    def test_containers(self):
        self.assertIn("can't be listed", self.check(docker=True))
        self.assertIn("c1", self.check(docker=True, after={"c1": ["left", "running"]}))
        self.assertEqual(self.check(docker=True, after={"c1": ["left", "exited"]}), "")
        same = {"c1": ["other", "running"]}
        self.assertEqual(self.check(docker=True, before=same, after=same), "")
        self.assertIn("c1", self.check(docker=True, before={"c1": ["x", "exited"]}, after=same))

    def test_a_marker_that_cannot_be_read_blocks_everything(self):
        os.mkdir(self.at("unsure"))
        for text in ("", "{", "[]", "{}", '{"job": 1}', json.dumps({"job": "0" * 12, "slot": "0"})):
            self.write("unsure/000000000000.json", text)
            for what in ({"slot": 0}, {"slot": 1}, {"key": "f" * 16}, {"docker": True}):
                self.assertIn("000000000000", w.blocked(self.root, **what), (text, what))
            self.assertTrue(w.slot_busy(self.root, 1))
            with self.assertRaises(w.Refused):
                w.open_workspace("f" * 16, j.REL, self.root)
        w.release("0" * 12, self.root)
        self.assertEqual(w.blocked(self.root, slot=0), "")

    def test_only_what_it_covers_is_blocked(self):
        os.mkdir(self.at("unsure"))
        marker = {"job": "0" * 12, "slot": 0, "key": "a" * 16, "docker": False, "holder": 50, "boot": "b", "before": {}}
        self.write("unsure/000000000000.json", json.dumps(marker))
        with mock.patch.object(w, "why_unsure", lambda m, root: "x"):
            self.assertIn("x", w.blocked(self.root, slot=0))
            self.assertIn("x", w.blocked(self.root, key="a" * 16))
            for other in ({"slot": 1}, {"key": "b" * 16}, {"docker": True}):
                self.assertEqual(w.blocked(self.root, **other), "", other)
            self.write("unsure/000000000000.json", json.dumps(dict(marker, docker=True)))
            self.assertIn("x", w.blocked(self.root, docker=True))
            with mock.patch.object(w, "docker_ready", lambda root: True):
                self.assertIn("000000000000", " ".join(w.refusals(j.OK, ["docker"], j.LIMITS, self.root)))
        with mock.patch.object(w, "why_unsure", lambda m, root: ""):
            self.assertEqual(w.blocked(self.root, slot=0), "")
        self.assertEqual(os.listdir(self.at("unsure")), [])  # it's safe, so it's gone

    def test_the_real_boot_id_stays_the_same(self):
        self.assertRegex(w.boot_id(), r"\A[0-9A-F-]{36}\Z")
        self.assertEqual(w.boot_id(), w.boot_id())


class Finishing(Base):
    COPY = """
real_copy = w.shutil.copyfile
def copyfile(*a, **k):
    if not there("copy.reached"): pause("copy")
    return real_copy(*a, **k)
w.shutil.copyfile = copyfile
"""
    TWO = "echo 1 > a.txt; echo 2 > b.txt"

    def test_cancelling_works_while_outputs_are_saved(self):
        job = self.start(self.TWO, self.COPY, outputs=["*.txt"])
        self.reached("copy")
        w.cancel(job, self.root)
        self.go("copy")
        r = self.wait(job)
        self.assertEqual((r["state"], r["exit"], r["outputs"]), ("cancelled", 130, []))
        self.assertIn("exit 0", r["note"])
        self.assertFalse(os.path.exists(self.path(job, "outputs")))

    def test_saving_outputs_has_a_limit(self):
        job = self.start(self.TWO + "; exit 3", self.COPY, settings={"FINISH": 0.2}, outputs=["*.txt"])
        self.reached("copy")
        time.sleep(0.5)
        self.go("copy")
        r = self.wait(job)
        self.assertEqual((r["state"], r["exit"], r["outputs"]), ("unknown", 70, []))
        self.assertIn("exit 3", r["note"])

    def test_a_cancelled_job_still_saves_its_outputs(self):
        job = self.start(self.TWO + "; echo ready; sleep 60", outputs=["*.txt"])
        self.until(lambda: "ready" in self.log(job))
        w.cancel(job, self.root)
        r = self.wait(job)
        self.assertEqual((r["state"], r["outputs"]), ("cancelled", ["a.txt", "b.txt"]))

    def test_a_job_that_never_started_returns_no_old_outputs(self):
        self.assertEqual(self.wait(self.start(self.TWO, outputs=["*.txt"]))["outputs"], ["a.txt", "b.txt"])
        job = self.start("true", 'pause_write(b"ready", "p")', outputs=["*.txt"])
        self.reached("p")
        w.cancel(job, self.root)
        r = self.wait(job)
        self.go("p")
        self.assertEqual((r["state"], r["outputs"]), ("cancelled", []))
