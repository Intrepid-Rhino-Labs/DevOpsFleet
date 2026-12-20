"""The limits a Mac's owner sets on the jobs it starts."""
import io
import json
import os
import struct
import tempfile
import time
import unittest
from unittest import mock

import worker as w
from tests import test_jobs as j

NOW = dict(j.OK, cpu_busy=0.2)
NONE = {"away_min": 0, "hours": [], "on_power": False, "cpu": 0, "memory": 0, "one_job": False}


def kept(root, others=(), mine=(), leaders=("m5",)):
    with open(os.path.join(root, w.LIMITS), "w") as f:
        json.dump({"others": dict(NONE, **dict(others)), "mine": dict(NONE, **dict(mine)), "leaders": list(leaders),
                   "set": True, "id": "x"}, f)


class Which(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = t.name

    def test_the_owners_own_macs_have_limits_of_their_own(self):
        kept(self.root, others={"away_min": 15}, mine={"cpu": 80})
        self.assertEqual(w.owner_limits("m5", self.root)["cpu"], 80)
        for leader in ("someones", "m", "", None):  # whoever doesn't say who it is counts as someone else
            self.assertEqual(w.owner_limits(leader, self.root)["away_min"], 15, leader)

    def test_no_file_is_no_limits_and_one_that_cant_be_read_refuses(self):
        self.assertEqual(w.owner_limits("m5", self.root), {})
        self.assertEqual(w.owner_refusals(NOW, {}, self.root), [])
        self.assertEqual(w.owner_refusals(NOW, NONE, self.root), [])
        path = os.path.join(self.root, w.LIMITS)
        for text in ("", "{", "[]", "{}", '{"others": {}, "mine": {}}', '{"others": 1, "mine": 1, "leaders": []}',
                     '{"others": {}, "mine": {}, "leaders": "m5"}', '{"others": {}, "mine": {}, "leaders": 5}'):
            with open(path, "w") as f:
                f.write(text)
            self.assertIsNone(w.owner_limits("m5", self.root), text)
        self.assertEqual(w.owner_refusals(NOW, None, self.root), ["the limits its owner set can't be read"])


class Each(unittest.TestCase):
    def why(self, now=(), at=None, idle=None, **limits):
        with mock.patch.object(w, "idle_seconds", lambda root: idle):
            return w.owner_refusals(dict(NOW, **dict(now)), dict(NONE, **limits), "/nonexistent", at)

    def test_away(self):
        self.assertEqual(self.why(idle=900, away_min=15), [])
        self.assertEqual(self.why(idle=899, away_min=15), ["its owner is using it"])  # and never for how long not
        self.assertEqual(self.why(idle=None, away_min=15), ["it can't tell whether its owner is using it"])
        self.assertEqual(self.why(idle=0), [])

    def test_power_cpu_and_memory(self):
        self.assertEqual(self.why({"power": "Battery Power"}, on_power=True), ["its owner allows jobs only on AC power"])
        self.assertEqual(self.why(on_power=True), [])
        self.assertEqual(self.why({"cpu_busy": 0.49}, cpu=50), [])
        self.assertEqual(self.why({"cpu_busy": 0.5}, cpu=50), ["its CPU is 50% busy, and its owner's limit is 50%"])
        self.assertEqual(self.why({"cpu_busy": None}, cpu=50), ["its CPU use can't be read"])
        self.assertEqual(self.why({"memory_free": 41}, memory=60), [])
        self.assertEqual(self.why({"memory_free": 40}, memory=60), ["its memory is 60% used, and its owner's limit is 60%"])

    def test_one_job(self):
        self.assertEqual(self.why({"jobs": 0}, one_job=True), [])
        self.assertEqual(len(self.why({"jobs": 1}, one_job=True)), 1)
        self.assertEqual(self.why({"jobs": 1}), [])

    def test_every_limit_that_fails_is_named(self):
        at = time.strptime("2026-11-27 12:00", "%Y-%m-%d %H:%M")
        night = [{"days": ["fri"], "from": "22:00", "to": "06:00"}]
        self.assertEqual(self.why({"cpu_busy": 0.9}, at, 0, away_min=5, cpu=50, hours=night), [
            "its owner is using it", "it's outside the hours its owner set",
            "its CPU is 90% busy, and its owner's limit is 50%"])

    def test_a_limit_it_cant_make_sense_of_refuses(self):
        for limits in ({"away_min": "x"}, {"hours": [{}]}, {"hours": 5}, {"cpu": "50"}, {"hours": [{"days": [], "from": "9", "to": ""}]}):
            self.assertEqual(self.why(idle=0, **limits), ["the limits its owner set can't be read"], limits)

    def test_hours_as_fleet_itself_reads_them(self):
        """agent/internal/offers/rules_test.go runs these same cases."""
        with open(os.path.join(os.path.dirname(__file__), "hours.json")) as f:
            for rule in json.load(f):
                for when, want in rule["cases"].items():
                    at = time.strptime(when, "%Y-%m-%d %H:%M")
                    self.assertEqual(not self.why(at=at, hours=rule["hours"]), want, (rule["hours"], when))

    def test_the_idle_time_is_read_here(self):
        self.assertGreaterEqual(w.idle_seconds(tempfile.gettempdir()), 0)


class Starting(unittest.TestCase):
    setUp, stop_all, start, wait, run_job, path, log, until = (
        j.Jobs.setUp, j.Jobs.stop_all, j.Jobs.start, j.Jobs.wait, j.Jobs.run_job, j.Jobs.path, j.Jobs.log, j.Jobs.until)

    def test_a_job_is_refused_by_the_limits_for_whoever_sent_it(self):
        kept(self.root, others={"cpu": 10}, mine={})
        self.assertEqual(self.run_job("true", leader="m5")["state"], "passed")
        now = self.run_job("true", leader="someones")
        self.assertEqual((now["state"], now["note"]), ("refused", "its CPU use can't be read"))  # the stand-in has no reading

    def test_one_at_a_time(self):
        kept(self.root, mine={"one_job": True})
        first = self.start("sleep 30", leader="m5")["job"]
        now = self.run_job("true", key="b" * 16, leader="m5")
        self.assertEqual((now["state"], "one at a time" in now["note"]), ("refused", True))
        w.cancel(first, self.root)
        self.wait(first)

    def test_fleets_own_short_check_isnt_stopped(self):
        kept(self.root, mine={"cpu": 10})
        self.assertEqual(self.run_job("true", leader="m5", fleet_check=True)["state"], "passed")
        now = self.run_job("true", leader="m5", fleet_check=True, timeout=121)
        self.assertEqual((now["state"], "at most 120 seconds" in now["note"]), ("refused", True))
        self.assertEqual(self.run_job("true", leader="m5", fleet_check="yes")["state"], "refused")

    def test_a_cpu_limit_lowers_the_jobs_priority(self):
        kept(self.root, mine={"cpu": 90}, leaders=["m5"])
        reads = "w.readings = lambda root=None: %r\nw.strays =" % dict(NOW, jobs=0)
        with mock.patch.object(j, "START", j.START.replace("w.strays =", reads)):
            low = int(self.run_and_read("ps -o nice= -p $$", leader="m5"))
        usual = int(self.run_and_read("ps -o nice= -p $$", leader="x"))
        self.assertEqual(low - usual, 10)  # these tests may run at another priority themselves

    def run_and_read(self, script, **kw):
        job = self.start(script, **kw)["job"]
        self.assertEqual(self.wait(job)["state"], "passed")
        return self.log(job).strip()


class Asked(unittest.TestCase):
    def test_check_gives_the_same_reasons(self):
        def ask(**req):
            body = json.dumps(dict({"needs": [], "limits": j.LIMITS}, **req)).encode()
            out = io.StringIO()
            w.main(["machine"], io.BytesIO(struct.pack(">Q", len(body)) + body), out)
            return json.loads(out.getvalue())

        with tempfile.TemporaryDirectory() as root, mock.patch.object(w, "ROOT", root), \
                mock.patch.object(w, "readings", lambda root=None: dict(NOW)), \
                mock.patch.object(w, "idle_seconds", lambda root: 61):
            kept(root, others={"away_min": 5})
            reply = ask(leader="someones")
            self.assertEqual(reply["refusals"], ["its owner is using it"])
            self.assertNotIn("61", json.dumps(reply))
            self.assertEqual(ask(leader="m5")["refusals"], [])
            self.assertEqual(ask(leader="someones", fleet_check=True)["refusals"], [])


if __name__ == "__main__":
    unittest.main()
