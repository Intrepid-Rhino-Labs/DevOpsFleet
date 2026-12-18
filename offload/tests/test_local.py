import json
import os
import tempfile
import unittest

from offload import local as l

LIMITS = {"pressure": 1, "memory_free": 40, "load": 5}
FINE = {"pressure": 1, "memory_free": 40, "load": 4.99, "swap_rising": False}


class Busy(unittest.TestCase):
    def test_each_limit_alone_makes_it_busy_and_values_just_inside_do_not(self):
        self.assertEqual(l.busy(FINE, LIMITS), [])
        for bad in ({"pressure": 2}, {"memory_free": 39}, {"load": 5}, {"swap_rising": True}, {"pressure": None},
                    {"memory_free": None}, {"load": None}, {"swap_rising": None}):
            self.assertEqual(len(l.busy(dict(FINE, **bad), LIMITS)), 1, bad)

    def test_real_readings_work_here(self):
        self.assertIn(l.find(["/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level"], r"^(\d+)"), (1, 2, 4))
        self.assertIsNotNone(l.swap_used())
        self.assertIsNone(l.find(["/no/such/tool"], "(.)"))


class Temp(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path = os.path.join(t.name, "sub", "file.json")


class Swap(Temp):
    def rising(self, *values, at=1000):
        values = list(values)
        self.slept = []
        return l.swap_rising(self.path, lambda: values.pop(0), self.slept.append, lambda: at)

    def test_compares_with_the_last_ten_minutes(self):
        self.assertFalse(self.rising(100, 100))
        self.assertEqual(self.slept, [5])
        self.assertTrue(self.rising(110, at=1300))
        self.assertEqual(self.slept, [])
        self.assertFalse(self.rising(90, at=1400))
        self.assertTrue(self.rising(100, at=1500))  # above the lowest, though below the highest
        self.assertFalse(self.rising(500, 500, at=5000))  # the old readings no longer count

    def test_first_run_rise_failed_readings_and_damaged_history(self):
        self.assertTrue(self.rising(100, 120))
        os.unlink(self.path)
        self.assertIsNone(self.rising(None))
        self.assertIsNone(self.rising(100, None))
        with open(self.path, "w") as f:
            f.write("{oops")
        self.assertFalse(self.rising(100, 100))
        self.assertFalse(self.rising(100, 100, at=10))  # readings from the future don't count


class QuietPeriods(Temp):
    def add(self, start, end, mode="none", owner="a"):
        return l.add_quiet(start, end, mode, owner, "why", self.path)["id"]

    def mode(self, now, margin=0):
        return l.quiet_now(now, margin, self.path)[0]

    def test_starts_ends_and_margin(self):
        self.assertIsNone(self.mode(0))
        self.add(1000, 2000)
        self.assertEqual([self.mode(t) for t in (999, 1000, 1999, 2000)], [None, "none", "none", None])
        self.assertEqual([self.mode(t, 120) for t in (879, 880)], [None, "none"])

    def test_until_cleared_by_its_owner_and_none_wins_over_light(self):
        self.add(0, 5000, "light")
        self.assertEqual(self.mode(10), "light")
        p = self.add(1000, None, owner="b")
        self.assertEqual((self.mode(10), self.mode(1000), self.mode(10**12)), ("light", "none", "none"))
        for period, owner in ((p, "a"), ("zzz", "b")):
            with self.assertRaises(ValueError):
                l.clear_quiet(period, owner, self.path)
        l.clear_quiet(p, "b", self.path)
        self.assertEqual(self.mode(1000), "light")

    def test_across_midnight(self):
        start, end = l.parse_time("2026-12-01 23:30"), l.parse_time("2026-12-02 00:30")
        self.add(start, end)
        self.assertEqual((end - start, l.show(end)), (3600, "2026-12-02 00:30"))
        self.assertEqual(self.mode(l.parse_time("2026-12-02 00:10")), "none")
        with self.assertRaises(ValueError):
            self.add(end, start)

    def test_a_file_that_cannot_be_trusted_means_none_and_is_not_overwritten(self):
        good = {"id": "a", "start": 0, "end": 1, "mode": "none", "owner": "a", "reason": "r"}
        os.makedirs(os.path.dirname(self.path))
        for bad in ("", "{", "{}", "null", json.dumps([dict(good, mode="other")]), json.dumps([dict(good, start="x")]),
                    json.dumps([{k: v for k, v in good.items() if k != "end"}]), "[1]"):
            with open(self.path, "w") as f:
                f.write(bad)
            self.assertEqual(self.mode(10**9), "none", bad)
            with self.assertRaises(ValueError):
                self.add(0, 1)
            with open(self.path) as f:
                self.assertEqual(f.read(), bad)


class Decide(unittest.TestCase):
    def test_answers(self):
        def never():
            raise AssertionError("the other Mac shouldn't be asked")

        self.assertEqual(l.decide([], (None, ""), never)[0], "here")
        self.assertEqual(l.decide([], ("none", "w"), never)[0], "wait")
        self.assertEqual(l.decide(["busy"], ("none", "w"), never)[0], "wait")
        for busy, quiet in ((["busy"], (None, "")), ([], ("light", "w")), (["busy"], ("light", "w"))):
            self.assertEqual(l.decide(busy, quiet, lambda: [])[0], "there")
            self.assertEqual(l.decide(busy, quiet, lambda: ["on battery"])[0], "wait")

    def test_there_asks_the_other_mac_whatever_this_one_says(self):
        asked = []
        ok = lambda: asked.append(1) or []
        self.assertEqual(l.decide_there((None, ""), ok), ("there", []))
        self.assertEqual(asked, [1])
        self.assertEqual(l.decide_there((None, ""), lambda: ["on battery"]),
                         ("refused", ["the other Mac would refuse it: on battery"]))
        never = lambda: self.fail("asked in a period that allows nothing")
        self.assertEqual(l.decide_there(("none", "w"), never), ("refused", ["quiet period: w"]))


if __name__ == "__main__":
    unittest.main()
