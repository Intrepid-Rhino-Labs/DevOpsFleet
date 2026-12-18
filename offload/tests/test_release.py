import io
import unittest
from unittest import mock

from offload import cli
import worker as w


class Release(unittest.TestCase):
    """Releasing what a job used is done on the follower by a person, never from the leader."""

    def test_the_leader_only_says_how(self):
        with mock.patch.object(cli.remote, "call") as call:
            with self.assertRaisesRegex(ValueError, r"(?s)on mini itself.*release --here 0123456789ab"):
                cli.cmd_release(mock.Mock(job="0123456789ab", checked=True, on=None), {"followers": {"mini": {}}})
        call.assert_not_called()

    def test_release_here_on_the_follower(self):
        out = io.StringIO()
        with mock.patch.object(w, "release", return_value={"state": "failed"}) as release:
            self.assertEqual(w.main(["release", "--here", "0123456789ab"], io.BytesIO(), out), 0)
        release.assert_called_once_with("0123456789ab")
        self.assertIn("released what job 0123456789ab used", out.getvalue())
        for bad in (["release", "--here"], ["release", "--here", "../x"], ["release", "--here", "0123456789ab", "x"]):
            out = io.StringIO()
            with mock.patch.object(w, "release") as release:
                self.assertEqual(w.main(bad, io.BytesIO(), out), 2, bad)
            release.assert_not_called()
        out = io.StringIO()
        with mock.patch.object(w, "release", side_effect=w.Refused("job x is still running")):
            self.assertEqual(w.main(["release", "--here", "0123456789ab"], io.BytesIO(), out), 75)
        self.assertIn("still running", out.getvalue())


if __name__ == "__main__":
    unittest.main()
