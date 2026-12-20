import hashlib
import io
import json
import os
import struct
import tarfile
import tempfile
import unittest
from unittest import mock

import worker as w
from offload.snapshot import Snapshot

KEY = "0123456789abcdef"
REL = "projects/app"


def snap(files, links=()):
    out = Snapshot("/", REL)
    for path, text in files.items():
        data = text.encode()
        out.data[path] = data
        out.manifest[path] = {"type": "file", "mode": 0o644, "size": len(data),
                              "sha256": hashlib.sha256(data).hexdigest()}
    for path, target in dict(links).items():
        out.manifest[path] = {"type": "link", "target": target}
    return out


def tar_of(members):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for info, data in members:
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return io.BytesIO(out.getvalue())


class Workspace(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = os.path.realpath(t.name)
        self.work, self.src, self.lock = w.open_workspace(KEY, REL, self.root)
        self.addCleanup(self.lock.close)

    def send(self, s, paths=None):
        if paths is None:
            paths = [p for p in w.differing(self.src, s.manifest) if p in s.data]
        out = io.BytesIO()
        s.write_tar(out, paths)
        w.apply(self.work, self.src, s.manifest, io.BytesIO(out.getvalue()))
        return paths

    def path(self, p):
        return os.path.join(self.src, p)

    def read(self, p):
        with open(self.path(p)) as f:
            return f.read()

    def write(self, p, text):
        os.makedirs(os.path.dirname(self.path(p)), exist_ok=True)
        with open(self.path(p), "w") as f:
            f.write(text)


class Apply(Workspace):
    def test_sends_only_what_changed_and_keeps_caches(self):
        self.assertEqual(self.send(snap({"a": "1", "d/b": "2", "d/e/c": "3"}, {"l": "d/b"})), ["a", "d/b", "d/e/c"])
        self.assertEqual(os.readlink(self.path("l")), "d/b")
        self.write("node_modules/x", "cache")
        self.assertEqual(self.send(snap({"a": "1", "d/b": "changed"})), ["d/b"])
        self.assertEqual((self.read("a"), self.read("d/b"), self.read("node_modules/x")), ("1", "changed", "cache"))
        self.assertFalse(os.path.lexists(self.path("l")))
        self.assertFalse(os.path.exists(self.path("d/e")))
        self.assertFalse(os.path.lexists(os.path.join(self.work, "incoming")))

    def test_undoes_what_a_job_changed(self):
        s = snap({"a": "1", "b": "2", "c": "3"}, {"l": "a"})
        self.send(s)
        self.write("a", "9")  # same size, so only the hash shows it
        os.chmod(self.path("b"), 0o755)
        os.unlink(self.path("c"))
        os.unlink(self.path("l"))
        os.symlink("b", self.path("l"))
        self.assertEqual(self.send(s), ["a", "b", "c"])
        self.assertEqual(w.differing(self.src, s.manifest), [])

    def test_a_file_becomes_a_folder_and_back(self):
        self.send(snap({"x": "file"}))
        self.send(snap({"x/y": "inside"}))
        self.send(snap({"x": "file"}))
        self.assertEqual(self.read("x"), "file")

    def test_a_folder_holding_a_cache_is_never_replaced(self):
        self.send(snap({"x/y": "1"}))
        self.write("x/cache", "keep")
        with self.assertRaisesRegex(w.Refused, "--clean"):
            self.send(snap({"x": "file"}))
        self.assertEqual(self.read("x/cache"), "keep")

    def test_symlinked_parent_is_never_written_or_deleted_through(self):
        outside = os.path.join(self.root, "outside")
        os.makedirs(outside)
        s = snap({"d/f": "new"})
        self.send(s)
        os.unlink(self.path("d/f"))
        os.rmdir(self.path("d"))
        with open(os.path.join(outside, "f"), "w") as f:
            f.write("theirs")
        os.symlink(outside, self.path("d"))
        with self.assertRaisesRegex(w.Refused, "--clean"):
            self.send(s, ["d/f"])
        self.send(snap({"other": "1"}))  # d/f is now an old file to remove
        with open(os.path.join(outside, "f")) as f:
            self.assertEqual(f.read(), "theirs")

    def test_a_cut_off_copy_is_refused_and_can_be_cleaned_up(self):
        s = snap({"a": "1", "b": "2" * 20000})
        out = io.BytesIO()
        s.write_tar(out, ["a", "b"])
        with self.assertRaises(w.Refused):
            w.apply(self.work, self.src, s.manifest, io.BytesIO(out.getvalue()[:4096]))
        self.assertTrue(os.path.exists(self.path("a")))
        self.send(snap({"c": "3"}))
        self.assertFalse(os.path.exists(self.path("a")))

    def test_missing_files_are_refused(self):
        with self.assertRaisesRegex(w.Refused, "don't match"):
            self.send(snap({"a": "1"}), [])

    def test_unexpected_tar_members_are_refused(self):
        s = snap({"a": "1"})
        link = tarfile.TarInfo("a")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        bad = {
            "not in manifest": [(tarfile.TarInfo("z"), b"1")],
            "absolute": [(tarfile.TarInfo("/tmp/a"), b"1")],
            "up": [(tarfile.TarInfo("../a"), b"1")],
            "link": [(link, b"")],
            "wrong content": [(tarfile.TarInfo("a"), b"2")],
            "wrong size": [(tarfile.TarInfo("a"), b"11")],
            "twice": [(tarfile.TarInfo("a"), b"1"), (tarfile.TarInfo("a"), b"1")],
        }
        for name, members in bad.items():
            with self.assertRaises(w.Refused, msg=name):
                w.apply(self.work, self.src, s.manifest, tar_of(members))


class Checks(Workspace):
    def test_unsafe_manifests_are_refused(self):
        f = snap({"a": "1"}).manifest["a"]
        for path in ("", "/a", "../a", "a/../b", "a//b", "./a", ".git/config", "a/.GIT/hooks/x", "a\0b"):
            with self.assertRaises(w.Refused, msg=repr(path)):
                w.check_manifest({path: f})
        for target in ("/etc", "..", "../../x", ""):
            with self.assertRaises(w.Refused, msg=repr(target)):
                w.check_manifest({"l": {"type": "link", "target": target}})
        for m in ({"a": dict(f, mode=0o4755)}, {"a": dict(f, sha256="x")}, {"a": {"type": "device"}},
                  {"a": f, "a/b": f}, {"l": {"type": "link", "target": "a"}, "l/x": f}, []):
            with self.assertRaises(w.Refused, msg=repr(m)):
                w.check_manifest(m)

    def test_workspace_in_use_bad_keys_and_links_are_refused(self):
        with self.assertRaisesRegex(w.Refused, "in use"):
            w.open_workspace(KEY, REL, self.root)
        for key, rel in (("../x", REL), ("", REL), ("f" * 16, "../x"), ("f" * 16, "/x")):
            with self.assertRaises(w.Refused):
                w.open_workspace(key, rel, self.root)
        os.symlink(self.root, os.path.join(self.root, "work", "a" * 16))
        with self.assertRaisesRegex(w.Refused, "symlink"):
            w.open_workspace("a" * 16, REL, self.root)


class Requests(Workspace):
    def call(self, command, s, tar=b"", cut=None, **more):
        body = json.dumps(dict({"key": "b" * 16, "rel": REL, "manifest": s.manifest}, **more)).encode()
        out = io.StringIO()
        data = (struct.pack(">Q", len(body)) + body + tar)[:cut]
        with mock.patch.object(w, "ROOT", self.root):
            code = w.main([command], io.BytesIO(data), out)
        return code, json.loads(out.getvalue())

    def test_plan_then_apply(self):
        s = snap({"a": "1", "b": "2"}, {"l": "a"})
        code, reply = self.call("plan", s)
        self.assertEqual((code, reply["need"]), (0, ["a", "b"]))
        tar = io.BytesIO()
        s.write_tar(tar, reply["need"])
        self.assertEqual(self.call("apply", s, tar.getvalue())[0], 0)
        self.assertEqual(self.call("plan", s)[1]["need"], [])

    def test_two_leaders_with_a_repo_at_the_same_path_get_a_copy_each(self):
        with open(os.path.join(self.root, "primary"), "w") as f:
            f.write("m5\n")
        for leader, text in (("m5", "1"), ("intel", "2")):
            s = snap({"a": text})
            tar = io.BytesIO()
            s.write_tar(tar, ["a"])
            self.assertEqual(self.call("apply", s, tar.getvalue(), leader=leader)[0], 0)
        for leader, text in (("m5", "1"), ("intel", "2")):
            _, reply = self.call("plan", snap({"a": text}), leader=leader)
            self.assertEqual(reply["need"], [])
            with open(os.path.join(reply["src"], "a")) as f:
                self.assertEqual(f.read(), text)
        self.assertIn("b" * 16, self.call("plan", snap({"a": "1"}))[1]["src"])
        self.assertEqual(self.call("plan", snap({"a": "1"}), leader="../x")[0], 75)

    def test_bad_requests_are_refused(self):
        s = snap({"a": "1"})
        self.assertEqual(self.call("plan", s, cut=20)[0], 75)
        self.assertEqual(self.call("plan", s, cut=3)[0], 75)
        self.assertEqual(self.call("other", s)[0], 75)


if __name__ == "__main__":
    unittest.main()
