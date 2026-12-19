import copy
import hashlib
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

import entry
import worker as w
from offload import remote

ENTRY = entry.__file__


class Tools(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = os.path.realpath(t.name)
        os.mkdir(os.path.join(self.root, "tools"))
        out = io.BytesIO()
        script = b"#!/bin/sh\necho tool v1.0 secret=$FROM_CALLER\n"
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            info = tarfile.TarInfo("top/bin/tool")
            info.size, info.mode = len(script), 0o755
            tar.addfile(info, io.BytesIO(script))
        self.archive = out.getvalue()
        self.tool = {"name": "tool", "version": "1.0", "strip": 1, "run": ["bin/tool"], "expect": "v1.0",
                     "url": "https://example.com/t.tgz", "sha256": hashlib.sha256(self.archive).hexdigest()}
        self.real = w.output

    def output(self, argv, root, timeout=30, more=(), keep=400):
        if argv[0] != "/usr/bin/curl":
            return self.real(argv, root, timeout, more)
        with open(argv[argv.index("-o") + 1], "wb") as f:
            f.write(self.archive)
        return True, ""

    def install(self):
        with mock.patch.object(w, "output", self.output):
            w.install_archive(self.tool, self.root)

    def test_install_and_state(self):
        self.assertEqual(w.archive_state(self.tool, self.root), (False, "not installed"))
        self.install()
        with mock.patch.dict(os.environ, FROM_CALLER="leak"):
            self.assertEqual(w.archive_state(self.tool, self.root), (True, "tool v1.0 secret="))
        self.assertEqual(os.listdir(os.path.join(self.root, "tools")), ["tool-1.0"])
        self.assertFalse(w.archive_state(dict(self.tool, expect="v1"), self.root)[0])
        self.assertFalse(w.archive_state(dict(self.tool, sha256="0" * 64), self.root)[0])

    def test_wrong_hash_leaves_nothing(self):
        self.archive += b"x"
        with self.assertRaisesRegex(w.Refused, "SHA-256"):
            self.install()
        self.assertEqual(os.listdir(os.path.join(self.root, "tools")), [])

    def test_existing_folder_http_and_bad_names_are_refused(self):
        os.mkdir(os.path.join(self.root, "tools", "tool-1.0"))
        with self.assertRaisesRegex(w.Refused, "exists"):
            self.install()
        self.tool["version"] = "2"
        self.tool["url"] = "http://example.com/t.tgz"
        with self.assertRaisesRegex(w.Refused, "https"):
            self.install()
        self.tool["version"] = "../2"
        with self.assertRaisesRegex(w.Refused, "name"):
            self.install()

    def test_a_single_program_is_installed(self):
        self.archive = b"#!/bin/sh\necho v1.0\n"
        self.tool = dict(self.tool, file="tool", run=["tool"], sha256=hashlib.sha256(self.archive).hexdigest())
        self.install()
        self.assertEqual(w.archive_state(self.tool, self.root), (True, "v1.0"))
        with self.assertRaisesRegex(w.Refused, "name"):
            self.tool.update(version="2", file="../x")
            self.install()
        self.assertEqual(os.listdir(os.path.join(self.root, "tools")), ["tool-1.0"])

    def test_a_zip_is_unpacked_like_a_tarball(self):
        import zipfile
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            for name, mode, data in (("top/bin/tool", 0o755, "#!/bin/sh\necho Version: 1.0\n"),
                                     ("top/share/tool/presets.yml", 0o644, "a: 1\n")):
                info = zipfile.ZipInfo(name)
                info.external_attr = (0o100000 | mode) << 16
                z.writestr(info, data)
        self.archive = out.getvalue()
        self.tool = dict(self.tool, expect="1.0", sha256=hashlib.sha256(self.archive).hexdigest())
        self.install()
        self.assertEqual(w.archive_state(self.tool, self.root), (True, "Version: 1.0"))
        self.assertTrue(os.path.isfile(os.path.join(self.root, "tools", "tool-1.0", "share", "tool", "presets.yml")))

    def test_java_is_the_pinned_one_first_then_the_macs_own(self):
        system = [(True, "/Library/Java/JavaVirtualMachines/x/Contents/Home")]
        with mock.patch.object(w, "output", lambda *a, **k: system[0]):
            self.assertEqual(w.java_home(self.root), system[0][1])
            self.assertTrue(w.tool_ready("java", self.root))
            system[0] = (False, "Unable to locate a Java Runtime.")
            self.assertIsNone(w.java_home(self.root))
            self.assertFalse(w.tool_ready("java", self.root))
            d = os.path.join(self.root, "tools", "java-21.0.13.1")
            os.makedirs(os.path.join(d, "Contents", "Home", "bin"))
            self.assertIsNone(w.java_home(self.root))  # a folder that setup didn't finish doesn't count
            w.write_json(os.path.join(d, ".offload-tool.json"), {"sha256": "x"})
            system[0] = (True, "/Library/Java/JavaVirtualMachines/x/Contents/Home")
            self.assertEqual(w.java_home(self.root), os.path.join(d, "Contents", "Home"))
            job = os.path.join(self.root, "job")
            os.mkdir(job)
            env = w.job_env(job, None, self.root)
        self.assertEqual(env["JAVA_HOME"], os.path.join(d, "Contents", "Home"))
        self.assertIn(os.path.join(d, "Contents", "Home", "bin"), env["PATH"].split(":"))

    def test_xcodegen_is_on_a_jobs_path_once_installed(self):
        self.assertFalse(w.tool_ready("xcodegen", self.root))
        d = os.path.join(self.root, "tools", "xcodegen-2.49.1")
        os.makedirs(os.path.join(d, "bin"))
        w.write_json(os.path.join(d, ".offload-tool.json"), {"sha256": "x"})
        self.assertTrue(w.tool_ready("xcodegen", self.root))
        job = os.path.join(self.root, "job")
        os.mkdir(job)
        with mock.patch.object(w, "output", lambda *a, **k: (False, "")):
            path = w.job_env(job, None, self.root)["PATH"].split(":")
        self.assertIn(os.path.join(d, "bin"), path)
        self.assertLess(path.index(os.path.join(d, "bin")), path.index("/usr/bin"))

    def test_colimas_folders_exist_before_even_its_version_check(self):
        self.archive = (b'#!/bin/sh\nfor d in "$COLIMA_HOME" "$LIMA_HOME" "$COLIMA_CACHE_HOME" "$DOCKER_CONFIG"; do\n'
                        b'  [ -d "$d" ] || { echo "missing $d"; exit 1; }\ndone\necho colima version v0.10.3\n')
        self.tool = dict(self.tool, name="colima", version="0.10.3", file="colima", run=["colima"], expect="v0.10.3",
                         sha256=hashlib.sha256(self.archive).hexdigest())
        self.assertFalse(w.archive_state(self.tool, self.root)[0])
        self.assertEqual(os.listdir(self.root), ["tools"])  # nothing is made until it's installed
        self.install()
        self.assertEqual(w.archive_state(self.tool, self.root), (True, "colima version v0.10.3"))

    def test_check_installs_nothing_and_one_failure_does_not_stop_the_rest(self):
        def listed(tool):
            build = {"url": tool["url"], "sha256": tool["sha256"]}
            rest = {k: v for k, v in tool.items() if k not in build}
            return dict(rest, chips={"arm64": build, "x86_64": build})

        tools = {"archives": [listed(dict(self.tool, name="bad", sha256="0" * 64)), listed(self.tool)], "python": "3.12"}
        with mock.patch.object(w, "output", self.output):
            states = [r[1] for r in w.setup(tools, True, self.root)[:3]]
            self.assertEqual(states, ["missing"] * 3)
            self.assertEqual(os.listdir(os.path.join(self.root, "tools")), [])
            states = [r[1] for r in w.setup(tools, False, self.root)[:3]]
            self.assertEqual(states, ["missing", "installed", "missing"])
            self.assertEqual(w.setup(tools, False, self.root)[1][1], "ready")

    def system(self, **answers):
        """system_rows on a Mac that answers like this; anything not named is as a ready Mac would say."""
        said = {"/usr/bin/sw_vers": (True, "27.3"), "/usr/bin/xcodebuild": (True, "Xcode 27.3\nBuild version 27C47"),
                "/usr/bin/xcode-select": (True, "/Applications/Xcode.app/Contents/Developer"),
                "/usr/bin/stat": (True, os.path.basename(os.path.expanduser("~"))),
                "/usr/bin/automationmodetool": (True, "Automation Mode is disabled.\nThis device DOES NOT REQUIRE user "
                                                "authentication to enable Automation Mode.")}
        said.update({"/usr/bin/" + k: v for k, v in answers.items() if k not in ("app", "ios", "desktop")})
        isdir = os.path.isdir
        with mock.patch.object(w, "output", lambda argv, *a, **k: said[argv[0]]), \
                mock.patch.object(w, "tool_ready", lambda need, root: answers.get("ios", True)), \
                mock.patch.object(w, "desktop_running", lambda: answers.get("desktop", False)), \
                mock.patch.object(w, "docker_ready", lambda root: False), \
                mock.patch.object(w.os.path, "isdir", lambda p: answers.get("app", True) if p == w.XCODE_DEV else isdir(p)):
            return {r[0]: r[1:] for r in w.system_rows(self.root)}

    def test_a_ready_mac_needs_only_what_it_really_lacks(self):
        rows = self.system()
        self.assertEqual(rows["xcode"], ["ready", "27.3 (27C47)"])
        self.assertEqual(rows["macos"], ["ready", "27.3"])
        self.assertEqual(rows["docker (colima)"], ["ready", "starts with a Docker job"])
        self.assertEqual([n for n, r in rows.items() if r[0] != "ready"], ["claude token"])  # nothing made one here
        self.assertNotIn("on that mac", rows)
        with open(w.token_path(self.root), "w"):
            pass
        self.assertEqual({r[0] for r in self.system().values()}, {"ready"})

    def test_what_only_a_person_can_do_needs_you_and_names_the_command(self):
        rows = self.system(app=False)
        self.assertEqual(rows["xcode"], ["needs you", "install Xcode from the App Store there, then: setup --here"])
        self.assertEqual(rows["ios"][0], "needs you")
        self.assertNotIn("on that mac", rows)  # nothing to run until Xcode is there
        rows = self.system(**{"xcode-select": (True, "/Library/Developer/CommandLineTools"), "ios": False,
                              "automationmodetool": (True, "Automation Mode is disabled.\nThis device requires user "
                                                     "authentication to enable Automation Mode.")})
        self.assertEqual(rows["xcode"], ["needs you", "Xcode isn't the selected developer folder: setup --here"])
        self.assertEqual(rows["ios"][0], "needs you")
        self.assertIn("setup --here --ui", rows["ui"][1])
        self.assertEqual(rows["on that mac"], ["needs you", w.HERE + " --ios --ui"])
        with mock.patch.object(w, "xcode_steps", lambda root: [(w.FIRST_LAUNCH, ["x"])]):
            rows = self.system()
        self.assertEqual(rows["xcode"], ["ready", "27.3 (27C47); Xcode has components of its own to install (setup --here)"])
        self.assertEqual(rows["ios"][0], "ready")
        self.assertNotIn("on that mac", rows)
        rows = self.system(stat=(True, "root"), desktop=True)
        self.assertEqual(rows["ui"], ["needs you", "nobody is logged in at its screen as this user"])
        self.assertEqual(rows["docker (colima)"][0], "needs you")
        self.assertNotIn("on that mac", rows)

    def here(self, flags, state, tty=True):
        """Runs setup --here on a Mac in this state. Each step that runs fixes what it's for."""
        ran, out = [], io.StringIO()
        fixes = {"-s": "selected", "accept": "licence", "-runFirstLaunch": "launched", "-downloadPlatform": "ios",
                 "enable-automationmode-without-authentication": "ui"}

        def run(command):
            ran.append(" ".join(command))
            fixed = next(v for k, v in fixes.items() if k in command)
            if fixed in state.get("fails", ()):
                return 1
            state[fixed] = True
            return 0

        def output(argv, *a, **k):
            if argv[0] == "/usr/bin/xcode-select":
                return True, w.XCODE_DEV if state.get("selected") else "/Library/Developer/CommandLineTools"
            if argv[1:] == ["-license", "check"]:
                return bool(state.get("licence")), ""
            if argv[1:] == ["-checkFirstLaunchStatus"]:
                return bool(state.get("launched")), ""
            if argv[0] == "/usr/bin/xcodebuild":
                return True, "Xcode 27.3\nBuild version 27C47"
            if argv[0] == "/usr/bin/automationmodetool":
                return True, "This device %s user authentication" % ("DOES NOT REQUIRE" if state.get("ui") else "requires")
            return True, os.path.basename(os.path.expanduser("~")) if argv[0] == "/usr/bin/stat" else "27.3"

        isdir = os.path.isdir
        with mock.patch.object(w, "output", output), mock.patch.object(w, "desktop_running", lambda: False), \
                mock.patch.object(w, "docker_ready", lambda root: False), \
                mock.patch.object(w, "tool_ready", lambda need, root: bool(state.get("ios"))), \
                mock.patch.object(w.os.path, "isdir", lambda p: state.get("app", True) if p == w.XCODE_DEV else isdir(p)):
            code = w.setup_here(["setup", "--here"] + flags, out, self.root, run, tty)
        return code, ran, out.getvalue()

    def test_setup_here_runs_only_the_steps_this_mac_needs_in_order(self):
        with open(w.token_path(self.root), "w"):
            pass
        code, ran, out = self.here(["--ios", "--ui"], {})
        self.assertEqual(ran, ["/usr/bin/sudo -- /usr/bin/xcode-select -s " + w.XCODE_DEV,
                               "/usr/bin/sudo -- /usr/bin/xcodebuild -license accept",
                               "/usr/bin/sudo -- /usr/bin/xcodebuild -runFirstLaunch",
                               "/usr/bin/xcodebuild -downloadPlatform iOS",
                               "/usr/bin/automationmodetool enable-automationmode-without-authentication"])  # it refuses sudo
        self.assertEqual((code, out.splitlines()[-1]), (0, "offload: setup here ready"))
        for step in ran:
            self.assertLess(out.index(step), out.index("macos"))  # each is shown, before the report
        done = {"selected": True, "licence": True, "launched": True, "ios": True, "ui": True}
        self.assertEqual(self.here(["--ios", "--ui"], dict(done))[:2], (0, []))
        code, ran, out = self.here([], {"selected": True, "licence": True})
        self.assertEqual(ran, ["/usr/bin/sudo -- /usr/bin/xcodebuild -runFirstLaunch"])  # no flag, so no iOS or UI step
        self.assertEqual((code, out.splitlines()[-1]), (1, "offload: setup here needs-you"))

    def test_setup_here_stops_at_a_failed_step_and_needs_a_terminal_and_xcode(self):
        code, ran, out = self.here(["--ui"], {"fails": ["licence"]})
        self.assertEqual((code, len(ran)), (1, 2))
        self.assertIn("that failed (exit 1), so setup stopped here", out)
        code, ran, out = self.here([], {}, tty=False)
        self.assertEqual((code, ran), (75, []))
        code, ran, out = self.here(["--ios"], {"app": False})
        self.assertEqual(ran, [])
        self.assertIn("Install it from the App Store", out)
        self.assertIn("claude setup-token", out)  # no token here either
        for bad in (["--force"], ["--ui", "--ui"], ["x"]):
            self.assertEqual(self.here(bad, {})[:2], (2, []))

    def horse(self, flags, mac):
        """Runs setup --here with these flags on a Mac whose Xcode is ready and whose background work is as mac
        says: {"spotlight", "prefs" (what each reads), "power", "disabled", "refuses", "photos", "fails"}."""
        ran, out = [], io.StringIO()
        mac.setdefault("prefs", {}), mac.setdefault("power", {}), mac.setdefault("disabled", set())
        agents = os.path.join(self.root, "agents")
        os.makedirs(agents, exist_ok=True)
        for a in w.WORKHORSE_AGENTS[:-1]:  # the last one is from a macOS this Mac doesn't have
            open(os.path.join(agents, a + ".plist"), "w").close()

        def change(argv):
            argv = [a for a in argv if a != "-currentHost"]
            if argv[0].endswith("mdutil"):
                mac["spotlight"] = argv[-1] == "on"
            elif argv[0].endswith("defaults") and argv[1] == "write":
                mac["prefs"][argv[3]] = "1" if argv[-1] == "true" else "0"
            elif argv[0].endswith("defaults"):
                del mac["prefs"][argv[3]]
            elif argv[0].endswith("pmset"):
                mac["power"].update(dict(zip(argv[2::2], argv[3::2])))
            elif argv[1] in ("disable", "enable") and argv[2].split("/")[-1] not in mac.get("refuses", ()):
                (mac["disabled"].add if argv[1] == "disable" else mac["disabled"].discard)(argv[2].split("/")[-1])

        def run(command):
            ran.append(" ".join(command))
            if any(f in ran[-1] for f in mac.get("fails", ())):
                return 1
            change(command[2:] if command[0] == "/usr/bin/sudo" else command)
            return 0

        def output(argv, *a, **k):
            full, argv = argv, [x for x in argv if x != "-currentHost"]
            if argv[0] == "/usr/bin/mdutil":
                return True, "/:\n\tIndexing %s." % ("enabled" if mac.get("spotlight") else "disabled")
            if argv[0] == "/usr/bin/defaults":
                value = mac["prefs"].get(argv[3])
                return value is not None, value or "The domain/default pair does not exist"
            if argv[0] == "/usr/bin/pmset":
                return True, "AC Power:\n" + "\n".join(" %-20s %s" % kv for kv in dict(mac["power"], sleep="1").items())
            if argv[:2] == ["/bin/launchctl", "print-disabled"]:
                return True, "".join('\t"%s" => disabled\n' % a for a in mac["disabled"]) + '\t"x.fleet" => enabled\n'
            if argv[0] == "/bin/launchctl":
                ran.append(" ".join(full))
                change(argv)
                return argv[1] != "bootout", ""
            if argv[0] == "/usr/bin/xcode-select":
                return True, w.XCODE_DEV
            if argv[0] == "/usr/bin/xcodebuild":
                return True, "Xcode 27.3\nBuild version 27C47"
            if argv[0] == "/usr/bin/automationmodetool":
                return True, "This device DOES NOT REQUIRE user authentication"
            return True, os.path.basename(os.path.expanduser("~")) if argv[0] == "/usr/bin/stat" else "27.3"

        isdir = os.path.isdir
        open(w.token_path(self.root), "w").close()
        with mock.patch.object(w, "output", output), mock.patch.object(w, "desktop_running", lambda: False), \
                mock.patch.object(w, "docker_ready", lambda root: False), mock.patch.object(w, "AGENT_PLISTS", agents), \
                mock.patch.object(w, "tool_ready", lambda need, root: True), \
                mock.patch.object(w, "photo_libraries", lambda: ["x"] if mac.get("photos") else []), \
                mock.patch.object(w.os.path, "isdir", lambda p: True if p == w.XCODE_DEV else isdir(p)):
            code = w.setup_here(["setup", "--here"] + flags, out, self.root, run, True) if flags is not None else None
            rows = {r[0]: r[1:] for r in w.system_rows(self.root)}
        return code, ran, out.getvalue(), rows

    PERSONAL = {"spotlight": True, "power": {"powernap": "1", "standby": "1"},
                "prefs": {"AutomaticDownload": "1", "AutomaticallyInstallMacOSUpdates": "1", "Assistant Enabled": "1"}}

    def personal(self, **more):
        return dict(copy.deepcopy(self.PERSONAL), **more)

    def test_a_mac_is_only_checked_as_a_workhorse_once_it_was_made_one(self):
        code, ran, out, rows = self.horse(None, self.personal())
        self.assertNotIn("workhorse", rows)
        self.assertNotIn("on that mac", rows)
        code, ran, out, rows = self.horse([], self.personal())  # setup --here for something else changes none of it
        self.assertEqual((code, ran), (0, []))
        self.assertNotIn("workhorse", rows)

    def test_workhorse_turns_off_what_is_on_shows_each_step_and_says_what_is_left_to_a_person(self):
        mac = self.personal()
        code, ran, out, rows = self.horse(["--workhorse"], mac)
        user, n = "gui/%d/" % os.getuid(), len(w.WORKHORSE_AGENTS) - 1
        update = "/Library/Preferences/com.apple.SoftwareUpdate"
        self.assertEqual(ran[:8], [
            "/usr/bin/sudo -- /usr/bin/mdutil -a -i off",
            "/usr/bin/sudo -- /usr/bin/defaults write %s AutomaticDownload -bool false" % update,
            "/usr/bin/sudo -- /usr/bin/defaults write %s AutomaticallyInstallMacOSUpdates -bool false" % update,
            "/usr/bin/sudo -- /usr/bin/defaults write /Library/Preferences/com.apple.commerce AutoUpdate -bool false",
            "/usr/bin/defaults write com.apple.assistant.support Assistant Enabled -bool false",  # the user's own
            "/usr/bin/defaults -currentHost write com.apple.controlcenter AirplayRecieverEnabled -bool false",
            "/usr/bin/sudo -- /usr/bin/pmset -a powernap 0 standby 0",
            "/bin/launchctl disable %scom.apple.photoanalysisd" % user])
        self.assertEqual(ran[8], "/bin/launchctl bootout %scom.apple.photoanalysisd" % user)
        self.assertEqual(len(ran), 7 + 2 * n)  # nothing for a helper this macOS doesn't have
        self.assertEqual(mac["disabled"], set(w.WORKHORSE_AGENTS[:-1]))
        for step in ran[:7]:
            self.assertLess(out.index(step), out.index("macos"))
        self.assertIn("keeping %d background helpers from starting" % n, out)
        self.assertIn("turn off Photos, iCloud Drive, Messages", out)  # what nothing can do for them
        self.assertIn("restart this Mac now", out)
        self.assertEqual(rows["workhorse"], ["ready", "macOS's own background work is off"])
        self.assertEqual((code, out.splitlines()[-1]), (0, "offload: setup here ready"))
        self.assertEqual(self.horse(["--workhorse"], mac)[:2], (0, []))  # nothing is done twice

    def test_workhorse_reports_what_macos_refused_or_put_back(self):
        refuses = ("com.apple.photolibraryd", "com.apple.imagent")
        mac = self.personal(refuses=refuses, photos=True)
        code, ran, out, rows = self.horse(["--workhorse"], mac)
        self.assertIn("macOS wouldn't disable: photolibraryd imagent", out)
        self.assertEqual(rows["workhorse"], ["needs you", "2 background helpers still on: setup --here --workhorse; "
                                             "a Photos library is in ~/Pictures"])
        self.assertEqual(rows["on that mac"], ["needs you", w.HERE + " --workhorse"])
        self.assertEqual((code, out.splitlines()[-1]), (1, "offload: setup here needs-you"))
        mac.update(refuses=(), photos=False, spotlight=True)  # as after an update of macOS
        mac["prefs"]["AutomaticallyInstallMacOSUpdates"] = "1"
        mac["power"]["powernap"] = "1"
        rows = self.horse(None, mac)[3]
        self.assertEqual(rows["workhorse"], ["needs you", "Spotlight indexing, automatic macOS updates, Power Nap or "
                                             "standby, 2 background helpers still on: setup --here --workhorse"])
        mac = self.personal(photos=True)
        rows = self.horse(["--workhorse"], mac)[3]
        self.assertEqual(rows["workhorse"], ["needs you", "a Photos library is in ~/Pictures"])
        self.assertNotIn("on that mac", rows)  # the command has nothing left to do

    def test_workhorse_stops_at_a_failed_step_and_is_still_checked(self):
        mac = self.personal(fails=["pmset"])
        code, ran, out, rows = self.horse(["--workhorse"], mac)
        self.assertEqual((code, ran[-1]), (1, "/usr/bin/sudo -- /usr/bin/pmset -a powernap 0 standby 0"))
        self.assertEqual(mac["disabled"], set())
        self.assertEqual(rows["workhorse"][0], "needs you")
        self.assertIn("Power Nap or standby", rows["workhorse"][1])

    def test_workhorse_undo_puts_back_only_what_it_changed(self):
        mac = self.personal(spotlight=False)  # turned off by hand before
        mac["prefs"]["AutoUpdate"] = "0"
        mac["power"]["standby"] = "0"
        mac["disabled"] = {"com.apple.newsd", "com.apple.other"}
        self.horse(["--workhorse"], mac)
        code, ran, out, rows = self.horse(["--workhorse-undo"], mac)
        update = "/Library/Preferences/com.apple.SoftwareUpdate"
        self.assertEqual(ran[:5], [
            "/usr/bin/sudo -- /usr/bin/defaults write %s AutomaticDownload -bool true" % update,
            "/usr/bin/sudo -- /usr/bin/defaults write %s AutomaticallyInstallMacOSUpdates -bool true" % update,
            "/usr/bin/defaults write com.apple.assistant.support Assistant Enabled -bool true",
            "/usr/bin/defaults -currentHost delete com.apple.controlcenter AirplayRecieverEnabled",  # it was never set
            "/usr/bin/sudo -- /usr/bin/pmset -a powernap 1"])
        self.assertEqual(mac["disabled"], {"com.apple.newsd", "com.apple.other"})
        self.assertEqual((mac["spotlight"], mac["prefs"]["AutoUpdate"], mac["power"]["standby"]), (False, "0", "0"))
        self.assertNotIn("AirplayRecieverEnabled", mac["prefs"])
        self.assertNotIn("workhorse", rows)
        self.assertFalse(os.path.exists(w.workhorse_path(self.root)))
        code, ran, out, rows = self.horse(["--workhorse-undo"], mac)
        self.assertEqual((code, ran), (0, []))
        self.assertIn("wasn't made a workhorse", out)

    def test_workhorse_flags(self):
        for bad in (["--workhorse", "--workhorse-undo"], ["--workhorse", "--workhorse"], ["--horse"]):
            code, ran, out, rows = self.horse(bad, self.personal())
            self.assertEqual((code, ran), (2, []))
            self.assertNotIn("workhorse", rows)

    def test_xcode_and_ios_are_checked_by_running_them(self):
        xcode, listed = (True, "Xcode 26.3\nBuild version 17C529"), "== Runtimes ==\n"
        ios = "iOS %s (%s - 23C54) - com.apple.CoreSimulator.SimRuntime.iOS-26-2%s"
        for what, sdk, runtimes, want in (
                ("no runtimes, as on an older Mac", (True, "26.2"), (True, listed), False),
                ("the same version", (True, "26.2"), (True, listed + ios % ("26.2", "26.2", "")), True),
                ("a patch release of it", (True, "26.2"), (True, listed + ios % ("26.2.1", "26.2.1", "")), True),
                ("after a warning, with others", (True, "a warning\n26.2"), (True, listed + "\n".join(
                    (ios % ("18.6", "18.6", ""), ios % ("26.2", "26.2", ""), "watchOS 26.2 (26.2 - 23S303) - x"))), True),
                ("an older one", (True, "26.2"), (True, listed + ios % ("26.1", "26.1", "")), False),
                ("a newer one, as on a newer Mac", (True, "26.2"), (True, listed + ios % ("26.3", "26.3.1", "")), True),
                ("compared as numbers", (True, "26.10"), (True, listed + ios % ("26.9", "26.9", "")), False),
                ("another major version", (True, "26.2"), (True, listed + ios % ("27.4", "27.4", "")), False),
                ("another platform", (True, "26.2"), (True, listed + "watchOS 26.2 (26.2 - 23S303) - x"), False),
                ("unavailable", (True, "26.2"), (True, listed + ios % ("26.2", "26.2", " (unavailable, x)")), False),
                ("the SDK isn't there", (False, "26.2"), (True, listed + ios % ("26.2", "26.2", "")), False),
                ("no version", (True, "error"), (True, listed + ios % ("26.2", "26.2", "")), False),
                ("simctl fails", (True, "26.2"), (False, listed + ios % ("26.2", "26.2", "")), False)):
            def output(argv, root, timeout=30, more=(), keep=400):
                return xcode if "xcodebuild" in argv[0] else sdk if "--sdk" in argv else (runtimes[0], runtimes[1][-keep:])
            with mock.patch.object(w, "output", output):
                self.assertEqual(w.tool_ready("ios", "/x"), want, what)
                self.assertTrue(w.tool_ready("xcode", "/x"))
        for bad in ((False, "xcode-select: error: tool 'xcodebuild' requires Xcode"), (False, "Xcode 26.3"), (True, "")):
            with mock.patch.object(w, "output", lambda *a, **k: bad):
                self.assertFalse(w.tool_ready("xcode", "/x"))
                self.assertFalse(w.tool_ready("ios", "/x"))

    def test_a_major_version_of_xcode_and_on_screen_tests_can_be_asked_for(self):
        said = {"/usr/bin/xcodebuild": (True, "Xcode 27.3\nBuild version 27C47"), "/usr/bin/sw_vers": (True, "27.3"),
                "/usr/bin/stat": (True, os.path.basename(os.path.expanduser("~"))),
                "/usr/bin/automationmodetool": (True, "This device DOES NOT REQUIRE user authentication to enable it.")}
        with mock.patch.object(w, "output", lambda argv, *a, **k: said[argv[0]]):
            self.assertEqual([w.tool_ready(n, "/x") for n in ("xcode-27", "xcode-26", "xcode-2", "xcode-27.3", "ui")],
                             [True, False, False, False, True])
            self.assertEqual(w.has(["node", "xcode-27"], "/x"), {"xcode": "27.3 (27C47)", "macos": "27.3"})
            self.assertEqual(w.has(["node", "java"], "/x"), {})
            said["/usr/bin/automationmodetool"] = (True, "This device requires user authentication to enable it.")
            self.assertFalse(w.tool_ready("ui", "/x"))
            said["/usr/bin/xcodebuild"] = (False, "xcode-select: error: tool 'xcodebuild' requires Xcode")
            self.assertFalse(w.tool_ready("xcode-27", "/x"))
            self.assertEqual(w.has(["ios"], "/x"), {"xcode": None, "macos": "27.3"})

    def test_pinned_tools_are_complete(self):
        with open(os.path.join(os.path.dirname(remote.WORKER), "tools.json")) as f:
            tools = json.load(f)
        hashes = []
        for listed in tools["archives"]:
            universal = set(listed["chips"]) == {"universal"}
            self.assertTrue(universal or set(listed["chips"]) == {"x86_64", "arm64"}, listed["name"])
            for name in ("x86_64", "arm64"):
                t = w.for_chip(listed, name)
                w.archive_dir(t, "/")
                self.assertNotIn("chips", t)
                self.assertRegex(t["sha256"], r"\A[0-9a-f]{64}\Z")
                self.assertTrue(t["url"].startswith("https://"))
                self.assertIn(t["version"], t["url"])
                wrong = ("arm64", "aarch64") if name == "x86_64" else ("x86_64", "x64", "amd64")
                self.assertFalse([x for x in wrong if x in t["url"]], t["url"])
                if not universal or name == "arm64":
                    hashes.append(t["sha256"])
        self.assertEqual(len(hashes), len(set(hashes)))
        self.assertEqual({t["name"] for t in tools["archives"]},
                         {"node", "go", "uv", "java", "xcodegen", "lima", "colima", "docker", "claude"})

    def test_the_real_chip_is_used_and_a_missing_build_is_refused(self):
        for answer, name in (((True, "1"), "arm64"), ((True, "0"), "x86_64"), ((False, "unknown oid"), "x86_64")):
            with mock.patch.object(w, "output", lambda *a, **k: answer):
                self.assertEqual(w.chip(), name)
        both = {"name": "x", "chips": {"universal": {"url": "u", "sha256": "s"}}}
        self.assertEqual([w.for_chip(both, c)["url"] for c in ("arm64", "x86_64")], ["u", "u"])
        with self.assertRaisesRegex(w.Refused, "no pinned build for arm64"):
            w.for_chip({"name": "x", "chips": {"x86_64": {"url": "u", "sha256": "s"}}}, "arm64")


class Docker(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = os.path.realpath(t.name)
        for path in ("tools/colima-1/colima", "tools/lima-1/.offload-tool.json"):
            os.makedirs(os.path.dirname(os.path.join(self.root, path)))
            with open(os.path.join(self.root, path), "w"):
                pass
        self.ran, self.ready, self.desktop = [], False, False

        def run(program, args, root):
            self.assertTrue(os.path.isdir(w.colima_env(root)["COLIMA_HOME"]))
            self.ran.append(args[0])
            self.ready = args[0] == "start"

        # Whether this Mac has a docker client of its own must not matter.
        for patch in (mock.patch.object(w, "DOCKER", "/bin/sh"),
                      mock.patch.object(w, "run_colima", run), mock.patch.object(w, "docker_ready", lambda r: self.ready),
                      mock.patch.object(w, "docker", lambda *a: (self.ready, "info")),
                      mock.patch.object(w, "desktop_running", lambda: self.desktop)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_mac_without_docker_uses_the_pinned_client_and_one_with_it_keeps_its_own(self):
        d = os.path.join(self.root, "tools", "docker-29.10.2")
        with mock.patch.object(w, "DOCKER", os.path.join(self.root, "none", "docker")):
            self.assertEqual(w.cant_start_colima(self.root), "it has no docker command (offload setup)")
            with self.assertRaisesRegex(w.Refused, "no docker command"):
                w.control_docker("start", self.root)
            os.mkdir(d)
            w.write_json(os.path.join(d, ".offload-tool.json"), {"sha256": "x"})
            with open(os.path.join(d, "docker"), "w"):
                pass
            self.assertEqual(w.docker_program(self.root), os.path.join(d, "docker"))
            self.assertEqual(w.cant_start_colima(self.root), "")
        self.assertEqual(w.colima_env(self.root)["PATH"].split(":")[-1], d)  # Colima looks for docker on its PATH
        own = os.path.join(self.root, "docker")
        with open(own, "w"):
            pass
        with mock.patch.object(w, "DOCKER", own):
            self.assertEqual(w.docker_program(self.root), own)

    def test_start_stop_and_status(self):
        self.assertFalse(w.control_docker("status", self.root)["running"])
        self.assertFalse(os.path.exists(os.path.join(self.root, "c")))
        for action in ("start", "start", "stop"):
            w.control_docker(action, self.root)
        self.assertEqual(self.ran, ["start", "stop"])
        with self.assertRaises(w.Refused):
            w.control_docker("delete", self.root)

    def test_never_starts_beside_docker_desktop_or_stops_under_a_job(self):
        self.desktop = True
        with self.assertRaisesRegex(w.Refused, "Docker Desktop is running"):
            w.control_docker("start", self.root)
        with open(os.path.join(self.root, "docker.lock"), "a") as f:
            w.fcntl.flock(f, w.fcntl.LOCK_EX)
            for action in ("start", "stop"):
                with self.assertRaisesRegex(w.Refused, "a Docker job is running"):
                    w.control_docker(action, self.root)
        self.assertEqual(self.ran, [])

    def test_everything_stays_in_our_folder(self):
        env = w.colima_env("/Users/someone/offload")
        for name in ("COLIMA_HOME", "LIMA_HOME", "COLIMA_CACHE_HOME", "DOCKER_CONFIG"):
            self.assertTrue(env[name].startswith("/Users/someone/offload/"))
        self.assertLess(len(env["LIMA_HOME"] + "/colima-offload/ssh.sock.1234567890123456"), 104)
        args = w.colima_start_args("/r")
        for flag in ("--activate=false", "--ssh-config=false", "--network-address=false", "--ssh-agent=false"):
            self.assertIn(flag, args)
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "--mount"], ["/r/work:w"])

    def test_left_over_containers_are_named(self):
        old, new = {"a": ["x", "exited"]}, {"a": ["x", "exited"], "b" * 64: ["new", "exited"]}
        self.assertEqual(w.left_over(old, old), "")
        self.assertEqual(w.left_over(old, new), "containers left over: new (bbbbbbbbbbbb)")
        self.assertEqual(w.still_active(old, new), "")

    def test_the_container_list_keeps_names_and_states_but_not_errors(self):
        for code, text, want in ((0, b"a running one\nb exited two\n", {"a": ["one", "running"], "b": ["two", "exited"]}),
                                 (0, b"", {}), (1, b"a running one\n", None), (None, b"", None), (0, b"odd\n", None),
                                 (0, b"\xff running x\n", None)):
            def helper(argv, env, timeout, errors=True):
                self.assertEqual((errors, argv[-1]), (False, "{{.ID}} {{.State}} {{.Names}}"))
                return code, text
            with mock.patch.object(w, "run_helper", helper):
                self.assertEqual(w.container_ids("/r"), want)


class Settle(unittest.TestCase):
    def wait(self, before, *lists):
        lists, self.now, self.said = list(lists), 0, []

        def sleep(seconds):
            self.now += seconds

        with mock.patch.object(w, "container_ids", lambda root: lists.pop(0) if len(lists) > 1 else lists[0]), \
                mock.patch.object(w, "steady", lambda: self.now), mock.patch.object(w.time, "sleep", sleep), \
                mock.patch.object(w, "set_phase", lambda d, name, why="": self.said.append(why)):
            return w.wait_for_containers("/d", before, "/r")

    def test_waits_for_containers_that_remove_themselves_and_reports_stopped_ones(self):
        ryuk, mine = {"a": ["ryuk", "running"]}, {"b": ["mine", "exited"]}
        self.assertEqual((self.wait({}, {}), self.now), ("", 0))
        self.assertEqual((self.wait({}, ryuk, ryuk, {}), self.now, self.said), ("", 2, [""]))
        self.assertEqual((self.wait({}, dict(ryuk, **mine), mine), self.now), ("containers left over: mine (b)", w.SETTLE))

    def test_waits_as_long_as_it_takes_for_active_ones_and_says_why_once(self):
        busy = {"a": ["db", "running"]}
        self.assertEqual((self.wait({}, *([busy] * 100 + [None] * 5 + [{}])), self.now), ("", 105))
        self.assertEqual([("db (a)" in s, "can't be listed" in s) for s in self.said],
                         [(False, False), (True, False), (False, True)])


class Remote(unittest.TestCase):
    """The real bootstrap and worker, run here under a temporary home instead of over ssh."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.home = os.path.realpath(t.name)
        self.calls = []

        def popen(machine, argv, **kw):  # through the entry script, as over the pair's key
            self.calls.append(argv[1])
            env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": " ".join(shlex.quote(a) for a in argv)}
            return subprocess.Popen(["/usr/bin/python3", "-I", ENTRY], env=env, **kw)

        for patch in (mock.patch.object(remote.transport, "popen", popen),
                      mock.patch.object(remote.local, "QUIET", os.path.join(self.home, "quiet.json"))):
            patch.start()
            self.addCleanup(patch.stop)
        self.request = {"key": "c" * 16, "rel": "projects/app", "manifest": {}}

    def test_installs_once_and_replaces_a_changed_worker(self):
        self.assertEqual(remote.call("m", "plan", self.request)["need"], [])
        remote.call("m", "plan", self.request)
        self.assertEqual(self.calls, ["run", "install", "run", "run"])
        d = os.path.join(self.home, "offload/bin")
        with open(os.path.join(d, os.listdir(d)[0]), "a") as f:
            f.write("raise SystemExit('changed')\n")
        self.calls.clear()
        remote.call("m", "plan", self.request)
        self.assertEqual(self.calls, ["run", "install", "run"])

    def test_quiet_periods_stop_everything_but_cancel(self):
        remote.local.add_quiet(0, None, "none", "me", "test", remote.local.QUIET)
        with self.assertRaises(remote.local.Quiet):
            remote.call("m", "plan", self.request)
        self.assertEqual(self.calls, [])
        self.assertEqual(remote.call("m", "cancel", {"job": "0" * 12})["job"]["state"], "missing")

    def test_light_periods_limit_the_size_of_copies(self):
        remote.local.add_quiet(0, None, "light", "me", "test", remote.local.QUIET)
        remote.call("m", "plan", self.request)
        with self.assertRaises(remote.local.Quiet):
            remote.call("m", "plan", self.request, b"x" * (remote.local.LIGHT_BYTES + 1))

    def test_no_answer_is_lost_not_refused(self):
        with mock.patch.object(remote, "run", lambda *a: (255, b"", "closed")), self.assertRaises(remote.Lost):
            remote.call("m", "plan", self.request)

    def test_refusals_come_back_as_failures(self):
        with self.assertRaisesRegex(remote.Failed, "unsafe path"):
            remote.call("m", "plan", dict(self.request, rel="../x"))


if __name__ == "__main__":
    unittest.main()
