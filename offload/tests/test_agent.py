"""Agent jobs, with a stand-in Claude: the worker builds Claude's command, checks how it started, and brings back a
report and a patch. Nothing here runs the real Claude; the live checks do."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

import worker as w
from tests.test_jobs import LIMITS, REL, START

TOKEN = "sk-ant-oat01-" + "T0k3n" * 12
KEY = "b" * 16

# Says how it started (as Claude does), changes the copy as the prompt asks, then reports.
STAND_IN = r"""#!/usr/bin/python3 -I
import json, os, sys, time
prompt = sys.stdin.read()
here = os.environ.get("STAND_IN_RECORD")
with open(os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "called.json"), "w") as f:
    json.dump({"argv": sys.argv, "cwd": os.getcwd(), "prompt": prompt,
               "token": os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"), "autoupdate": os.environ.get("DISABLE_AUTOUPDATER"),
               "env": {k: os.environ.get(k) for k in ("GOMODCACHE", "GOCACHE", "npm_config_cache", "GOENV",
                                                       "GRADLE_USER_HOME", "MAVEN_OPTS", "npm_config_userconfig",
                                                       "GOPROXY")}}, f)
def say(m):
    print(json.dumps(m), flush=True)
init = {"type": "system", "subtype": "init", "claude_code_version": "2.1.333", "permissionMode": "acceptEdits",
        "sandbox_enabled": True, "mcp_servers": [], "tools": ["Read", "Edit", "Write", "Bash", "Glob", "Grep",
        "WebSearch", "WebFetch"]}
if "sandbox off" in prompt:
    init["sandbox_enabled"] = False
# Like Claude's Bash tool: each command in a process group of its own. With "deep", that command starts another in a
# group of its own too; with "forks", it keeps starting short-lived children. Their ids go in pids.txt.
if "detach" in prompt:
    pids = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "pids.txt")
    def detached(depth):
        if os.fork() == 0:
            os.setsid()
            with open(pids, "a") as f:
                f.write("%d\n" % os.getpid())
            if depth:
                detached(depth - 1)
            end = time.time() + 60  # if a test fails, nothing is left running for long
            while time.time() < end:
                if "forks" in prompt and os.fork() == 0:
                    time.sleep(0.2)
                    os._exit(0)
                time.sleep(0.01)
            os._exit(0)
    detached(1 if "deep" in prompt else 0)
    while sum(1 for _ in open(pids)) < (2 if "deep" in prompt else 1) if os.path.exists(pids) else True:
        time.sleep(0.01)
if "no init" not in prompt:
    say({"type": "system", "subtype": "hook_started"})
    say(init)
say({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit",
     "input": {"file_path": "a.txt"}}]}})
if "change" in prompt:
    with open("a.txt", "a") as f:
        f.write("more\n")
    os.remove("gone.txt")
    with open("new.txt", "w") as f:
        f.write("new\n")
    with open("blob.bin", "wb") as f:
        f.write(bytes(range(256)))
    os.makedirs("__pycache__", exist_ok=True)
    with open("__pycache__/a.cpython-312.pyc", "wb") as f:
        f.write(b"built")
if "leak" in prompt:
    print("the token is " + os.environ["CLAUDE_CODE_OAUTH_TOKEN"], flush=True)
    say({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Bash",
         "input": {"command": "echo " + os.environ["CLAUDE_CODE_OAUTH_TOKEN"]}}]}})
if "wait" in prompt:
    while not os.path.exists(os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "go")):
        time.sleep(0.05)
say({"type": "result", "subtype": "success", "is_error": False, "num_turns": 3, "total_cost_usd": 0.12,
     "duration_ms": 1500, "result": "I changed a.txt and added new.txt."})
"""


def alive(pid):
    """Running, and not a zombie."""
    p = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(pid)], stdout=subprocess.PIPE, text=True)
    return p.returncode == 0 and not p.stdout.strip().startswith("Z")


class Agents(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = os.path.realpath(t.name)
        self.count, self.started = 0, []
        self.addCleanup(self.stop_all)
        self.tool = os.path.join(self.root, "tools", "claude-" + w.AGENT_CLAUDE)
        os.makedirs(self.tool)
        with open(os.path.join(self.tool, "claude"), "w") as f:
            f.write(STAND_IN)
        os.chmod(os.path.join(self.tool, "claude"), 0o755)
        w.write_json(os.path.join(self.tool, ".offload-tool.json"), {"sha256": "x"})
        self.write_token(TOKEN)
        self.src = os.path.join(self.root, "work", KEY, REL)
        os.makedirs(self.src)
        for name, text in (("a.txt", "a\n"), ("gone.txt", "bye\n"), ("CLAUDE.md", "rules\n")):
            with open(os.path.join(self.src, name), "w") as f:
                f.write(text)
        self.original = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.original)
        shutil.copytree(self.src, self.original, dirs_exist_ok=True)

    def write_token(self, text, mode=0o600):
        path = os.path.join(self.root, w.TOKEN)
        with open(path, "w") as f:
            f.write(text + "\n")
        os.chmod(path, mode)

    def stop_all(self):
        open(os.path.join(self.tool, "go"), "w").close()
        for job in self.started:
            w.cancel(job, self.root)
        for job in self.started:
            self.wait(job)

    def start(self, prompt="do it", budget=1.5, model="claude-sonnet-5-5", **kw):
        self.count += 1
        job = "%012x" % self.count
        req = dict({"job": job, "key": KEY, "rel": REL, "sub": "", "argv": [], "manifest": {}, "parents": {},
                    "user": {}, "needs": [], "limits": LIMITS, "timeout": 600, "outputs": [], "node": None, "info": {},
                    "agent": {"prompt": prompt, "budget": budget, "model": model}}, **kw)
        p = subprocess.run([sys.executable, "-c", START], input=json.dumps([req, self.root, {}]).encode(),
                           stdout=subprocess.PIPE, timeout=30)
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

    def run_agent(self, prompt="do it", **kw):
        return self.wait(self.start(prompt, **kw)["job"])

    def job_file(self, job, *parts):
        return os.path.join(self.root, "jobs", job, *parts)

    def read(self, path, mode="r"):
        with open(path, mode) as f:
            return f.read()

    def called(self):
        return json.loads(self.read(os.path.join(self.tool, "called.json")))

    def everything_saved(self, job):
        """Every file the job left, as bytes."""
        out = b""
        for folder, _, names in os.walk(self.job_file(job)):
            for n in names:
                out += self.read(os.path.join(folder, n), "rb")
        return out

    def test_the_report_and_patch_come_back_and_the_patch_applies_to_the_copy_as_it_arrived(self):
        r = self.run_agent("please change things")
        self.assertEqual((r["state"], r["exit"]), ("passed", 0), r)
        outs = self.job_file(r["job"], "outputs", "agent")
        self.assertEqual(sorted(os.listdir(outs)), sorted(w.AGENT_FILES))
        self.assertEqual(self.read(os.path.join(outs, "report.md")), "I changed a.txt and added new.txt.")
        changed = self.read(os.path.join(outs, "changed.txt")).split("\n")
        self.assertEqual(sorted(l for l in changed if l), ["A\tblob.bin", "A\tnew.txt", "D\tgone.txt", "M\ta.txt"])
        summary = json.loads(self.read(os.path.join(outs, "agent.json")))
        self.assertEqual((summary["outcome"], summary["cost"], summary["changed"]), ("success", 0.12, 4))
        patch = os.path.join(outs, "agent.patch")
        subprocess.run(["git", "init", "-q"], cwd=self.original, check=True)
        subprocess.run(["git", "apply", "--check", patch], cwd=self.original, check=True)
        subprocess.run(["git", "apply", patch], cwd=self.original, check=True)
        self.assertEqual(self.read(os.path.join(self.original, "a.txt")), "a\nmore\n")
        self.assertEqual(self.read(os.path.join(self.original, "blob.bin"), "rb"), bytes(range(256)))
        self.assertFalse(os.path.exists(os.path.join(self.original, "gone.txt")))
        self.assertIn("agent: Edit a.txt", w.log_tail(r["job"], 100, self.root))

    def test_claude_gets_the_prompt_on_stdin_the_token_in_its_env_and_a_fixed_command(self):
        r = self.run_agent("a secret prompt")
        c = self.called()
        self.assertEqual((c["prompt"], c["token"], c["autoupdate"]), ("a secret prompt", TOKEN, "1"))
        self.assertEqual(os.path.realpath(c["cwd"]), os.path.realpath(self.src))
        argv = c["argv"]
        self.assertNotIn("a secret prompt", " ".join(argv))
        for flag, value in (("--setting-sources", ""), ("--permission-mode", "acceptEdits"),
                            ("--max-budget-usd", "1.50"), ("--model", "claude-sonnet-5-5"),
                            ("--tools", ",".join(w.AGENT_TOOLS)), ("--mcp-config", '{"mcpServers": {}}')):
            self.assertEqual(argv[argv.index(flag) + 1], value, flag)
        self.assertIn("--strict-mcp-config", argv)
        # The job's own record holds neither the prompt nor the token.
        record = self.read(self.job_file(r["job"], "job.json"))
        self.assertNotIn("a secret prompt", record)
        self.assertNotIn(TOKEN, record)

    def test_the_settings_close_secrets_and_other_workspaces_and_allow_only_package_sites(self):
        other = os.path.join(self.root, "work", "c" * 16)
        os.makedirs(other)
        r = self.run_agent()
        s = json.loads(self.read(self.job_file(r["job"], "agent", "settings.json")))
        box = s["sandbox"]
        self.assertEqual((box["enabled"], box["failIfUnavailable"], box["allowUnsandboxedCommands"]), (True, True, False))
        self.assertEqual(box["network"]["allowedDomains"], list(w.PACKAGE_SITES))
        home = os.path.realpath(os.path.expanduser("~"))
        for p in (os.path.join(home, ".ssh"), os.path.join(home, "Library/Keychains"),
                  os.path.join(self.root, w.TOKEN), os.path.join(self.root, "leaders"), os.path.join(self.root, "work"), os.path.join(self.root, "jobs")):
            self.assertIn(p, box["filesystem"]["denyRead"])
        # Claude's own tools: deny rules win, so none may cover the copy; other workspaces and jobs are closed.
        for p in (os.path.join(home, ".ssh"), os.path.join(self.root, w.TOKEN), other, os.path.join(self.root, "jobs")):
            self.assertIn("Read(/%s/**)" % p, s["permissions"]["deny"])
        for rule in s["permissions"]["deny"]:
            if rule.startswith("Read("):
                path = rule[len("Read(/"):-1].removesuffix("/**")
                self.assertFalse(self.src == path or self.src.startswith(path + "/"), rule)
        cache = os.path.join(self.root, w.AGENT_CACHE)
        # The whole home folder is closed to commands, and only what they need is opened again.
        self.assertIn(os.path.realpath(home), box["filesystem"]["denyRead"])
        self.assertEqual(box["filesystem"]["allowRead"],
                         [self.src, self.job_file(r["job"], "tmp"), os.path.join(self.root, "tools"), cache,
                          os.path.join(os.path.realpath(home), w.AGENT_JAVA)])
        self.assertEqual(box["filesystem"]["allowWrite"], [self.src, self.job_file(r["job"], "tmp"), cache])
        self.assertIn(os.path.join(self.src, ".claude"), box["filesystem"]["denyWrite"])
        self.assertIn("Edit(/%s/.claude/**)" % self.src, s["permissions"]["deny"])
        self.assertIn("WebFetch(domain:docs.python.org)", s["permissions"]["allow"])
        self.assertFalse([a for a in s["permissions"]["allow"] if a in ("WebFetch", "Bash", "Edit", "Write")])

    def test_tools_keep_their_caches_where_commands_can_reach_them(self):
        self.run_agent()
        env, cache = self.called()["env"], os.path.join(self.root, w.AGENT_CACHE)
        for name in ("GOMODCACHE", "GOCACHE", "npm_config_cache", "GRADLE_USER_HOME"):
            self.assertTrue(env[name].startswith(cache + "/"), name)
            self.assertTrue(os.path.isdir(env[name]), name)
        self.assertEqual((env["GOENV"], env["npm_config_userconfig"]), ("off", os.devnull))
        self.assertIn("-Dmaven.repo.local=" + cache, env["MAVEN_OPTS"])
        self.assertEqual(env["GOPROXY"], "off")  # inside the sandbox; the worker downloads first

    def fake_go(self, fail_in=None):
        """A stand-in go on PATH that records each call and its Go settings."""
        bin_dir = os.path.join(self.root, "fakebin")
        os.makedirs(bin_dir, exist_ok=True)
        record = os.path.join(bin_dir, "calls.jsonl")
        with open(os.path.join(bin_dir, "go"), "w") as f:
            f.write("#!/usr/bin/python3 -I\nimport json, os, sys\n"
                    "keys = ('GOPROXY', 'GOSUMDB', 'GOVCS', 'GOTOOLCHAIN', 'GOPRIVATE', 'GONOSUMDB', 'GOMODCACHE')\n"
                    "with open(%r, 'a') as f:\n"
                    "    f.write(json.dumps({'argv': sys.argv[1:], 'env': {k: os.environ.get(k) for k in keys}}) + '\\n')\n"
                    "if %r and sys.argv[2].endswith(%r):\n"
                    "    print('go: example.com/x@v1: not found'); sys.exit(1)\n" % (record, fail_in, fail_in or "-"))
        os.chmod(os.path.join(bin_dir, "go"), 0o755)
        return bin_dir, record

    def test_go_modules_come_from_the_proxy_before_claude_starts(self):
        for rel in ("", "tools/gen", "vendor/x", "a/testdata/y", "node_modules/z", ".hidden/q"):
            os.makedirs(os.path.join(self.src, rel), exist_ok=True)
            with open(os.path.join(self.src, rel, "go.mod"), "w") as f:
                f.write("module example.com/m\n")
        bin_dir, record = self.fake_go(fail_in="tools/gen")
        old = os.environ["PATH"]
        os.environ["PATH"] = bin_dir + ":" + old
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        lines = w.fetch_go_modules(self.src, time.time() + 600)
        self.assertEqual(lines[0], ".: downloaded")
        self.assertTrue(lines[1].startswith("tools/gen: failed: go: example.com/x@v1: not found"), lines)
        self.assertEqual(len(lines), 2)  # vendored, test, dependency and hidden folders are skipped
        calls = [json.loads(l) for l in self.read(record).splitlines()]
        self.assertEqual([c["argv"] for c in calls], [["-C", self.src + "/.", "mod", "download"],
                                                      ["-C", self.src + "/tools/gen", "mod", "download"]])
        for c in calls:
            self.assertEqual((c["env"]["GOPROXY"], c["env"]["GOSUMDB"], c["env"]["GOVCS"], c["env"]["GOTOOLCHAIN"],
                              c["env"]["GOPRIVATE"], c["env"]["GONOSUMDB"]),
                             ("https://proxy.golang.org", "sum.golang.org", "*:off", "local", "", ""))
        self.assertEqual(w.fetch_go_modules(self.src, time.time() + 10), [".: not downloaded, no time left",
                                                                         "tools/gen: not downloaded, no time left"])

    def test_without_go_mod_or_go_nothing_is_downloaded(self):
        self.assertEqual(w.fetch_go_modules(self.src, time.time() + 600), ["no Go modules to download"])
        with open(os.path.join(self.src, "go.mod"), "w") as f:
            f.write("module example.com/m\n")
        old = os.environ["PATH"]
        os.environ["PATH"] = os.path.join(self.root, "nothing-here")
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        self.assertEqual(w.fetch_go_modules(self.src, time.time() + 600),
                         ["Go isn't installed, so no modules were downloaded"])

    def test_the_go_download_is_recorded_and_not_in_the_patch(self):
        r = self.run_agent()
        summary = json.loads(self.read(self.job_file(r["job"], "outputs", "agent", "agent.json")))
        self.assertEqual(summary["go"], ["no Go modules to download"])
        self.assertIn("agent: Go modules: no Go modules to download", w.log_tail(r["job"], 100, self.root))

    def test_build_output_stays_out_of_the_patch(self):
        r = self.run_agent("change")
        changed = self.read(self.job_file(r["job"], "outputs", "agent", "changed.txt"))
        self.assertIn("new.txt", changed)
        self.assertNotIn("__pycache__", changed)

    def test_the_rules_carry_the_instructions_claude_would_load(self):
        r = self.run_agent()
        rules = self.read(self.job_file(r["job"], "agent", "rules.md"))
        self.assertTrue(rules.startswith("You are a remote agent."))
        self.assertIn("# Instructions from the copy's CLAUDE.md\n\nrules", rules)

    def test_instructions_come_from_home_then_the_copy_down_to_the_folder(self):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        os.makedirs(os.path.join(home, ".claude", "rules"))
        os.makedirs(os.path.join(self.src, "sub", "deeper"))
        for path, text in ((os.path.join(home, ".claude", "CLAUDE.md"), "global"),
                           (os.path.join(home, ".claude", "rules", "b.md"), "rule b"),
                           (os.path.join(home, ".claude", "rules", "a.md"), "rule a"),
                           (os.path.join(home, ".claude", "rules", "skip.txt"), "not markdown"),
                           (os.path.join(self.src, "sub", "CLAUDE.md"), "sub rules"),
                           (os.path.join(self.src, "sub", "deeper", "CLAUDE.md"), "below the folder")):
            with open(path, "w") as f:
                f.write(text)
        os.symlink(os.path.join(home, ".claude", "CLAUDE.md"), os.path.join(home, ".claude", "rules", "link.md"))
        with open(os.path.join(home, ".claude", "rules", "big.md"), "w") as f:
            f.write("x" * (w.MAX_INSTRUCTIONS + 1))
        text = w.agent_instructions(os.path.join(home, ".claude"), self.src, "sub")
        order = [text.index(t) for t in ("global", "rule a", "rule b", "\nrules", "sub rules")]
        self.assertEqual(order, sorted(order))
        for left_out in ("not markdown", "below the folder", "x" * 100, "link.md"):
            self.assertNotIn(left_out, text)
        self.assertEqual(w.agent_instructions(home + "-none", os.path.join(self.root, "empty"), ""), "")

    def test_the_token_never_reaches_the_log_or_results(self):
        r = self.run_agent("leak it")
        self.assertEqual(r["state"], "passed", r)
        self.assertEqual(self.called()["token"], TOKEN)
        self.assertNotIn(TOKEN.encode(), self.everything_saved(r["job"]))
        self.assertIn("[token]", w.log_tail(r["job"], 100, self.root))

    def test_a_claude_that_starts_without_its_sandbox_is_stopped(self):
        r = self.run_agent("sandbox off, then change")
        self.assertEqual(r["state"], "failed")
        self.assertIn("sandbox is off", self.read(self.job_file(r["job"], "outputs", "agent", "report.md")))
        self.assertIn("stopped: Claude's sandbox is off", w.log_tail(r["job"], 100, self.root))

    def test_the_report_says_it_was_stopped_even_if_claude_finished_first(self):
        done = {"subtype": "success", "result": "I changed a.txt."}
        self.assertEqual(w.report_text(done, None), "I changed a.txt.")
        text = w.report_text(done, "Claude's sandbox is off")
        self.assertTrue(text.startswith("**This job was stopped: Claude's sandbox is off.**"), text)
        self.assertIn("I changed a.txt.", text)
        self.assertEqual(w.report_text(None, "Claude's sandbox is off"), "Claude gave no report (Claude's sandbox is off).\n")
        self.assertEqual(w.report_text({"subtype": "error_max_turns"}, None), "Claude gave no report (error_max_turns).\n")

    def test_a_claude_that_doesnt_say_how_it_started_is_stopped(self):
        r = self.run_agent("no init")
        self.assertEqual(r["state"], "failed")
        self.assertIn("didn't say how it started", w.log_tail(r["job"], 100, self.root))

    def test_check_init_refuses_anything_unexpected(self):
        good = {"claude_code_version": w.AGENT_CLAUDE, "permissionMode": w.AGENT_MODE, "sandbox_enabled": True,
                "mcp_servers": [], "tools": list(w.AGENT_TOOLS)}
        self.assertIsNone(w.check_init(good))
        for change in ({"claude_code_version": "2.1.334"}, {"permissionMode": "bypassPermissions"},
                       {"sandbox_enabled": None}, {"mcp_servers": [{"name": "x"}]},
                       {"tools": list(w.AGENT_TOOLS) + ["Task"]}, {"tools": ["Read"]}):
            self.assertIsNotNone(w.check_init(dict(good, **change)), change)

    def detached_pids(self):
        with open(os.path.join(self.tool, "pids.txt")) as f:
            return [int(line) for line in f]

    def assert_all_gone(self, pids, seconds=5):
        """Each process has ended. A zombie counts as ended; its parent is launchd, which reaps it."""
        end = time.time() + seconds
        left = list(pids)
        while left and time.time() < end:
            left = [pid for pid in left if alive(pid)]
            time.sleep(0.05)
        self.assertEqual(left, [], "still running")

    def test_cancelling_ends_the_commands_claude_started_in_groups_of_their_own(self):
        job = self.start("detach deep, then wait")["job"]
        while not os.path.exists(os.path.join(self.tool, "pids.txt")) or len(self.detached_pids()) < 2:
            time.sleep(0.05)
        pids = self.detached_pids()
        w.cancel(job, self.root)
        self.assertEqual(self.wait(job)["state"], "cancelled")
        self.assert_all_gone(pids)
        # The group is killed soon after, so no patch is made that could be cut off part way.
        self.assertFalse(os.path.exists(self.job_file(job, "outputs", "agent", "agent.patch")))
        self.assertIn("no patch was made", w.log_tail(job, 100, self.root))

    def test_a_claude_stopped_by_the_worker_leaves_nothing_running(self):
        r = self.run_agent("detach, then sandbox off")
        self.assertEqual(r["state"], "failed")
        self.assert_all_gone(self.detached_pids())

    def test_commands_that_keep_forking_are_ended_too(self):
        job = self.start("detach deep forks, then wait")["job"]
        while not os.path.exists(os.path.join(self.tool, "pids.txt")) or len(self.detached_pids()) < 2:
            time.sleep(0.05)
        w.cancel(job, self.root)
        self.assertEqual(self.wait(job)["state"], "cancelled")
        self.assert_all_gone(self.detached_pids())
        self.assertNotIn("ending its processes", w.status(job, self.root).get("phase", ""))

    def test_only_one_agent_at_a_time(self):
        first = self.start("wait")
        self.assertEqual(first["state"], "running")
        second = self.start("do it", key="c" * 16)
        self.assertEqual(second["state"], "refused")
        self.assertIn("already running an agent", second["note"])
        open(os.path.join(self.tool, "go"), "w").close()
        self.assertEqual(self.wait(first["job"])["state"], "passed")

    def test_bad_requests_are_refused_before_anything_runs(self):
        for kw, why in (({"argv": ["/bin/echo"]}, "can't also send a command"),
                        ({"outputs": ["x"]}, "report and patch"),
                        ({"needs": ["docker"]}, "can't use Docker"),
                        ({"timeout": 240}, "time limit"),
                        ({"budget": 0}, "budget"), ({"budget": 25}, "budget"), ({"budget": True}, "budget"),
                        ({"model": "gpt"}, "model"),
                        ({"prompt": " "}, "prompt"), ({"prompt": "x" * (w.MAX_PROMPT + 1)}, "prompt")):
            prompt, budget, model = kw.pop("prompt", "do it"), kw.pop("budget", 1), kw.pop("model", "claude-sonnet-5-5")
            r = self.start(prompt, budget, model, **kw)
            self.assertEqual(r["state"], "refused", kw)
            self.assertIn(why, r["note"], kw)
        self.assertFalse(os.path.exists(os.path.join(self.tool, "called.json")))

    def test_the_token_must_be_a_private_file_holding_a_token(self):
        self.write_token(TOKEN, 0o644)
        self.assertIn("only this user can read", self.start()["note"])
        self.write_token("not a token at all!")
        self.assertIn("doesn't hold a token", self.start()["note"])
        os.remove(os.path.join(self.root, w.TOKEN))
        os.symlink("/etc/hosts", os.path.join(self.root, w.TOKEN))
        self.assertIn("can't be read", self.start()["note"])
        os.remove(os.path.join(self.root, w.TOKEN))
        self.assertIn("no Claude token", self.start()["note"])

    def owners(self, *leaders):
        with open(os.path.join(self.root, w.LIMITS), "w") as f:
            json.dump({"others": {}, "mine": {}, "leaders": list(leaders)}, f)

    def test_another_persons_agents_never_use_the_owners_token(self):
        theirs = "sk-ant-oat01-" + "0ther" * 12
        self.owners("m5")
        note = self.start(leader="tays-mac")["note"]
        self.assertIn("agents from tays-mac need a Claude token of their own", note)
        self.assertIn("can't tell whose", self.start()["note"])  # it doesn't say who it is
        self.assertFalse(os.path.exists(os.path.join(self.tool, "called.json")))
        self.assertEqual(w.save_token(theirs, "tays-mac", self.root), {"token": "saved"})
        path = w.token_path(self.root, "tays-mac")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        for leader, token in (("tays-mac", theirs), ("m5", TOKEN)):
            job = self.start(leader=leader)["job"]
            self.assertEqual(self.wait(job)["state"], "passed")
            self.assertEqual(self.called()["token"], token)
            self.assertNotIn(token.encode(), self.everything_saved(job))
        with open(os.path.join(self.root, w.LIMITS), "w") as f:
            f.write("{")
        self.assertIn("can't tell whose", self.start(leader="m5")["note"])

    def test_without_fleets_list_the_primary_leader_is_the_owners(self):
        with open(os.path.join(self.root, w.PRIMARY), "w") as f:
            f.write("m5")
        self.assertEqual((w.token_leader("m5", self.root), w.token_leader("mini", self.root)), ("", "mini"))

    def test_saving_and_removing_a_token(self):
        self.owners("m5")
        for bad in ("", "short", "has a space in it, so it is not one", "x" * 1001, 5):
            with self.assertRaisesRegex(w.Refused, "isn't a token") as e:
                w.save_token(bad, "m5", self.root)
            self.assertNotIn("has a space", str(e.exception))
        with self.assertRaises(w.Refused):
            w.save_token(TOKEN, "../m5", self.root)
        new = "sk-ant-oat01-" + "newer" * 12
        w.save_token(new, "m5", self.root)
        self.assertEqual(w.read_token(self.root, "m5"), new)
        self.assertEqual([n for n in os.listdir(self.root) if n.startswith(".token")], [])
        rows = lambda leader: w.token_row(self.root, leader)
        self.assertEqual((rows("m5")[0], rows(None)[0], rows("mini")), (True, True, (False, w.TOKEN_OWN)))
        state = lambda leader: {r[0]: r[1] for r in w.system_rows(self.root, leader)}["claude token"]
        self.assertEqual((state("m5"), state("mini")), ("ready", "optional"))
        self.assertEqual(w.save_token(None, "mini", self.root), {"token": "there was none"})
        self.assertEqual(w.save_token(None, "m5", self.root), {"token": "removed"})
        self.assertFalse(rows("m5")[0])
        self.assertEqual(state("m5"), "needs you")

    def test_without_claude_installed_its_refused(self):
        os.remove(os.path.join(self.tool, ".offload-tool.json"))
        self.assertIn("offload setup", self.start()["note"])

    def test_agent_run_cant_be_reached_through_entry(self):
        import entry
        self.assertNotIn("agent-run", entry.COMMANDS)
        self.assertIsNone(entry.REQUEST.match("offload run %s agent-run" % ("0" * 64)))


if __name__ == "__main__":
    unittest.main()
