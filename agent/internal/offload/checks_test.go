package offload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	pairKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	otherKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	hostKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH"
	relayKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR"
	tree     = "0123456789abcdef0123456789abcdef01234567"
)

func TestEntrySHAIsOffloadsEntryScript(t *testing.T) {
	data, err := os.ReadFile("../../../offload/entry.py")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != EntrySHA {
		t.Fatalf("EntrySHA is out of date: offload/entry.py is %x", sum)
	}
}

func home(t *testing.T) string {
	t.Helper()
	h, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func task() Task {
	t := Task{Run: "0123456789abcdef", Kind: "setup", Role: "leader", Leader: "lead", Follower: "follow",
		Folders: []string{"projects"}, FollowerPort: 2224, PairKey: pairKey}
	t.FollowerHost = &struct {
		Key   string `json:"key"`
		Login string `json:"login"`
	}{hostKey, "me"}
	return t
}

// ---- follower ----

func followerHome(t *testing.T) string {
	h := home(t)
	entry, err := os.ReadFile("../../../offload/entry.py")
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(h, "offload", "entry.py"), string(entry), 0o600)
	if err := os.Chmod(filepath.Join(h, "offload"), 0o700); err != nil {
		t.Fatal(err)
	}
	line := fmt.Sprintf(`restrict,command="/usr/bin/python3 -I %s/offload/entry.py" %s lead`, h, pairKey)
	put(t, filepath.Join(h, ".ssh", "authorized_keys"), otherKey+" laptop\n"+line+"\n", 0o600)
	return h
}

func TestFollowerPassesWhenSetUpAsApproved(t *testing.T) {
	h := followerHome(t)
	if err := (&Checks{Home: h}).Follower(task()); err != nil {
		t.Fatal(err)
	}
}

func TestFollowerFailures(t *testing.T) {
	keys := func(h string) string { return filepath.Join(h, ".ssh", "authorized_keys") }
	entry := func(h string) string { return filepath.Join(h, "offload", "entry.py") }
	for _, c := range []struct {
		name, want string
		change     func(t *testing.T, h string, tk *Task)
	}{
		{"no approved key", "no approved key", func(t *testing.T, h string, tk *Task) { tk.PairKey = "" }},
		{"key missing", "isn't in", func(t *testing.T, h string, tk *Task) { put(t, keys(h), otherKey+"\n", 0o600) }},
		{"no limits", "isn't limited", func(t *testing.T, h string, tk *Task) { put(t, keys(h), pairKey+" lead\n", 0o600) }},
		{"other command", "isn't limited", func(t *testing.T, h string, tk *Task) {
			put(t, keys(h), `restrict,command="/bin/sh" `+pairKey+"\n", 0o600)
		}},
		{"fewer limits", "isn't limited", func(t *testing.T, h string, tk *Task) {
			put(t, keys(h), fmt.Sprintf(`command="/usr/bin/python3 -I %s/offload/entry.py" %s`, h, pairKey)+"\n", 0o600)
		}},
		{"twice", "more than once", func(t *testing.T, h string, tk *Task) {
			data, _ := os.ReadFile(keys(h))
			put(t, keys(h), string(data)+pairKey+"\n", 0o600)
		}},
		{"others can write keys", "others can use it", func(t *testing.T, h string, tk *Task) { os.Chmod(keys(h), 0o620) }},
		{"entry changed", "isn't the one Fleet ships", func(t *testing.T, h string, tk *Task) {
			put(t, entry(h), "print('hi')\n", 0o600)
		}},
		{"entry writable by others", "others can use it", func(t *testing.T, h string, tk *Task) { os.Chmod(entry(h), 0o666) }},
		{"entry is a link", "link", func(t *testing.T, h string, tk *Task) {
			data, _ := os.ReadFile(entry(h))
			put(t, filepath.Join(h, "real.py"), string(data), 0o600)
			os.Remove(entry(h))
			os.Symlink(filepath.Join(h, "real.py"), entry(h))
		}},
		{"entry has a second name", "link", func(t *testing.T, h string, tk *Task) {
			os.Link(entry(h), filepath.Join(h, "second.py"))
		}},
		{"folder open to others", "others can change it", func(t *testing.T, h string, tk *Task) {
			os.Chmod(filepath.Join(h, "offload"), 0o777)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, tk := followerHome(t), task()
			c.change(t, h, &tk)
			err := (&Checks{Home: h}).Follower(tk)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

// ---- leader ----

// fakeMac answers like a leader whose setup is right. Changes to it make one check fail.
type fakeMac struct {
	calls                                         []string
	keygen                                        string
	unknownCode, outsideCode, portCode, relayCode int
	relayEcho, jobPasses, setupFails              bool
	setupSays                                     string   // what `offload setup` prints as it exits 1
	refusals                                      []string // why the next test jobs are turned down, in order
}

func newFake() *fakeMac {
	return &fakeMac{keygen: pairKey + " pair", unknownCode: 126, outsideCode: 126, portCode: 255, relayCode: 1, jobPasses: true}
}

func (f *fakeMac) exec(ctx context.Context, name string, args ...string) (string, string, int) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	last := args[len(args)-1]
	switch {
	case name == "/usr/bin/ssh-keygen":
		return f.keygen + "\n", "", 0
	case name == "/usr/bin/git":
		return "", "", 0
	case strings.HasSuffix(name, "/bin/offload") && args[0] == "run":
		if len(f.refusals) > 0 {
			why := f.refusals[0]
			f.refusals = f.refusals[1:]
			return "offload: " + why + "\noffload: job=x state=refused exit=75 on=follow\n", "", 75
		}
		data, _ := os.ReadFile(filepath.Join(args[2], "check.txt"))
		if !f.jobPasses {
			return string(data) + "offload: job=x state=failed exit=1\n", "", 1
		}
		return string(data) + "offload: job=x state=passed exit=0\n", "", 0
	case strings.HasSuffix(name, "/bin/offload"):
		if f.setupSays != "" && args[0] == "setup" {
			return f.setupSays, "", 1
		}
		if f.setupFails && args[0] == "setup" {
			return "", "", 1
		}
		return "", "", 0
	case name != "/usr/bin/ssh":
		return "", "", -1
	case strings.Contains(strings.Join(args, " "), "-W localhost:22"):
		return "", "channel 0: open failed: administratively prohibited: open failed", f.portCode
	case strings.HasPrefix(last, "offload run "):
		return "", "", f.unknownCode
	case strings.HasPrefix(last, "echo ") && strings.Contains(strings.Join(args, " "), "-p 2224"):
		return "", "", f.outsideCode
	case strings.HasPrefix(last, "echo "):
		if f.relayEcho {
			return strings.TrimPrefix(last, "echo ") + "\n", "", 0
		}
		return "", "This account can't run commands", f.relayCode
	}
	return "", "", -1
}

func leaderHome(t *testing.T) string {
	h := home(t)
	bin := filepath.Join(h, ".local", "share", "fleet-offload", tree, "bin", "offload")
	put(t, bin, "#!/bin/sh\n", 0o755)
	os.MkdirAll(filepath.Join(h, ".local", "bin"), 0o700)
	if err := os.Symlink(bin, filepath.Join(h, ".local", "bin", "offload")); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(h, ".config", "offload", "config.json"), `{"followers": {"follow":
		{"key": "~/.ssh/fleet-offload", "relay_user": "offload", "known_hosts": "~/.config/offload/known_hosts",
		 "entry": true}}}`, 0o600)
	put(t, filepath.Join(h, ".ssh", "fleet-offload"), "private\n", 0o600)
	put(t, filepath.Join(h, ".config", "offload", "known_hosts"),
		"relay.example "+relayKey+"\n[localhost]:2224 "+hostKey+"\n", 0o600)
	put(t, filepath.Join(h, ".config", "fleet", "hosts"), "other relay.example you 2230\nfollow relay.example me 2224\n", 0o600)
	os.MkdirAll(filepath.Join(h, "projects"), 0o700)
	return h
}

func leaderChecks(h string, f *fakeMac) *Checks {
	return &Checks{Home: h, RelayHost: "relay.example", RelayHostKey: relayKey, Exec: f.exec}
}

func TestLeaderPassesWhenSetUpAsApproved(t *testing.T) {
	h, f := leaderHome(t), newFake()
	if err := leaderChecks(h, f).Leader(context.Background(), task()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(f.calls, "\n")
	for _, want := range []string{"-W localhost:22 offload@relay.example", "ProxyCommand=/usr/bin/ssh ",
		"me@localhost offload run 0000", "setup --check --on follow", "sync-instructions --check --on follow", " run --cwd " + h + "/projects/.fleet-offload-check-",
		"--on follow -- cat check.txt"} {
		if !strings.Contains(all, want) {
			t.Errorf("never ran %q:\n%s", want, all)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(h, "projects", ".fleet-offload-check-*")); len(left) != 0 {
		t.Fatalf("the test job's repo was left behind: %v", left)
	}
}

func TestLeaderFailures(t *testing.T) {
	cfg := func(h string) string { return filepath.Join(h, ".config", "offload", "config.json") }
	known := func(h string) string { return filepath.Join(h, ".config", "offload", "known_hosts") }
	for _, c := range []struct {
		name, want string
		offline    bool // nothing should be tried over the connection
		change     func(t *testing.T, h string, f *fakeMac, tk *Task)
	}{
		{"no approved key", "no approved key", true, func(t *testing.T, h string, f *fakeMac, tk *Task) { tk.PairKey = "" }},
		{"no host key", "host key", true, func(t *testing.T, h string, f *fakeMac, tk *Task) { tk.FollowerHost = nil }},
		{"no folder", "no folder", true, func(t *testing.T, h string, f *fakeMac, tk *Task) { tk.Folders = nil }},
		{"not installed", "isn't installed", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			os.Remove(filepath.Join(h, ".local", "bin", "offload"))
		}},
		{"installed elsewhere", "installed version", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			put(t, filepath.Join(h, "mine"), "#!/bin/sh\n", 0o755)
			os.Remove(filepath.Join(h, ".local", "bin", "offload"))
			os.Symlink(filepath.Join(h, "mine"), filepath.Join(h, ".local", "bin", "offload"))
		}},
		{"wrong machine", "doesn't send jobs to follow", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			data, _ := os.ReadFile(cfg(h))
			put(t, cfg(h), strings.Replace(string(data), `"follow"`, `"other"`, 1), 0o600)
		}},
		{"old login", "offload login", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			data, _ := os.ReadFile(cfg(h))
			put(t, cfg(h), strings.Replace(string(data), `"relay_user": "offload"`, `"relay_user": "ubuntu"`, 1), 0o600)
		}},
		{"no entry script", "entry script", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			data, _ := os.ReadFile(cfg(h))
			put(t, cfg(h), strings.Replace(string(data), `"entry": true`, `"entry": false`, 1), 0o600)
		}},
		{"shared known hosts", "known-hosts file of its own", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			data, _ := os.ReadFile(cfg(h))
			put(t, cfg(h), strings.Replace(string(data), `"~/.config/offload/known_hosts"`, `null`, 1), 0o600)
		}},
		{"key readable by others", "others can use it", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			os.Chmod(filepath.Join(h, ".ssh", "fleet-offload"), 0o640)
		}},
		{"a different key", "isn't the key an admin approved", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			f.keygen = otherKey + " pair"
		}},
		{"another host's key", "isn't the relay's or the follower's", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			data, _ := os.ReadFile(known(h))
			put(t, known(h), string(data)+"github.com "+otherKey+"\n", 0o600)
		}},
		{"a changed follower key", "isn't the relay's or the follower's", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			put(t, known(h), "relay.example "+relayKey+"\n[localhost]:2224 "+otherKey+"\n", 0o600)
		}},
		{"a hashed entry", "isn't the relay's or the follower's", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			data, _ := os.ReadFile(known(h))
			put(t, known(h), string(data)+"|1|abc= "+otherKey+"\n", 0o600)
		}},
		{"no follower key", "once each", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			put(t, known(h), "relay.example "+relayKey+"\n", 0o600)
		}},
		{"the link's own machine list is the one read", "at its port and login", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			data, _ := os.ReadFile(cfg(h))
			put(t, cfg(h), strings.Replace(string(data), `"entry": true`, `"entry": true, "hosts": "~/.config/offload/hosts"`, 1), 0o600)
			put(t, filepath.Join(h, ".config", "offload", "hosts"), "follow relay.example me 2299\n", 0o600)
		}},
		{"wrong port", "at its port and login", true, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			put(t, filepath.Join(h, ".config", "fleet", "hosts"), "follow relay.example me 2299\n", 0o600)
		}},
		{"unknown command runs", "unknown offload command", false, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			f.unknownCode = 0
		}},
		{"can't connect", "unknown offload command (exit 255)", false, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			f.unknownCode = 255
		}},
		{"other commands run", "command outside offload", false, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			f.outsideCode = 0
		}},
		{"another port opens", "another port", false, func(t *testing.T, h string, f *fakeMac, tk *Task) { f.portCode = 0 }},
		{"a relay command runs", "command on the relay", false, func(t *testing.T, h string, f *fakeMac, tk *Task) {
			f.relayEcho = true
		}},
		{"tools", "setup --check failed", false, func(t *testing.T, h string, f *fakeMac, tk *Task) { f.setupFails = true }},
		{"test job", "test job didn't pass", false, func(t *testing.T, h string, f *fakeMac, tk *Task) { f.jobPasses = false }},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, f, tk := leaderHome(t), newFake(), task()
			c.change(t, h, f, &tk)
			err := leaderChecks(h, f).Leader(context.Background(), tk)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			for _, call := range f.calls {
				if c.offline && (strings.HasPrefix(call, "/usr/bin/ssh ") || strings.Contains(call, "/bin/offload ")) {
					t.Fatalf("tried the connection anyway: %s", call)
				}
			}
			if left, _ := filepath.Glob(filepath.Join(h, "projects", ".fleet-offload-check-*")); len(left) != 0 {
				t.Fatalf("the test job's repo was left behind: %v", left)
			}
		})
	}
}

// An update can reach a follower that runs other jobs. That isn't a failed setup: the test job waits its turn.
func TestTheTestJobWaitsForABusyFollower(t *testing.T) {
	jobs, load := "it's already running 2 jobs", "its load is 1.20 per thread, and its CPU is 90% busy"
	many := slices.Repeat([]string{jobs}, 1000)
	for _, c := range []struct {
		name     string
		refusals []string
		wait     time.Duration
		asked    int // how many times the job was sent, or 0 for more than once
		want     string
	}{
		{"it has room again", []string{jobs, load}, time.Minute, 3, ""},
		{"it never has room", many, 30 * time.Millisecond, 0, "already running 2 jobs"},
		{"waiting wouldn't help", []string{"it's on battery at 10%, below 25%", jobs}, time.Minute, 1, "on battery"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, f := leaderHome(t), newFake()
			f.refusals = c.refusals
			k := leaderChecks(h, f)
			k.BusyWait, k.BusyPoll = c.wait, time.Millisecond
			err := k.Leader(context.Background(), task())
			if (err == nil) != (c.want == "") || (err != nil && !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			sent := 0
			for _, call := range f.calls {
				if strings.Contains(call, "/bin/offload run ") {
					sent++
				}
			}
			if sent != c.asked && (c.asked != 0 || sent < 2) {
				t.Fatalf("sent %d times, want %d", sent, c.asked)
			}
		})
	}
	// Cancelling the run ends the wait.
	h, f := leaderHome(t), newFake()
	f.refusals = many
	k := leaderChecks(h, f)
	k.BusyWait, k.BusyPoll = time.Minute, time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if err := k.Leader(ctx, task()); err == nil || time.Since(began) > 10*time.Second {
		t.Fatalf("%v after %v", err, time.Since(began))
	}
}

func TestErrorsNeverHoldKeys(t *testing.T) {
	h, f, tk := leaderHome(t), newFake(), task()
	f.keygen = otherKey
	put(t, filepath.Join(h, ".config", "offload", "known_hosts"), "x "+otherKey+"\n", 0o600)
	err := leaderChecks(h, f).Leader(context.Background(), tk)
	for _, k := range []string{pairKey, otherKey, hostKey, relayKey} {
		if err == nil || strings.Contains(err.Error(), strings.Fields(k)[1]) {
			t.Fatalf("%v", err)
		}
	}
}

func TestRunExecStopsEverythingItStarted(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	began := time.Now()
	_, _, code := RunExec(time.Minute)(ctx, "/bin/sh", "-c", `sleep 30 & echo $! > "$0/child"; wait`, dir)
	if code != -1 || time.Since(began) > 3*time.Second {
		t.Fatalf("code %d after %v", code, time.Since(began))
	}
	b, err := os.ReadFile(filepath.Join(dir, "child"))
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	for i := 0; i < 100 && syscall.Kill(pid, 0) == nil; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if syscall.Kill(pid, 0) == nil { // this only asks whether it exists
		t.Fatal("the program's child is still running")
	}
}

func TestATestJobsFailureSaysWhatOffloadSaid(t *testing.T) {
	refused := "offload: spare won't take it: it's on battery\noffload: job=none state=refused exit=75\n"
	if got := jobWhy(refused); !strings.Contains(got, "turned it down") || !strings.Contains(got, "it's on battery") {
		t.Fatal(got)
	}
	if got := jobWhy("x\noffload: job=a state=failed exit=1\n"); got != " (job=a state=failed exit=1)" {
		t.Fatal(got)
	}
	if got := jobWhy("nothing from offload"); got != "" {
		t.Fatal(got)
	}
}
