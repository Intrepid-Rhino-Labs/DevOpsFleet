package offload

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// No test reads or writes the real ones, also on a Mac that has this on.
func init() {
	SharedHome, sshdDropIn = "/nonexistent/FleetOffload", "/nonexistent/sshd.conf"
	stopWait = 200 * time.Millisecond
}

// standIn is a Mac's users, groups, Remote Login and processes, and carries out the commands On and Off run on them
// in temporary folders. A command it doesn't know fails the test, so none reaches the Mac this runs on.
type standIn struct {
	t        *testing.T
	home     string
	records  map[string]map[string]string
	access   bool // Remote Login is only for some users
	member   bool // and OwnUser is one
	running  bool // something runs as OwnUser
	wontStop bool
	lingers  int // looks that still find what was stopped
	acl      map[string]string
	ran      []string
	failAt   int // the command that fails, counted from 1

	groups         string // that OwnUser is in
	looksIn        bool   // it can look into the owner's home
	login          int    // what ssh exits with
	ignoresDropIn  bool
	alwaysAsks     bool   // sudo remembers no password
	keysAtLogin    string // authorized_keys while ssh ran
	passwordNeeded bool   // sudo -n fails until sudo -v
}

func ownSwitch(t *testing.T, h string) (*OwnUserSwitch, *standIn) {
	t.Helper()
	root := home(t)
	shared, conf := SharedHome, sshdDropIn
	SharedHome, sshdDropIn = filepath.Join(root, "FleetOffload"), filepath.Join(root, "sshd.conf")
	t.Cleanup(func() { SharedHome, sshdDropIn = shared, conf })
	m := &standIn{t: t, home: h, access: true, login: 126, groups: OwnUser + " everyone", acl: map[string]string{}, passwordNeeded: true,
		records: map[string]map[string]string{"/Users/someone": {"UniqueID": "501", "PrimaryGroupID": "20"},
			"/Users/taken": {"UniqueID": "800"}, "/Groups/taken": {"PrimaryGroupID": "801"}}}
	return &OwnUserSwitch{Home: h, User: "someone", Dir: t.TempDir(), Bundle: bundle(t), Terminal: true, Out: t.Output(),
		Run: m.run, Exec: m.exec}, m
}

func (m *standIn) run(argv []string) int {
	m.ran = append(m.ran, strings.Join(argv, " "))
	if len(m.ran) == m.failAt {
		return 1
	}
	if slices.Equal(argv, []string{"/usr/bin/sudo", "-v"}) {
		m.passwordNeeded = m.alwaysAsks
		return 0
	}
	root := argv[0] == "/usr/bin/sudo"
	if root {
		argv = argv[slices.Index(argv, "--")+1:]
	}
	last := argv[len(argv)-1]
	if strings.HasPrefix(last, "/") && argv[0] != "/usr/bin/dscl" && !strings.HasPrefix(last, filepath.Dir(SharedHome)) {
		m.t.Fatalf("changes something outside its folders: %v", argv)
	}
	must := func(err error) int {
		if err != nil {
			m.t.Error(err)
			return 1
		}
		return 0
	}
	switch what := strings.Join(argv[:min(3, len(argv))], " "); {
	case what == "/usr/bin/dscl . -create" && root:
		if m.records[argv[3]] == nil {
			m.records[argv[3]] = map[string]string{"RecordName": OwnUser}
		}
		if len(argv) == 6 {
			m.records[argv[3]][argv[4]] = argv[5]
		}
	case what == "/usr/bin/dscl . -delete" && root:
		delete(m.records, argv[3])
	case argv[0] == "/usr/bin/install" && argv[1] == "-d" && root:
		mode := fs.FileMode(0o755)
		if slices.Contains(argv, "0700") {
			mode = 0o700
		}
		return must(os.Mkdir(last, mode))
	case argv[0] == "/usr/bin/install" && root:
		data, err := os.ReadFile(argv[len(argv)-2])
		if err != nil {
			return must(err)
		}
		return must(os.WriteFile(last, data, 0o644))
	case argv[0] == "/bin/chmod" && argv[1] == "+a":
		m.acl[last] = argv[2]
	case argv[0] == "/bin/mkdir" && root:
		return must(os.Mkdir(last, 0o700))
	case argv[0] == "/bin/ln" && root:
		return must(os.Symlink(argv[2], last))
	case argv[0] == "/bin/rm" && root:
		return must(os.RemoveAll(last))
	case argv[0] == "/usr/sbin/dseditgroup" && root:
		m.member = argv[3] == "-a"
	case argv[0] == "/usr/bin/crontab" && root:
		return 1 // it has none
	case argv[0] == "/bin/launchctl" && root:
		return 1 // it isn't signed in
	case argv[0] == "/usr/bin/pkill" && root:
		m.running, m.lingers = m.wontStop, 2
	default:
		m.t.Fatalf("an unexpected command: %v", argv)
	}
	return 0
}

func (m *standIn) exec(ctx context.Context, name string, args ...string) (string, string, int) {
	yes := map[bool]int{true: 0, false: 1}
	if name == "/usr/bin/sudo" {
		if m.passwordNeeded || args[0] != "-n" {
			return "", "sudo: a password is required", 1
		}
		at := slices.Index(args, "--") + 1
		name, args = args[at], args[at+1:]
	}
	switch what := strings.Join(append([]string{name}, args[:min(2, len(args))]...), " "); {
	case what == "/usr/bin/dscl . -read":
		r := m.records[args[2]]
		if r[args[3]] == "" {
			return "", "", 56
		}
		if args[3] == "IsHidden" {
			return "dsAttrTypeNative:IsHidden: " + r[args[3]] + "\n", "", 0
		}
		return args[3] + ": " + r[args[3]] + "\n", "", 0
	case what == "/usr/bin/dscl . -list":
		out := ""
		for path, r := range m.records {
			if strings.HasPrefix(path, args[2]+"/") {
				out += filepath.Base(path) + "   " + r[args[3]] + "\n"
			}
		}
		return out, "", 0
	case name == "/bin/ls":
		return " 0: " + m.acl[args[1]], "", 0
	case name == "/usr/sbin/sshd":
		conf, _ := os.ReadFile(sshdDropIn)
		if m.ignoresDropIn || !strings.Contains(string(conf), "Match User "+OwnUser+"\n") {
			return "authorizedkeysfile .ssh/authorized_keys\n", "", 0
		}
		out := ""
		for _, line := range strings.Split(string(conf), "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
			out += strings.ToLower(key) + " " + value + "\n"
		}
		return out, "", 0
	case what == "/usr/sbin/dseditgroup -o read":
		return "", "", yes[m.access]
	case what == "/usr/sbin/dseditgroup -o checkmember":
		return "", "", yes[m.member]
	case name == "/usr/bin/id":
		return m.groups + "\n", "", yes[m.records["/Users/"+OwnUser] != nil]
	case name == "/bin/test":
		if want := []string{"-r", filepath.Join(SharedHome, "offload", "entry.py"), "-a", "!", "-r", m.home, "-a", "!", "-x", m.home}; !slices.Equal(args, want) {
			m.t.Fatalf("asked something else: %v", args)
		}
		return "", "", yes[!m.looksIn]
	case name == "/usr/bin/ssh-keygen":
		return RunExec(10*time.Second)(ctx, name, args...)
	case name == "/usr/bin/ssh":
		keys, _ := os.ReadFile(filepath.Join(SharedHome, ".ssh", "authorized_keys"))
		m.keysAtLogin = string(keys)
		return "", "refused", m.login
	case name == "/usr/bin/pgrep":
		if !m.running && m.lingers > 0 {
			m.lingers--
			return "", "", 0
		}
		return "", "", yes[m.running]
	}
	m.t.Fatalf("an unexpected look: %s %v", name, args)
	return "", "", 1
}

// files is everything under dir: its mode, and its contents or where it links to. Backups of authorized_keys have
// random names, and stay for the owner.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || strings.Contains(path, ".before-fleet-") {
			return err
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		said := st.Mode().String()
		if st.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			said += " " + string(data)
		}
		out[path] = said
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// linkedHome is a follower's home as Fleet leaves it: a link with a port, a primary leader and the owner's limits.
func linkedHome(t *testing.T) string {
	h := followerHome(t)
	put(t, filepath.Join(h, ".ssh", "authorized_keys"), otherKey+" laptop\n"+AuthorizedLine(h, pairKey, []int{54329})+" lead\n", 0o600)
	put(t, filepath.Join(h, "offload", "primary"), "lead\n", 0o600)
	put(t, filepath.Join(h, "offload", "limits.json"), `{"id":"1"}`, 0o600)
	if err := os.Chmod(h, 0o755); err != nil {
		t.Fatal(err)
	}
	return h
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestOffOffloadStaysAsItWas(t *testing.T) {
	h := linkedHome(t)
	s, m := ownSwitch(t, h)
	before := files(t, h)
	plan := PlanFor(h, s.Bundle, roleTask("follower"), "relay.example", relayKey)
	why := "Lets the leader's link key reach offload's entry script here. Through it, the leader can run anything as this Mac's user."
	if len(plan.Problems) > 0 || plan.Steps[1].Why != why || plan.Steps[1].Input["line"] !=
		`restrict,command="/usr/bin/python3 -I `+h+`/offload/entry.py" <the key an admin approves for the leader's relay access>` {
		t.Fatalf("%+v", plan)
	}
	if err := (&Checks{Home: h}).Follower(updateTask([]int{54329})); err != nil {
		t.Fatal(err)
	}
	if got := s.Status(); got != "Off: offloaded jobs run as you." {
		t.Fatal(got)
	}
	if err := s.Off(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(files(t, h), before) || !slices.Equal(m.ran, []string{"/usr/bin/sudo -v"}) {
		t.Fatalf("turning it off when it was off changed something: %v", m.ran)
	}
}

func TestOwnUserTakesTheLinksAndOffPutsEverythingBack(t *testing.T) {
	h := linkedHome(t)
	s, m := ownSwitch(t, h)
	ctx := context.Background()
	before, records := files(t, h), len(m.records)
	if err := s.On(ctx); err != nil {
		t.Fatal(err)
	}
	// The owner's account: no link key, the other key kept, and closed to other users.
	if got := read(t, filepath.Join(h, ".ssh", "authorized_keys")); got != otherKey+" laptop\n" {
		t.Fatalf("%s", got)
	}
	if st, _ := os.Stat(h); st.Mode().Perm() != 0o750 {
		t.Fatal(st.Mode())
	}
	// The user: no password, not staff, and numbers nothing else has.
	u := m.records["/Users/"+OwnUser]
	if u["Password"] != "*" || u["IsHidden"] != "1" || u["UniqueID"] != "802" || u["PrimaryGroupID"] != "802" ||
		m.records["/Groups/"+OwnUser]["PrimaryGroupID"] != "802" || u["NFSHomeDirectory"] != filepath.Join(SharedHome, OwnUser) || !m.member {
		t.Fatalf("%v", u)
	}
	// The links: the same key, port and comment, opening offload in the shared folder.
	keys := filepath.Join(SharedHome, ".ssh", "authorized_keys")
	line := `restrict,port-forwarding,permitopen="0.0.0.0:1",permitlisten="127.0.0.1:54329",command="/usr/bin/python3 -I ` +
		SharedHome + `/offload/entry.py" ` + pairKey + " lead\n"
	if got := read(t, keys); got != line {
		t.Fatalf("%s", got)
	}
	want := "Match User " + OwnUser + "\n    AuthorizedKeysFile none\n    AuthorizedKeysCommand /bin/cat " + keys +
		"\n    AuthorizedKeysCommandUser someone\n    AuthenticationMethods publickey\n"
	if !strings.HasSuffix(read(t, sshdDropIn), want) {
		t.Fatal(read(t, sshdDropIn))
	}
	// Before that, it was tried with a key of its own, while no link's key was there.
	if strings.Contains(m.keysAtLogin, pairKey) || !strings.Contains(m.keysAtLogin, "ssh-ed25519 ") {
		t.Fatalf("%s", m.keysAtLogin)
	}
	// What jobs read there is the owner's, through links.
	if read(t, filepath.Join(ownHome(), "offload", "limits.json")) != `{"id":"1"}` || read(t, filepath.Join(ownHome(), "offload", "primary")) != "lead\n" {
		t.Fatal("the owner's settings didn't come along")
	}
	if !strings.HasPrefix(s.Status(), "On: ") {
		t.Fatal(s.Status())
	}
	// Again: nothing to do.
	m.ran = nil
	if err := s.On(ctx); err != nil || !slices.Equal(m.ran, []string{"/usr/bin/sudo -v"}) || read(t, keys) != line {
		t.Fatal(m.ran, err)
	}
	// Changed while it's on: both come back.
	if err := keepLimits(h, []byte(`{"id":"2"}`), true); err != nil {
		t.Fatal(err)
	}
	m.running = true
	jobFolder(t, ownHome(), "aaaaaaaaaaaa", `{"rel":"projects/app","argv":["x"],"started":1,"timeout":60}`, true, false) // not waited for
	if err := s.Off(ctx); err != nil {
		t.Fatal(err)
	}
	before[filepath.Join(h, "offload", "limits.json")] = "-rw------- " + `{"id":"2"}`
	if got := files(t, h); !maps.Equal(got, before) {
		t.Fatalf("not put back:\n%v\n%v", got, before)
	}
	if _, err := os.Lstat(SharedHome); err == nil || len(m.records) != records || m.member || m.running || exists(sshdDropIn) {
		t.Fatalf("left behind: %v %v", err, m.records)
	}
}

// Each command can fail, or the Mac can go off right before it. Running it again must end the same.
func TestOwnUserCarriesOnFromWhereverItStopped(t *testing.T) {
	ctx := context.Background()
	for _, off := range []bool{false, true} {
		for at := 1; ; at++ {
			h := linkedHome(t)
			s, m := ownSwitch(t, h)
			before := files(t, h)
			step := s.On
			if off {
				if err := s.On(ctx); err != nil {
					t.Fatal(err)
				}
				m.ran, m.running, step = nil, true, s.Off
			}
			m.failAt = at
			failed := step(ctx) != nil
			n := len(m.ran)
			m.failAt = 0
			open := strings.Contains(read(t, filepath.Join(h, ".ssh", "authorized_keys")), pairKey)
			if failed && !off && !open {
				t.Fatalf("stopped at %q, and the link was gone from the account it still used", m.ran[at-1])
			}
			if failed && off && open && len(m.records) > 3 && m.running {
				t.Fatalf("stopped at %q: the link is back while something still runs as %s", m.ran[at-1], OwnUser)
			}
			if err := step(ctx); err != nil {
				t.Fatalf("after stopping at command %d: %v", at, err)
			}
			if off {
				if got := files(t, h); !maps.Equal(got, before) || exists(SharedHome) || len(m.records) != 3 {
					t.Fatalf("after stopping at command %d, not put back: %v", at, got)
				}
			} else if !UsesOwnUser() || !strings.HasPrefix(s.Status(), "On: ") {
				t.Fatalf("after stopping at command %d: %s", at, s.Status())
			}
			if at > n {
				if at < 10 {
					t.Fatalf("only %d commands were tried", at)
				}
				break
			}
		}
	}
}

func TestTheLinksStayUntilTheUserIsWhatItShouldBe(t *testing.T) {
	keys := func(h string) string { return filepath.Join(h, ".ssh", "authorized_keys") }
	for _, c := range []struct {
		name, want string
		change     func(t *testing.T, h string, m *standIn)
	}{
		{"it's an admin", "is in the group admin", func(t *testing.T, h string, m *standIn) { m.groups += " admin" }},
		{"it's staff", "is in the group staff", func(t *testing.T, h string, m *standIn) { m.groups = "staff" }},
		{"it can look into the owner's home", "isn't kept out of", func(t *testing.T, h string, m *standIn) { m.looksIn = true }},
		{"sudo can't look", "a password is required", func(t *testing.T, h string, m *standIn) { m.alwaysAsks = true }},
		{"Remote Login refuses it", "can't be reached over Remote Login (exit 255: refused)", func(t *testing.T, h string, m *standIn) { m.login = 255 }},
		{"the key runs what it's told", "can't be reached", func(t *testing.T, h string, m *standIn) { m.login = 0 }},
		{"other settings come before Fleet's", "Remote Login settings don't allow it", func(t *testing.T, h string, m *standIn) { m.ignoresDropIn = true }},
		{"a line someone changed", "that Fleet didn't write", func(t *testing.T, h string, m *standIn) {
			put(t, keys(h), read(t, keys(h))+`command="/usr/bin/python3 `+h+`/offload/entry.py" `+otherKey+"\n", 0o600)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := linkedHome(t)
			s, m := ownSwitch(t, h)
			c.change(t, h, m)
			before := read(t, keys(h))
			if err := s.On(context.Background()); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if read(t, keys(h)) != before || UsesOwnUser() || linkHome(h) != h {
				t.Fatal("the link moved anyway")
			}
			if (m.ignoresDropIn || m.alwaysAsks) && exists(sshdDropIn) {
				t.Fatal("Remote Login's settings weren't put back")
			}
			if !strings.HasPrefix(s.Status(), "Not finished") {
				t.Fatal(s.Status())
			}
		})
	}
}

func TestOwnUserStartsOnlyWhenNothingIsGoingOn(t *testing.T) {
	for _, c := range []struct {
		name, want string
		change     func(t *testing.T, s *OwnUserSwitch)
	}{
		{"no terminal", "in a terminal on this Mac", func(t *testing.T, s *OwnUserSwitch) { s.Terminal = false }},
		{"setup is running", "setting up offload", func(t *testing.T, s *OwnUserSwitch) {
			if err := SaveStatus(s.Dir, SetupStatus{Run: "0123456789abcdef", State: "looking"}); err != nil {
				t.Fatal(err)
			}
		}},
		{"a job is running", "job is running here", func(t *testing.T, s *OwnUserSwitch) {
			jobFolder(t, s.Home, "aaaaaaaaaaaa", `{"rel":"projects/app","argv":["x"],"started":1,"timeout":60}`, true, false)
		}},
		{"offload's Docker is running", "offload docker stop", func(t *testing.T, s *OwnUserSwitch) {
			// A short path: macOS cuts a socket's at 104 characters.
			s.Home = socketDir(t)
			dir := filepath.Join(s.Home, "offload", "c", "offload")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("unix", filepath.Join(dir, "docker.sock"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { l.Close() })
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, m := ownSwitch(t, linkedHome(t))
			c.change(t, s)
			if err := s.On(context.Background()); err == nil || !strings.Contains(err.Error(), c.want) || len(m.ran) > 0 {
				t.Fatalf("got %v, want %q; ran %v", err, c.want, m.ran)
			}
		})
	}
}

// Fleet's own runs on a follower that has it on: setup, an update of the ports, and removal.
func TestFleetsRunsKeepTheLinkOutOfTheOwnersAccount(t *testing.T) {
	// Some of the tools a run looks for, such as Go and Codex, write files of their own in the home folder when asked
	// their version. Those aren't Fleet's, so none installed on this Mac is run here.
	tools, others := probes, agents
	probes, agents = nil, nil
	t.Cleanup(func() { probes, agents = tools, others })
	_, r, calls, _, _ := runner(t)
	h := followerHome(t)
	keys := filepath.Join(h, ".ssh", "authorized_keys")
	put(t, keys, otherKey+" laptop\n", 0o600)
	s, _ := ownSwitch(t, h)
	ctx := context.Background()
	if err := s.On(ctx); err != nil {
		t.Fatal(err)
	}
	before := files(t, h)
	r.Home, r.Bundle, r.Checks.Home = h, s.Bundle, h
	calls.admin.answer = "approved"
	carryOut := func(tk Task) {
		t.Helper()
		tk.State = "looking"
		if err := r.Look(ctx, mac, tk); err != nil {
			t.Fatal(err)
		}
		tk = approve(tk, calls.digest)
		tk.State = "setting-up"
		r.Current = func(context.Context) (*Task, error) { return &tk, nil }
		if err := r.SetUp(ctx, mac, tk); err != nil {
			t.Fatal(err)
		}
	}
	lead := "lead"
	set := roleTask("follower")
	set.Run = runID
	set.Primary = &lead
	carryOut(set)
	if !strings.Contains(calls.text, "run anything as "+OwnUser) {
		t.Fatalf("whoever approves it isn't told which user the key opens: %s", calls.text)
	}
	if err := r.Checks.Follower(set); err != nil {
		t.Fatal(err)
	}
	ports := set
	ports.Kind, ports.Primary, ports.Forwards = "forward", nil, []int{54329}
	carryOut(ports)
	if err := r.Checks.Follower(ports); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(files(t, h), before) {
		t.Fatalf("the owner's account changed: %v", files(t, h))
	}
	// Every run here has the one id the stand-in admin signs for, so the last one's backup is in the way.
	if err := os.Remove(filepath.Join(SharedHome, ".ssh", "authorized_keys.before-fleet-"+runID)); err != nil {
		t.Fatal(err)
	}
	gone := removal(t, r, calls, ports)
	if err := r.Check(ctx, mac, gone); err != nil || strings.Contains(read(t, filepath.Join(SharedHome, ".ssh", "authorized_keys")), pairKey) {
		t.Fatal("the link's key is still there", err)
	}
}

func TestTheDashboardShowsTheJobsOfTheOwnUser(t *testing.T) {
	h := linkedHome(t)
	s, _ := ownSwitch(t, h)
	if err := s.On(context.Background()); err != nil {
		t.Fatal(err)
	}
	jobFolder(t, ownHome(), "aaaaaaaaaaaa", `{"rel":"projects/app","argv":["x"],"started":1,"timeout":60}`, true, false)
	if got := RunningJobs(h); len(got) != 1 || got[0].Repo != "projects/app" {
		t.Fatalf("%+v", got)
	}
}

// What a job leaves in its folder is read as the owner: a link mustn't lead to the owner's files, and a pipe mustn't
// hold the agent up.
func TestAJobsFilesAreReadOnlyIfTheyArePlainFiles(t *testing.T) {
	h := home(t)
	d := filepath.Join(h, "offload", "jobs", "aaaaaaaaaaaa")
	put(t, filepath.Join(h, "private.json"), `{"rel":"the owner's","argv":["x"],"started":1}`, 0o600)
	put(t, filepath.Join(d, "result.json"), `{"state":"passed"}`, 0o600)
	if err := os.Symlink(filepath.Join(h, "private.json"), filepath.Join(d, "job.json")); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(h, "offload", "jobs", "bbbbbbbbbbbb", "alive")
	if err := os.MkdirAll(filepath.Dir(pipe), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- fmt.Sprint(RunningJobs(h), RecentJobs(h, 0)) }()
	select {
	case said := <-done:
		if strings.Contains(said, "the owner's") {
			t.Fatal(said)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting at a pipe")
	}
}

func TestTheLeadersChecksFollowTheFollowersUser(t *testing.T) {
	for _, takes := range []string{"me", OwnUser} {
		h, f := leaderHome(t), newFake()
		c, asked := leaderChecks(h, f), []string{}
		c.Exec = func(ctx context.Context, name string, args ...string) (string, string, int) {
			if at := slices.IndexFunc(args, func(a string) bool { return strings.HasSuffix(a, "@localhost") }); at >= 0 {
				login := strings.TrimSuffix(args[at], "@localhost")
				asked = append(asked, login)
				if login != takes {
					return "", login + "@localhost: Permission denied (publickey).\r\n", 255
				}
			}
			return f.exec(ctx, name, args...)
		}
		if err := c.Leader(context.Background(), task()); err != nil {
			t.Fatalf("the follower takes %s: %v", takes, err)
		}
		if want := map[string][]string{"me": {"me", "me"}, OwnUser: {"me", OwnUser, OwnUser}}[takes]; !slices.Equal(asked, want) {
			t.Fatalf("the follower takes %s: asked as %v", takes, asked)
		}
	}
}

// A real sshd, on a loopback port, reads the settings On writes: with this user in OwnUser's place it lets a link's key
// in to the entry script alone, takes no key from ~/.ssh, and refuses another login in the words the leader looks for.
func TestARealSshdReadsTheKeysFromTheSharedFolder(t *testing.T) {
	if testing.Short() {
		t.Skip("starts sshd")
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := home(t)
	pub := map[string]string{}
	for _, k := range []string{"host", "link", "planted"} {
		if out, err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", filepath.Join(dir, k)).CombinedOutput(); err != nil {
			t.Fatalf("%s %v", out, err)
		}
		pub[k] = strings.TrimSpace(read(t, filepath.Join(dir, k+".pub")))
	}
	s, _ := ownSwitch(t, dir)
	s.User = me.Username
	put(t, filepath.Join(SharedHome, ".ssh", "authorized_keys"), strings.Replace(AuthorizedLine(SharedHome, pub["link"], nil),
		"/usr/bin/python3", "/bin/echo", 1)+"\n", 0o600)
	put(t, filepath.Join(dir, "planted_keys"), pub["planted"]+"\n", 0o600)
	put(t, filepath.Join(dir, "conf.d", "050.conf"), strings.Replace(s.dropIn(), "Match User "+OwnUser, "Match User "+me.Username, 1), 0o644)
	put(t, filepath.Join(dir, "sshd_config"), "Include "+dir+"/conf.d/*\nAuthorizedKeysFile "+dir+"/planted_keys\nStrictModes no\nUsePAM no\nPidFile none\n", 0o644)
	login := func(user, key string) (string, string, int) {
		t.Helper()
		free, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := fmt.Sprint(free.Addr().(*net.TCPAddr).Port)
		free.Close()
		var log lockedBuffer
		sshd := exec.Command("/usr/sbin/sshd", "-d", "-p", port, "-h", filepath.Join(dir, "host"), "-f", filepath.Join(dir, "sshd_config"), "-o", "ListenAddress=127.0.0.1")
		sshd.Stdout, sshd.Stderr = &log, &log
		if err := sshd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { sshd.Process.Kill(); sshd.Wait() }()
		if !logSays(context.Background(), &log, "Server listening on 127.0.0.1", 5*time.Second) {
			t.Fatal(log.String())
		}
		return RunExec(20*time.Second)(context.Background(), "/usr/bin/ssh", loginHere(filepath.Join(dir, key), port, user)...)
	}
	if out, errOut, code := login(me.Username, "link"); code != 0 || !strings.HasPrefix(out, "-I "+SharedHome+"/offload/entry.py") {
		t.Fatalf("the link's key: exit %d %q %q", code, out, errOut)
	}
	for _, who := range [][2]string{{me.Username, "planted"}, {"nobody", "link"}} {
		if _, errOut, code := login(who[0], who[1]); code != 255 || !strings.Contains(errOut, who[0]+"@localhost: Permission denied (") {
			t.Fatalf("%s's key as %s: exit %d %q", who[1], who[0], code, errOut)
		}
	}
}

func TestOffLeavesTheLinksClosedWhileSomethingRuns(t *testing.T) {
	h := linkedHome(t)
	s, m := ownSwitch(t, h)
	ctx := context.Background()
	if err := s.On(ctx); err != nil {
		t.Fatal(err)
	}
	m.running, m.wontStop = true, true
	if err := s.Off(ctx); err == nil || !strings.Contains(err.Error(), "something still runs as "+OwnUser) {
		t.Fatal(err)
	}
	if strings.Contains(read(t, filepath.Join(h, ".ssh", "authorized_keys")), pairKey) || exists(sshdDropIn) {
		t.Fatal("a link is open")
	}
	m.wontStop = false
	if err := s.Off(ctx); err != nil || !strings.Contains(read(t, filepath.Join(h, ".ssh", "authorized_keys")), pairKey) {
		t.Fatal("it didn't carry on", err)
	}
}
