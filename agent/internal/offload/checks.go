package offload

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// EntrySHA is the hash of offload/entry.py, the only command a pair's key can run on the follower. A test
// keeps it in step with the file.
const EntrySHA = "93658fa9c70631267a2ff310403cddac6fd94d263fb90f423814aaa391b637af"

// pastEntrySHAs are the entry scripts earlier Fleets installed. An update replaces only one of these: an
// entry.py that was never Fleet's is left alone. A test keeps the list in step with offload/entry.py's history.
var pastEntrySHAs = []string{
	"09741b44923c538bdbbae933bf1032c5b44a943ba82e1e58593903ca78c925b8",
	"0bbf45eca545c9966318aa012a99205a4b191d55068b953e68ec57d229dd2093",
}

// pastOffloadTrees are offload trees that Fleets bundled before Fleet kept a record of what it installs
// (installedByFleet). The list is complete as it is: a newer Fleet's tree is in that Mac's record instead.
var pastOffloadTrees = []string{
	"4bb0282b14b231fe5336407f089c84511e546082",
	"5a0eb9ceffce923e63fe60a88c03545dd4a6bb18",
	"66101d05398a71a726d5a97dacb06f08c3d403ec",
	"857db9356f5a7602a004e7787d6edf7fd52501b0",
	"9948996fe7b1d38f79b515bad0de818c8253c5d9",
	"a998e13f152a150f8f4cef8130ac625c804fb0ed",
	"c0e9230a46ea6bfca42832ca258d6b8284fcdc46",
	"d22fc38eba53fe28fcfcf7171a6ad3979a38fafc",
}

// RelayLogin is the relay login pairs use. It has no shell and opens only its pair's follower port.
const RelayLogin = "offload"

var (
	ed25519Key = regexp.MustCompile(`\Assh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}\z`)
	plainPath  = regexp.MustCompile(`\A/[A-Za-z0-9_./-]+\z`) // ssh would split others at spaces and expand % and ~
	safeName   = regexp.MustCompile(`\A[A-Za-z0-9_][A-Za-z0-9_.-]*\z`)
	treePath   = regexp.MustCompile(`/\.local/share/fleet-offload/[0-9a-f]{40}/bin/offload\z`)
)

// Exec runs one program, never through a shell, and gives back what it printed and its exit code. A code
// of -1 means it couldn't be run or didn't finish.
type Exec func(ctx context.Context, name string, args ...string) (stdout, stderr string, code int)

// Checks are Fleet's own final checks. A pair is ready only if every one passes on both Macs: Claude
// saying setup worked is never enough. They only read and test. The one thing they make, a throwaway repo
// for the test job, is removed afterwards.
type Checks struct {
	Home                    string
	RelayHost, RelayHostKey string // from this agent's own config
	Exec                    Exec
	JobLimit                time.Duration // for the test job
	// A follower too busy for the test job is asked again every BusyPoll, until BusyWait has passed.
	BusyWait, BusyPoll time.Duration
}

// RunExec runs programs for real, with a time limit.
func RunExec(limit time.Duration) Exec {
	return func(ctx context.Context, name string, args ...string) (string, string, int) {
		ctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		var out, errb bytes.Buffer
		c := exec.CommandContext(ctx, name, args...)
		c.Stdin, c.Stdout, c.Stderr = nil, &out, &errb
		// The program and everything it starts, such as ssh and a test job, stop together. Its group is
		// signalled only before Wait collects it, so its id can't have been reused.
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
		c.WaitDelay = 5 * time.Second
		err := c.Run()
		var ee *exec.ExitError
		switch {
		case err == nil:
			return out.String(), errb.String(), 0
		case errors.As(err, &ee) && ctx.Err() == nil && ee.ExitCode() >= 0:
			return out.String(), errb.String(), ee.ExitCode()
		}
		return out.String(), errb.String(), -1
	}
}

// problems collects what failed. Each is short, and never holds a key or a file's contents.
type problems []string

func (p *problems) add(format string, a ...any) { *p = append(*p, fmt.Sprintf(format, a...)) }

func (p problems) err() error {
	if len(p) == 0 {
		return nil
	}
	return fmt.Errorf("Fleet's final checks failed: %s", strings.Join(p, "; "))
}

// Follower checks that the leader's key can run only offload's entry script here, and that the script
// is the one Fleet ships.
func (c *Checks) Follower(t Task) error {
	var p problems
	if !ed25519Key.MatchString(t.PairKey) {
		return problems{"the relay gave no approved key for this link"}.err()
	}
	home := linkHome(c.Home)
	entry := filepath.Join(home, "offload", "entry.py")
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := ownFolder(filepath.Join(home, "offload")); err != nil {
		p.add("~/offload: %v", err)
	}
	if data, err := ownFile(entry, false); err != nil {
		p.add("~/offload/entry.py: %v", err)
	} else if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != EntrySHA {
		p.add("~/offload/entry.py isn't the one Fleet ships")
	}
	if t.Primary != nil {
		if err := primaryIs(home, *t.Primary); err != nil {
			p.add("%v", err)
		}
	}
	data, err := ownFile(keys, false)
	if err != nil {
		p.add("~/.ssh/authorized_keys: %v", err)
		return p.err()
	}
	if err := CheckForwards(t.Forwards); err != nil {
		p.add("the link's ports: %v", err)
	}
	want := AuthorizedLine(home, t.PairKey, t.Forwards)
	body := strings.Fields(t.PairKey)[1]
	found, right := 0, 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, body) {
			continue
		}
		found++
		if line == want || strings.HasPrefix(line, want+" ") {
			right++
		}
	}
	switch {
	case found == 0:
		p.add("the link's key isn't in ~/.ssh/authorized_keys")
	case found > 1:
		p.add("the link's key is in ~/.ssh/authorized_keys more than once")
	case right != 1:
		p.add("the link's key in ~/.ssh/authorized_keys isn't limited to offload's entry script and the ports %s",
			portsText(t.Forwards))
	}
	return p.err()
}

// offloadConfig is the part of ~/.config/offload/config.json the checks need.
type offloadConn struct {
	Key        string  `json:"key"`
	RelayUser  string  `json:"relay_user"`
	KnownHosts *string `json:"known_hosts"`
	Hosts      *string `json:"hosts"`
	Entry      bool    `json:"entry"`
}

type offloadConfig struct {
	Followers map[string]offloadConn `json:"followers"`
}

// Leader checks the files setup made here, then the real connection: what the key can and can't reach,
// offload's own checks, and a test job. It's a *NeedsYou if they all passed but the follower needs a person.
func (c *Checks) Leader(ctx context.Context, t Task) error {
	var p problems
	switch {
	case !ed25519Key.MatchString(t.PairKey):
		p.add("the relay gave no approved key for this link")
	case t.FollowerHost == nil || keyOf(t.FollowerHost.Key) == "-" || !safeName.MatchString(t.FollowerHost.Login):
		p.add("the follower hasn't given its host key")
	case t.FollowerPort <= 0 || t.FollowerPort >= 65536:
		p.add("the follower has no port on the relay")
	case !safeName.MatchString(c.RelayHost) || c.RelayHostKey == "":
		p.add("this agent's relay settings aren't usable")
	case len(t.Folders) == 0 || !safeName.MatchString(t.Folders[0]):
		p.add("no folder was chosen for offloading")
	}
	if len(p) > 0 {
		return p.err()
	}
	offload := c.offloadCommand(&p)
	key, known, hosts := c.config(t, &p)
	if key != "" {
		c.pairKey(ctx, key, t.PairKey, &p)
	}
	if known != "" {
		c.knownHosts(known, t, &p)
	}
	if hosts != "" {
		c.hosts(hosts, t, &p)
	}
	if len(p) > 0 || offload == "" {
		return p.err() // nothing is tried over a connection that isn't set up as approved
	}
	c.reach(ctx, key, known, t, &p)
	// Only this pair's follower: the leader's other followers may be offline, or busy, and aren't this pair's.
	var needs *NeedsYou
	for _, args := range [][]string{{"setup", "--check", "--on", t.Follower}, {"sync-instructions", "--check", "--on", t.Follower}} {
		out, _, code := c.Exec(ctx, offload, args...)
		if code == 0 {
			continue
		}
		if what, ok := needsYou(out, code, t.Follower); ok && args[0] == "setup" {
			needs = &NeedsYou{what}
			continue
		}
		p.add("offload %s failed", strings.Join(args[:2], " "))
	}
	c.testJob(ctx, offload, t, &p)
	if len(p) == 0 && needs != nil {
		return needs
	}
	return p.err()
}

// offloadCommand is the installed command, if it's a link into one of offload's versioned folders.
func (c *Checks) offloadCommand(p *problems) string {
	path := filepath.Join(c.Home, ".local", "bin", "offload")
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSymlink == 0 {
		p.add("offload isn't installed in ~/.local/bin")
		return ""
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || !strings.HasPrefix(real, c.Home+"/") || !treePath.MatchString(real) {
		p.add("~/.local/bin/offload doesn't lead to an installed version of offload")
		return ""
	}
	return real
}

// config reads offload's settings, and gives back the key file, known-hosts file and machine list they name.
func (c *Checks) config(t Task, p *problems) (key, known, hosts string) {
	data, err := ownFile(filepath.Join(c.Home, ".config", "offload", "config.json"), false)
	if err != nil {
		p.add("~/.config/offload/config.json: %v", err)
		return "", "", ""
	}
	var cfg offloadConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		p.add("~/.config/offload/config.json isn't valid")
		return "", "", ""
	}
	n := len(*p)
	conn, there := cfg.Followers[t.Follower]
	if !there {
		p.add("offload's config doesn't send jobs to %s", t.Follower)
		return "", "", ""
	}
	if conn.RelayUser != RelayLogin {
		p.add("offload's config doesn't use the relay's %s login", RelayLogin)
	}
	if !conn.Entry {
		p.add("offload's config doesn't use the follower's entry script")
	}
	key = expand(c.Home, conn.Key)
	if !plainPath.MatchString(key) {
		p.add("offload's key setting isn't a plain full path")
	}
	if conn.KnownHosts == nil || !plainPath.MatchString(expand(c.Home, *conn.KnownHosts)) {
		p.add("offload's config doesn't name a known-hosts file of its own")
	} else {
		known = expand(c.Home, *conn.KnownHosts)
	}
	hosts = filepath.Join(c.Home, ".config", "fleet", "hosts") // offload's own default
	if conn.Hosts != nil {
		if hosts = expand(c.Home, *conn.Hosts); !plainPath.MatchString(hosts) {
			p.add("offload's hosts setting isn't a plain full path")
		}
	}
	if len(*p) > n {
		return "", "", ""
	}
	return key, known, hosts
}

func expand(home, path string) string {
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:])
	}
	return path
}

// pairKey checks that the private key is private, and that it's the key an admin approved.
func (c *Checks) pairKey(ctx context.Context, path, approved string, p *problems) {
	if _, err := ownFile(path, true); err != nil {
		p.add("the link's key file: %v", err)
		return
	}
	out, _, code := c.Exec(ctx, "/usr/bin/ssh-keygen", "-y", "-P", "", "-f", path)
	f := strings.Fields(out)
	if code != 0 || len(f) < 2 || f[0]+" "+f[1] != approved {
		p.add("the link's key file isn't the key an admin approved")
	}
}

// knownHosts allows only the relay's key and the follower's, each exactly once, so no other key can be
// accepted for either.
func (c *Checks) knownHosts(path string, t Task, p *problems) {
	data, err := ownFile(path, false)
	if err != nil {
		p.add("offload's known-hosts file: %v", err)
		return
	}
	follower := fmt.Sprintf("[localhost]:%d", t.FollowerPort)
	want := map[string]string{c.RelayHost: keyOf(c.RelayHostKey), follower: keyOf(t.FollowerHost.Key)}
	seen := map[string]int{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 || want[f[0]] == "" || f[1]+" "+f[2] != want[f[0]] {
			p.add("offload's known-hosts file has an entry that isn't the relay's or the follower's key")
			return
		}
		seen[f[0]]++
	}
	if seen[c.RelayHost] != 1 || seen[follower] != 1 {
		p.add("offload's known-hosts file needs the relay's and the follower's keys, once each")
	}
}

func keyOf(s string) string {
	f := strings.Fields(s)
	if len(f) < 2 {
		return "-"
	}
	return f[0] + " " + f[1]
}

// hosts checks that offload's list of Macs reaches the follower through this relay, at its port and login.
func (c *Checks) hosts(path string, t Task, p *problems) {
	data, err := os.ReadFile(path)
	if err != nil {
		p.add("offload's machine list can't be read")
		return
	}
	s := bufio.NewScanner(bytes.NewReader(data))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) >= 4 && f[0] == t.Follower {
			if f[1] != c.RelayHost || f[2] != t.FollowerHost.Login || f[3] != strconv.Itoa(t.FollowerPort) {
				p.add("offload's machine list doesn't reach %s through this relay, at its port and login", t.Follower)
			}
			return // offload uses the first entry
		}
	}
	p.add("%s isn't in offload's machine list", t.Follower)
}

func sshBase(key, known string) []string {
	return []string{"-F", "none", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "IdentitiesOnly=yes", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
		"-o", "ConnectTimeout=20", "-i", key, "-o", "UserKnownHostsFile=" + known,
		"-o", "GlobalKnownHostsFile=/dev/null"}
}

// reach tries the key on its own: it must run offload's entry script on the follower and nothing else,
// and reach no other port and no command on the relay. Every path and name in these was checked above,
// so none needs quoting.
func (c *Checks) reach(ctx context.Context, key, known string, t Task, p *problems) {
	base := sshBase(key, known)
	relay := RelayLogin + "@" + c.RelayHost
	proxy := "/usr/bin/ssh " + strings.Join(base, " ") + " -W %h:%p " + relay
	login := t.FollowerHost.Login
	follower := func(remote string) (string, string, int) {
		try := func() (string, string, int) {
			args := append(append([]string{}, base...), "-o", "ProxyCommand="+proxy, "-p", strconv.Itoa(t.FollowerPort),
				login+"@localhost", remote)
			return c.Exec(ctx, "/usr/bin/ssh", args...)
		}
		out, errOut, code := try()
		if code == 255 && login != OwnUser && strings.Contains(errOut, login+"@localhost: Permission denied (") {
			login = OwnUser // the follower may run offload as a user of its own (ownuser.go)
			out, errOut, code = try()
		}
		return out, errOut, code
	}
	mark := "fleet-check-" + token()
	// 126 is the entry script refusing, so the connection itself worked.
	if _, _, code := follower("offload run " + strings.Repeat("0", 64) + " not-a-command"); code != 126 {
		p.add("the follower didn't refuse an unknown offload command (exit %d)", code)
	}
	if out, _, code := follower("echo " + mark); code != 126 || strings.Contains(out, mark) {
		p.add("the follower didn't refuse a command outside offload (exit %d)", code)
	}
	args := append(append([]string{}, base...), "-W", "localhost:22", relay)
	if _, errOut, code := c.Exec(ctx, "/usr/bin/ssh", args...); code == 0 || !strings.Contains(errOut, "administratively prohibited") {
		p.add("the link's key wasn't refused another port on the relay")
	}
	args = append(append([]string{}, base...), relay, "echo "+mark)
	if out, _, code := c.Exec(ctx, "/usr/bin/ssh", args...); code == 0 || strings.Contains(out, mark) {
		p.add("the link's key could run a command on the relay")
	}
}

// testJob sends a throwaway repo through offload and checks the job ran and passed. The repo is made in
// the first chosen folder, where offload allows copies, and removed afterwards.
func (c *Checks) testJob(ctx context.Context, offload string, t Task, p *problems) {
	dir := filepath.Join(c.Home, t.Folders[0], ".fleet-offload-check-"+t.Run)
	if err := os.Mkdir(dir, 0o700); err != nil {
		p.add("the test job's repo couldn't be made")
		return
	}
	defer os.RemoveAll(dir)
	mark := "fleet-check-" + token()
	if err := os.WriteFile(filepath.Join(dir, "check.txt"), []byte(mark+"\n"), 0o600); err != nil {
		p.add("the test job's repo couldn't be made")
		return
	}
	if _, _, code := c.Exec(ctx, "/usr/bin/git", "-C", dir, "init", "-q"); code != 0 {
		p.add("the test job's repo couldn't be made")
		return
	}
	limit := c.JobLimit
	if limit == 0 {
		limit = 3 * time.Minute
	}
	args := []string{"run", "--cwd", dir}
	if Heeds(c.Home) {
		// The limits the follower's owner set don't stop this one job, so a link can be set up or updated while they're
		// at that Mac. Offload holds it to 2 minutes for that.
		args, limit = append(args, "--fleet-check"), min(limit, 2*time.Minute)
	}
	args = append(args, "--timeout", fmt.Sprintf("%ds", int(limit.Seconds())), "--on", t.Follower, "--", "cat", "check.txt")
	wait, poll := c.BusyWait, c.BusyPoll
	if wait == 0 {
		wait, poll = 20*time.Minute, 10*time.Second
	}
	var out, errOut string
	var code int
	for began := time.Now(); ; {
		out, errOut, code = c.Exec(ctx, offload, args...)
		// Being busy says nothing about the setup: other jobs run on a follower during an update, and they end.
		if !busyRefusal(errOut+"\n"+out) || time.Since(began) >= wait {
			break
		}
		select {
		case <-ctx.Done():
			p.add("the checks were stopped")
			return
		case <-time.After(poll):
		}
	}
	if code != 0 || !strings.Contains(out, mark) || !strings.Contains(out, " state=passed exit=0") {
		p.add("offload's test job didn't pass%s", jobWhy(errOut+"\n"+out))
	}
}

// busyRefusal says whether the follower turned a job down because of other work on it, which ends by itself. Its words
// are in refusals and take_slot in offload/worker.py.
func busyRefusal(printed string) bool {
	if !strings.Contains(printed, "state=refused exit=75") {
		return false
	}
	for _, why := range []string{"it's already running ", "its load is ", "its free memory is "} {
		if strings.Contains(printed, why) {
			return true
		}
	}
	return false
}

// jobWhy is what offload said about a job, from its own "offload: " lines: why it was refused, or how it ended.
func jobWhy(printed string) string {
	var said []string
	for _, line := range strings.Split(printed, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "offload: "); ok && rest != "" {
			said = append(said, rest)
		}
	}
	if len(said) == 0 {
		return ""
	}
	if len(said) > 3 {
		said = said[len(said)-3:]
	}
	why := strings.Join(said, "; ")
	if strings.Contains(why, "state=refused") {
		why = "the follower turned it down: " + why
	}
	return " (" + oneLine(why, 400) + ")"
}

func token() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ownFile reads a file that must be this user's, a regular file with one name and no links in its path,
// and not writable by anyone else (or, if private, not readable either).
func ownFile(path string, private bool) ([]byte, error) {
	if _, err := Real(path); err != nil {
		return nil, errors.New("its path has a link in it")
	}
	// What's checked is the file that was opened, and that's what is read: it can't be swapped in between.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("it's missing")
	}
	if err != nil {
		return nil, errors.New("it isn't a plain file")
	}
	defer f.Close()
	st, err := f.Stat()
	switch {
	case err != nil:
		return nil, errors.New("it's missing")
	case !st.Mode().IsRegular() || links(st) != 1:
		return nil, errors.New("it isn't a plain file")
	case !mine(st):
		return nil, errors.New("it isn't this user's")
	case st.Mode().Perm()&0o022 != 0, private && st.Mode().Perm()&0o077 != 0:
		return nil, errors.New("others can use it")
	}
	return io.ReadAll(io.LimitReader(f, 16<<20))
}

func ownFolder(path string) error {
	st, err := os.Lstat(path)
	switch {
	case err != nil:
		return errors.New("it's missing")
	case !st.IsDir():
		return errors.New("it isn't a folder")
	case !mine(st):
		return errors.New("it isn't this user's")
	case st.Mode().Perm()&0o022 != 0:
		return errors.New("others can change it")
	}
	return nil
}
