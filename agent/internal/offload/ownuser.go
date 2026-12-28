package offload

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A follower's owner can have offload's jobs run as a macOS user of their own, OwnUser, instead of as the owner:
// "fleet-agent offload own-user on", in a terminal on that Mac. A linked leader can run anything as the user its
// key opens, so that user should own nothing. Off, which is how every Mac starts, none of this does anything.
//
// On, SharedHome takes the place of the owner's home folder for everything Fleet keeps for the link: offload/entry.py,
// offload/primary, offload/limits.json and .ssh/authorized_keys. All of it is the owner's, and OwnUser can only read
// offload/, so no job can change it. OwnUser's own home folder is in there too, with offload's tools, copies and jobs.
//
// The leader keeps the owner's login in its settings, and connects as OwnUser when that is refused (reach here, and
// transport.py in offload), so turning this on or off needs no new link.

// OwnUser is the macOS user, and its group. offload/worker.py and offload/transport.py name it too.
const OwnUser = "_fleetoffload"

// Where it's all kept. Replaced in tests, which never touch the real ones.
var (
	SharedHome = "/Library/FleetOffload"
	sshdDropIn = "/etc/ssh/sshd_config.d/050-fleet-offload.conf"
	stopWait   = 10 * time.Second // for what was killed to be gone
)

const (
	sshGroup   = "com.apple.access_ssh" // who may use Remote Login, when that isn't everyone
	firstOwnID = 800                    // clear of macOS's own (under 500) and of people's (from 501)
)

func ownMark() string { return filepath.Join(SharedHome, "on") }
func ownHome() string { return filepath.Join(SharedHome, OwnUser) } // the worker takes a job's USER from its last part
func ownKeys() string { return filepath.Join(SharedHome, ".ssh", "authorized_keys") }

// UsesOwnUser says whether offload's jobs run as OwnUser on this Mac.
func UsesOwnUser() bool {
	st, err := os.Lstat(ownMark())
	return err == nil && st.Mode().IsRegular() && mine(st)
}

// linkHome is the folder that holds a link's offload/ and .ssh/ on a follower: this user's home, or SharedHome.
func linkHome(home string) string {
	if UsesOwnUser() {
		return SharedHome
	}
	return home
}

// jobsHome is the home folder of the user that offload's jobs run as.
func jobsHome(home string) string {
	if UsesOwnUser() {
		return ownHome()
	}
	return home
}

// runsAs is what a plan says the leader's key can do on this Mac.
func runsAs() string {
	if UsesOwnUser() {
		return "Through it, the leader can run anything as " + OwnUser + ", the macOS user this Mac keeps for offload. Here ~ is " + SharedHome + "."
	}
	return "Through it, the leader can run anything as this Mac's user."
}

// OwnUserSwitch turns it on and off, for a person in a terminal on this Mac.
type OwnUserSwitch struct {
	Home, User string
	Dir        string // the agent's folder, for whether offload setup is running
	Bundle     string // Fleet.app's copy of offload
	Terminal   bool
	Out        io.Writer
	Run        func(argv []string) int // in the terminal, where sudo asks for the password itself
	Exec       Exec                    // only looks, and never asks
}

// change is one command that turning it on or off needs. done says it isn't needed, or not any more.
type change struct {
	why  string
	argv []string
	done func() bool
	may  bool // it may fail, as when there's nothing to stop
}

func (s *OwnUserSwitch) say(format string, a ...any) {
	fmt.Fprintf(s.Out, "offload: "+format+"\n", a...)
}

func (s *OwnUserSwitch) do(ctx context.Context, all ...change) error {
	for _, c := range all {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.done != nil && c.done() {
			continue
		}
		s.say("%s. Running: %s", c.why, strings.Join(c.argv, " "))
		if code := s.Run(c.argv); code != 0 && !c.may {
			return fmt.Errorf("that failed (exit %d), so it stopped here. Run it again to carry on", code)
		}
	}
	return nil
}

// needsPassword comes first, so that what Exec looks at through sudo later never has to ask.
var needsPassword = change{why: "Some steps need an admin's password", argv: []string{"/usr/bin/sudo", "-v"}}

func sudo(argv ...string) []string { return append([]string{"/usr/bin/sudo", "--"}, argv...) }
func asOwn(argv ...string) []string {
	return append([]string{"/usr/bin/sudo", "-u", OwnUser, "--"}, argv...)
}

// ready says what must be true before anything changes, on the way in and on the way out.
func (s *OwnUserSwitch) ready() error {
	st, err := os.Lstat(SharedHome)
	switch {
	case os.Geteuid() == 0:
		return errors.New("run it as yourself, without sudo: it asks for your password when it needs it")
	case !s.Terminal:
		return errors.New("it asks for a password, so run it in a terminal on this Mac")
	case !plainPath.MatchString(s.Home) || !safeName.MatchString(s.User):
		return errors.New("this user's name or home folder has characters its settings can't hold")
	case err == nil && (!st.IsDir() || !mine(st)):
		return fmt.Errorf("%s is already there and isn't yours. The user who turned this on has to turn it off", SharedHome)
	case ReadStatus(s.Dir).Run != "":
		return errors.New("Fleet is setting up offload on this Mac. Wait until that ends")
	}
	return nil
}

// On moves this Mac's links to OwnUser. The links stay as they were until that user has been tried.
func (s *OwnUserSwitch) On(ctx context.Context) error {
	if err := s.ready(); err != nil {
		return err
	}
	if len(RunningJobs(s.Home)) > 0 {
		return errors.New("an offloaded job is running here. Wait until it ends")
	}
	if c, err := net.DialTimeout("unix", filepath.Join(s.Home, "offload", "c", "offload", "docker.sock"), time.Second); err == nil {
		c.Close()
		return errors.New("offload's Docker is running as you here, and nothing would stop it later. Run offload docker stop on the leader first")
	}
	if err := s.do(ctx, needsPassword); err != nil {
		return err
	}
	was := UsesOwnUser()
	if err := s.makeUser(ctx); err != nil {
		return err
	}
	if err := s.makeFolders(ctx, was); err != nil {
		return err
	}
	if err := s.openLogin(ctx); err != nil {
		return err
	}
	if err := s.closeHome(); err != nil {
		return err
	}
	s.say("Trying %s: it must reach offload over Remote Login, and nothing in %s", OwnUser, s.Home)
	if err := s.try(ctx); err != nil {
		return err
	}
	links, rest, err := takeLinks(s.Home, SharedHome)
	if err != nil {
		return err
	}
	if err := addLinks(SharedHome, links); err != nil {
		return err
	}
	if err := replaceFile(ownMark(), nil); err != nil {
		return err
	}
	if len(links) > 0 {
		at := "~/.ssh/authorized_keys.before-fleet-" + token()
		s.say("Taking %d link key(s) out of ~/.ssh/authorized_keys (backup: %s)", len(links), at)
		if err := dropLinks(s.Home, rest, at); err != nil {
			return err
		}
	}
	if n := len(strings.Fields(string(rest))); n > 0 {
		s.say("~/.ssh/authorized_keys still has keys that aren't Fleet's. Each opens your own account: check that you know them")
	}
	s.say("On. Offloaded jobs run as %s, and on-screen and iOS jobs are refused. ~/offload is no longer used, and stays", OwnUser)
	return nil
}

// makeUser makes a user nobody can log in as with a password, in a group of its own. Never staff, macOS's usual group:
// many home folders let staff look inside.
func (s *OwnUserSwitch) makeUser(ctx context.Context) error {
	var id string
	for _, kind := range []struct{ path, id string }{{"/Groups/", "PrimaryGroupID"}, {"/Users/", "UniqueID"}} {
		if have := s.record(ctx, kind.path+OwnUser, kind.id); have != "" {
			id = have
		}
	}
	if id == "" {
		var err error
		if id, err = s.freeID(ctx); err != nil {
			return err
		}
	}
	set := func(path string, props ...[2]string) []change {
		out := []change{{why: "Offload needs " + path, argv: sudo("/usr/bin/dscl", ".", "-create", path),
			done: func() bool {
				_, _, code := s.Exec(ctx, "/usr/bin/dscl", ".", "-read", path, "RecordName")
				return code == 0
			}}}
		for _, p := range props {
			out = append(out, change{why: "Setting its " + p[0], argv: sudo("/usr/bin/dscl", ".", "-create", path, p[0], p[1]),
				done: func() bool { return s.record(ctx, path, p[0]) == p[1] }})
		}
		return out
	}
	return s.do(ctx, append(
		set("/Groups/"+OwnUser, [2]string{"Password", "*"}, [2]string{"PrimaryGroupID", id}),
		set("/Users/"+OwnUser, [2]string{"Password", "*"}, [2]string{"IsHidden", "1"}, [2]string{"UserShell", "/bin/sh"},
			[2]string{"RealName", "FleetOffload"}, [2]string{"NFSHomeDirectory", ownHome()},
			[2]string{"PrimaryGroupID", id}, [2]string{"UniqueID", id})...)...)
}

// record is one value of a user or group, or "".
func (s *OwnUserSwitch) record(ctx context.Context, path, key string) string {
	out, _, code := s.Exec(ctx, "/usr/bin/dscl", ".", "-read", path, key)
	value, ok := strings.CutPrefix(strings.TrimPrefix(strings.TrimSpace(out), "dsAttrTypeNative:"), key+":")
	if code != 0 || !ok {
		return ""
	}
	return strings.TrimSpace(value)
}

// freeID is the first number no user and no group has.
func (s *OwnUserSwitch) freeID(ctx context.Context) (string, error) {
	taken := map[string]bool{}
	for _, list := range [][2]string{{"/Users", "UniqueID"}, {"/Groups", "PrimaryGroupID"}} {
		out, _, code := s.Exec(ctx, "/usr/bin/dscl", ".", "-list", list[0], list[1])
		if code != 0 {
			return "", errors.New("this Mac's users can't be listed")
		}
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) > 1 {
				taken[f[len(f)-1]] = true
			}
		}
	}
	for id := firstOwnID; ; id++ {
		if !taken[strconv.Itoa(id)] {
			return strconv.Itoa(id), nil
		}
	}
}

const mayRead = "allow list,search,readattr,readextattr,readsecurity,file_inherit,directory_inherit"

func (s *OwnUserSwitch) makeFolders(ctx context.Context, was bool) error {
	allows := func(user, path string) func() bool {
		return func() bool {
			out, _, _ := s.Exec(ctx, "/bin/ls", "-lde", path)
			return strings.Contains(out, "user:"+user+" ")
		}
	}
	isDir := func(path string) func() bool {
		return func() bool { st, err := os.Lstat(path); return err == nil && st.IsDir() }
	}
	if err := s.do(ctx, change{why: "What Fleet keeps for the links goes in a folder of yours that jobs can't change", done: isDir(SharedHome),
		argv: sudo("/usr/bin/install", "-d", "-o", s.User, "-g", "wheel", "-m", "0755", SharedHome)}); err != nil {
		return err
	}
	shared := filepath.Join(SharedHome, "offload")
	for _, dir := range []string{shared, filepath.Dir(ownKeys())} {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := ownFolder(dir); err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	at := filepath.Join(ownHome(), "offload")
	link := func(name string) change {
		from, to := filepath.Join(at, name), filepath.Join(shared, name)
		return change{why: "Jobs read your " + name + " there", argv: asOwn("/bin/ln", "-sfn", to, from),
			done: func() bool { got, err := os.Readlink(from); return err == nil && got == to }}
	}
	// Nothing runs as root inside ownHome: a job could have put a link there.
	if err := s.do(ctx,
		change{why: "It may read that folder's offload, and nothing else there", argv: []string{"/bin/chmod", "+a", "user:" + OwnUser + " " + mayRead, shared},
			done: allows(OwnUser, shared)},
		change{why: "Its home folder", argv: sudo("/usr/bin/install", "-d", "-o", OwnUser, "-g", OwnUser, "-m", "0700", ownHome()), done: isDir(ownHome())},
		change{why: "Fleet shows the jobs that run here, so you may read it", argv: sudo("/bin/chmod", "+a", "user:"+s.User+" "+mayRead, ownHome()),
			done: allows(s.User, ownHome())},
		change{why: "Offload's folder in it", argv: asOwn("/bin/mkdir", "-m", "0700", at), done: isDir(at)},
		link("limits.json"), link("primary")); err != nil {
		return err
	}
	if _, err := currentEntry(SharedHome, s.Bundle); err != nil || was {
		return err
	}
	return copySettings(s.Home, SharedHome)
}

// currentEntry has this Fleet's entry script in a folder's offload/, whether or not an earlier one is there.
func currentEntry(home, bundle string) (string, error) {
	if _, err := os.Lstat(filepath.Join(home, "offload", "entry.py")); err == nil {
		return UpdateEntry(home, bundle)
	}
	return InstallEntry(home, bundle)
}

// copySettings copies the primary leader's name and the owner's limits, if there are any.
func copySettings(from, to string) error {
	for _, at := range []string{primaryHome, limitsHome} {
		data, err := ownFile(expand(from, at), false)
		if _, missing := os.Lstat(expand(from, at)); errors.Is(missing, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", expand(from, at), err)
		}
		if err := replaceFile(expand(to, at), data); err != nil {
			return err
		}
	}
	return nil
}

// dropIn has sshd take only the links' keys for OwnUser, read as the owner. A job can write in its own
// ~/.ssh, so that isn't looked at.
func (s *OwnUserSwitch) dropIn() string {
	return fmt.Sprintf(`# Written by Fleet: fleet-agent offload own-user off takes it away.
Match User %s
    AuthorizedKeysFile none
    AuthorizedKeysCommand /bin/cat %s
    AuthorizedKeysCommandUser %s
    AuthenticationMethods publickey
`, OwnUser, ownKeys(), s.User)
}

func (s *OwnUserSwitch) openLogin(ctx context.Context) error {
	want := s.dropIn()
	from := filepath.Join(SharedHome, "sshd.conf")
	if err := replaceFile(from, []byte(want)); err != nil {
		return err
	}
	if err := s.do(ctx, change{why: "Remote Login takes only your links' keys for it, from " + from,
		argv: sudo("/usr/bin/install", "-o", "root", "-g", "wheel", "-m", "0644", from, sshdDropIn),
		done: func() bool { data, err := os.ReadFile(sshdDropIn); return err == nil && string(data) == want }}); err != nil {
		return err
	}
	out, errOut, code := s.Exec(ctx, "/usr/bin/sudo", "-n", "--", "/usr/sbin/sshd", "-T", "-C", "user="+OwnUser+",host=localhost,addr=127.0.0.1")
	for _, line := range []string{"authorizedkeysfile none", "authorizedkeyscommand /bin/cat " + ownKeys(),
		"authorizedkeyscommanduser " + s.User, "authenticationmethods publickey"} {
		if code != 0 || !slices.Contains(strings.Split(out, "\n"), line) {
			_ = s.do(ctx, s.closeLogin())
			return fmt.Errorf("this Mac's Remote Login settings don't allow it (%s isn't in force: %s), so nothing was linked to it", line, tail(errOut))
		}
	}
	return s.do(ctx, change{why: "Remote Login is only for some users here, so it's added to them",
		argv: sudo("/usr/sbin/dseditgroup", "-o", "edit", "-a", OwnUser, "-t", "user", sshGroup),
		done: func() bool { return !s.limitsLogin(ctx) || s.mayLogin(ctx) }})
}

func (s *OwnUserSwitch) closeLogin() change {
	return change{why: "Remote Login no longer lets " + OwnUser + " in", argv: sudo("/bin/rm", "-f", sshdDropIn),
		done: func() bool { _, err := os.Lstat(sshdDropIn); return errors.Is(err, fs.ErrNotExist) }}
}

func (s *OwnUserSwitch) limitsLogin(ctx context.Context) bool {
	_, _, code := s.Exec(ctx, "/usr/sbin/dseditgroup", "-o", "read", sshGroup)
	return code == 0
}

func (s *OwnUserSwitch) mayLogin(ctx context.Context) bool {
	_, _, code := s.Exec(ctx, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", OwnUser, sshGroup)
	return code == 0
}

func homeMode() string { return filepath.Join(SharedHome, "home-mode") }

// closeHome keeps other users out of the owner's home folder, and remembers how it was.
func (s *OwnUserSwitch) closeHome() error {
	st, err := os.Stat(s.Home)
	if err != nil {
		return err
	}
	mode := st.Mode().Perm()
	if mode&0o007 == 0 {
		return nil
	}
	if err := replaceFile(homeMode(), []byte(strconv.FormatUint(uint64(mode), 8))); err != nil {
		return err
	}
	s.say("Every user of this Mac can look into your home folder. Running: chmod o-rwx %s", s.Home)
	return os.Chmod(s.Home, mode&^0o007)
}

// loginHere has ssh ask this Mac's own Remote Login for a command, which a link's key never runs. Which host key it
// shows doesn't matter here, and the first of two options is the one ssh takes.
func loginHere(key, port, user string) []string {
	return append(append([]string{"-o", "StrictHostKeyChecking=no"}, sshBase(key, "/dev/null")...), "-p", port, user+"@localhost", "echo fleet-check")
}

// try proves OwnUser is what it should be before any link opens it: in no group that matters, kept out of the
// owner's home, and let in over Remote Login to nothing but the entry script.
func (s *OwnUserSwitch) try(ctx context.Context) error {
	groups, _, code := s.Exec(ctx, "/usr/bin/id", "-Gn", OwnUser)
	if code != 0 {
		return fmt.Errorf("%s can't be found", OwnUser)
	}
	for _, g := range strings.Fields(groups) {
		if slices.Contains([]string{"admin", "wheel", "staff"}, g) {
			return fmt.Errorf("%s is in the group %s, which gives it too much, so the links stay as they are", OwnUser, g)
		}
	}
	// Asked so that only the right answer is a 0: sudo, and test when it can't tell, also exit 1.
	if _, errOut, code := s.Exec(ctx, "/usr/bin/sudo", "-n", "-u", OwnUser, "--", "/bin/test", "-r", filepath.Join(SharedHome, "offload", "entry.py"),
		"-a", "!", "-r", s.Home, "-a", "!", "-x", s.Home); code != 0 {
		return fmt.Errorf("%s isn't kept out of %s, or can't read offload's entry script (exit %d: %s), so the links stay as they are",
			OwnUser, s.Home, code, tail(errOut))
	}
	dir, err := os.MkdirTemp("", "fleet-own-user-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	key := filepath.Join(dir, "key")
	if _, errOut, code := s.Exec(ctx, "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", key); code != 0 {
		return fmt.Errorf("a key to try can't be made: %s", tail(errOut))
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		return err
	}
	before := []byte{}
	if UsesOwnUser() { // or else what's there is left from a try that stopped, and opens nothing
		if before, err = ownFile(ownKeys(), false); err != nil {
			return fmt.Errorf("%s: %w", ownKeys(), err)
		}
	}
	line := AuthorizedLine(SharedHome, keyOf(string(pub)), nil) + "\n"
	if err := replaceFile(ownKeys(), append(slices.Clone(before), line...)); err != nil {
		return err
	}
	_, errOut, code := s.Exec(ctx, "/usr/bin/ssh", loginHere(key, "22", OwnUser)...)
	if err := replaceFile(ownKeys(), before); err != nil {
		return err
	}
	if code != 126 { // the entry script refusing, as Checks.reach expects of a link
		return fmt.Errorf("%s can't be reached over Remote Login (exit %d: %s), so the links stay as they are", OwnUser, code, tail(errOut))
	}
	return nil
}

var anyEd25519 = regexp.MustCompile(`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}`)

// takeLinks reads the links' key lines in a folder's .ssh/authorized_keys, written again for another folder, and
// what the file is without them. A line for offload that Fleet didn't write would stay open, so it's an error.
func takeLinks(from, to string) (links []string, rest []byte, err error) {
	path := filepath.Join(from, ".ssh", "authorized_keys")
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	data, err := ownFile(path, false)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, l := range strings.SplitAfter(string(data), "\n") {
		line := strings.TrimSpace(l)
		if strings.HasPrefix(line, "#") || !strings.Contains(line, "/offload/entry.py") {
			rest = append(rest, l...)
			continue
		}
		key := anyEd25519.FindString(line)
		ports, ok := fleetPorts(from, key, line)
		if key == "" || !ok {
			return nil, nil, fmt.Errorf("%s has a line for offload that Fleet didn't write. Take it out, then run this again", path)
		}
		links = append(links, AuthorizedLine(to, key, ports)+keyComment(from, key, line))
	}
	return links, rest, nil
}

// addLinks adds the key lines that aren't in a folder's .ssh/authorized_keys yet.
func addLinks(home string, links []string) error {
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := ownFolder(dir); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	path := filepath.Join(dir, "authorized_keys")
	var data []byte
	if _, err := os.Lstat(path); err == nil {
		if data, err = ownFile(path, false); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	text := string(data)
	for _, l := range links {
		if strings.Contains(text, anyEd25519.FindString(l)) {
			continue
		}
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += l + "\n"
	}
	if text == string(data) {
		return nil
	}
	return replaceFile(path, []byte(text))
}

// dropLinks leaves rest in the owner's authorized_keys, after a backup.
func dropLinks(home string, rest []byte, backupAt string) error {
	path := filepath.Join(home, ".ssh", "authorized_keys")
	old, err := ownFile(path, false)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := writeNew(expand(home, backupAt), old); err != nil {
		return fmt.Errorf("the backup can't be made: %w", err)
	}
	return replaceFile(path, rest)
}

// Off gives the links back to the owner's account and takes away everything On made. The way in closes first and the
// links come back once nothing runs as OwnUser, so stopping halfway leaves them closed.
func (s *OwnUserSwitch) Off(ctx context.Context) error {
	if err := s.ready(); err != nil {
		return err
	}
	if n := len(RunningJobs(s.Home)); n > 0 && UsesOwnUser() {
		s.say("%d offloaded job(s) running here will be stopped", n) // not waited for: a leader could keep one going
	}
	id := s.record(ctx, "/Users/"+OwnUser, "UniqueID")
	gone := func() bool { return id == "" }
	noGroup := func() bool { return s.record(ctx, "/Groups/"+OwnUser, "PrimaryGroupID") == "" }
	if err := s.do(ctx, needsPassword, s.closeLogin(),
		change{why: "It's taken off the users Remote Login is for", argv: sudo("/usr/sbin/dseditgroup", "-o", "edit", "-d", OwnUser, "-t", "user", sshGroup),
			done: func() bool { return gone() || !s.limitsLogin(ctx) || !s.mayLogin(ctx) }},
		change{why: "Any cron jobs it has go", argv: sudo("/usr/bin/crontab", "-u", OwnUser, "-r"), done: gone, may: true},
		change{why: "Everything it runs stops", argv: sudo("/bin/launchctl", "bootout", "user/"+id), done: gone, may: true},
		change{why: "Everything it still runs stops", argv: sudo("/usr/bin/pkill", "-KILL", "-U", id), done: func() bool { return gone() || !s.runs(ctx, id) }, may: true},
	); err != nil {
		return err
	}
	for until := time.Now().Add(stopWait); id != "" && s.runs(ctx, id); time.Sleep(stopWait / 20) {
		if time.Now().Before(until) {
			continue
		}
		return fmt.Errorf("something still runs as %s, so it stopped here. Run it again, or restart this Mac first", OwnUser)
	}
	if UsesOwnUser() {
		if err := s.giveBack(); err != nil {
			return err
		}
	}
	if data, err := os.ReadFile(homeMode()); err == nil {
		mode, err := strconv.ParseUint(string(data), 8, 9)
		if err != nil {
			return fmt.Errorf("%s can't be read: %w", homeMode(), err)
		}
		s.say("Putting your home folder's permissions back. Running: chmod %o %s", mode, s.Home)
		if err := os.Chmod(s.Home, fs.FileMode(mode)); err != nil {
			return err
		}
	}
	if err := s.do(ctx,
		change{why: "The user goes", argv: sudo("/usr/bin/dscl", ".", "-delete", "/Users/"+OwnUser), done: gone},
		change{why: "Its group goes", argv: sudo("/usr/bin/dscl", ".", "-delete", "/Groups/"+OwnUser), done: noGroup},
		change{why: "Its home folder goes, with offload's tools, copies and jobs in it", argv: sudo("/bin/rm", "-rf", SharedHome),
			done: func() bool { _, err := os.Lstat(SharedHome); return errors.Is(err, fs.ErrNotExist) }},
	); err != nil {
		return err
	}
	s.say("Off. Offloaded jobs run as you again")
	return nil
}

// runs says whether any process belongs to the user with this id. pgrep exits 1 when it finds none.
func (s *OwnUserSwitch) runs(ctx context.Context, id string) bool {
	_, _, code := s.Exec(ctx, "/usr/bin/pgrep", "-U", id)
	return code != 1
}

// giveBack puts the links back in the owner's account, with the settings as they are now.
func (s *OwnUserSwitch) giveBack() error {
	links, _, err := takeLinks(SharedHome, s.Home)
	if err != nil {
		return err
	}
	if len(links) > 0 {
		if _, err := currentEntry(s.Home, s.Bundle); err != nil {
			return err
		}
		if err := copySettings(SharedHome, s.Home); err != nil {
			return err
		}
		s.say("Putting %d link key(s) back in ~/.ssh/authorized_keys", len(links))
		if err := addLinks(s.Home, links); err != nil {
			return err
		}
	}
	return os.Remove(ownMark())
}

// Status is one sentence for the owner.
func (s *OwnUserSwitch) Status() string {
	_, made := os.Lstat(SharedHome)
	conf, _ := os.ReadFile(sshdDropIn)
	links, _, err := takeLinks(s.Home, SharedHome)
	switch {
	case !UsesOwnUser() && errors.Is(made, fs.ErrNotExist):
		return "Off: offloaded jobs run as you."
	case !UsesOwnUser():
		return "Not finished: offloaded jobs run as you, or not at all. Run fleet-agent offload own-user on, or off."
	case string(conf) != s.dropIn() || err != nil || len(links) > 0:
		return "On, but something changed since: Remote Login's settings, or a link's key in your own ~/.ssh. Run fleet-agent offload own-user on again."
	}
	return "On: offloaded jobs run as " + OwnUser + ", which owns nothing of yours."
}
