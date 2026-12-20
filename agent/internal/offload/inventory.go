package offload

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Inventory is what Claude is told about this Mac. It goes to Anthropic with the rest of Claude's prompt,
// so it's a fixed list: no environment, accounts, serial numbers, addresses, or anything from inside a
// project's files.
type Inventory struct {
	Chip         string            `json:"chip"`
	MacOS        string            `json:"macos,omitempty"`
	CPUs         int               `json:"cpus"`
	MemoryGB     int               `json:"memory_gb,omitempty"`
	DiskFreeGB   int               `json:"disk_free_gb,omitempty"`
	PluggedIn    *bool             `json:"plugged_in,omitempty"`
	RemoteLogin  bool              `json:"remote_login"`
	HostKey      string            `json:"ssh_host_key,omitempty"` // public
	Tools        map[string]string `json:"tools"`                  // version, or "installed"
	MissingTools []string          `json:"missing_tools"`
	Projects     []Project         `json:"projects"`
	MoreProjects bool              `json:"more_projects,omitempty"`
}

// Project is one repo in the folders an admin chose: its name, and which well-known files it has.
type Project struct {
	Folder string   `json:"folder"`
	Files  []string `json:"files"`
}

// probes are the only commands inventory runs. None takes anything from Claude or a project. Each is a
// full path, so a project can't put its own first.
type probe struct {
	name  string
	paths []string
	args  []string
}

var probes = []probe{
	{"git", []string{"/usr/bin/git"}, []string{"--version"}},
	{"python3", []string{"/usr/bin/python3"}, []string{"-I", "--version"}},
	{"xcode", []string{"/usr/bin/xcodebuild"}, []string{"-version"}},
	{"homebrew", []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"}, nil},
	{"node", []string{"/opt/homebrew/bin/node", "/usr/local/bin/node"}, []string{"--version"}},
	{"go", []string{"/opt/homebrew/bin/go", "/usr/local/go/bin/go", "/usr/local/bin/go"}, []string{"version"}},
	{"uv", []string{"/opt/homebrew/bin/uv", "/usr/local/bin/uv", "~/.local/bin/uv"}, []string{"--version"}},
	{"docker", []string{"/usr/local/bin/docker", "/opt/homebrew/bin/docker"}, []string{"--version"}},
}

// agents are other coding agents people use. Setup doesn't need or start them, so one that isn't there isn't missing.
// agy isn't run even for its version: it opens an app, and what it does with --version hasn't been checked.
var agents = []probe{
	{"codex", []string{"/opt/homebrew/bin/codex", "/usr/local/bin/codex", "~/.local/bin/codex"}, []string{"--version"}},
	{"agy", []string{"/opt/homebrew/bin/agy", "/usr/local/bin/agy", "~/.local/bin/agy", "~/.antigravity/antigravity/bin/agy"}, nil},
}

// marks are the files that say what a project needs.
var marks = []string{"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", ".nvmrc", "go.mod", "pyproject.toml",
	"uv.lock", "requirements.txt", "build.gradle", "build.gradle.kts", "pom.xml", "Package.swift", "Cargo.toml",
	"Dockerfile", "playwright.config.ts", "CLAUDE.md"} // not compose files: they often hold passwords

const maxProjects = 100

// folderName is a folder that may be chosen, and projectName one that may be named to Claude. Others are
// left out: a name can hold text meant to steer Claude.
var (
	folderName    = regexp.MustCompile(`\A[A-Za-z0-9_][A-Za-z0-9_-]*\z`)
	projectName   = regexp.MustCompile(`\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z`)
	versionNumber = regexp.MustCompile(`\d+(\.\d+)+`)
)

// blockedPath is a repo's path in the home folder, as offload's config lists it in blocked.
var blockedPath = regexp.MustCompile(`\A[A-Za-z0-9_][\w.-]*(/[\w-][\w.-]*)+\z`)

// neverCopied are the repos listed in blocked in this Mac's offload config: offload never copies them, and
// they're never named here either, nor their worktrees and clones. ok is false if the config can't be read,
// or its blocked isn't a list of repo paths; then nothing is named.
func neverCopied(home string) (repos []string, ok bool) {
	cfg, err := readConfig(home)
	if err != nil {
		return nil, false
	}
	v, found := cfg["blocked"]
	if !found {
		return []string{}, true
	}
	list, isList := v.([]any)
	if !isList {
		return nil, false
	}
	for _, x := range list {
		b, isText := x.(string)
		if !isText || !blockedPath.MatchString(b) || strings.Contains(b, "..") {
			return nil, false
		}
		repos = append(repos, strings.ToLower(b))
	}
	return append([]string{}, repos...), true
}

// probeEnv is all a probe gets.
func probeEnv(home string) []string {
	return []string{"HOME=" + home, "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=en_US.UTF-8", "HOMEBREW_NO_AUTO_UPDATE=1",
		"GOTOOLCHAIN=local", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1"}
}

// run gives a fixed command's output, up to 4 KB, or an error. It never waits more than a few seconds.
func run(ctx context.Context, home, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env, cmd.Dir, cmd.WaitDelay = probeEnv(home), "/", time.Second
	out := &limited{left: 4 << 10}
	cmd.Stdout = out
	err := cmd.Run()
	return string(out.data), err
}

type limited struct {
	data []byte
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	n := min(len(p), l.left)
	l.data, l.left = append(l.data, p[:n]...), l.left-n
	return len(p), nil // the rest is dropped, so the command isn't stopped by it
}

// Take gathers the inventory. folders are the admin's choice, in the home folder.
func Take(ctx context.Context, home string, folders []string) Inventory {
	inv := Inventory{Chip: runtime.GOARCH, CPUs: runtime.NumCPU(), Tools: map[string]string{}, MissingTools: []string{}}
	if out, err := run(ctx, home, "/usr/sbin/sysctl", "-n", "hw.optional.arm64"); err == nil && strings.TrimSpace(out) == "1" {
		inv.Chip = "arm64" // even if this runs through Rosetta
	}
	if out, err := run(ctx, home, "/usr/bin/sw_vers", "-productVersion"); err == nil {
		inv.MacOS = versionNumber.FindString(out)
	}
	if out, err := run(ctx, home, "/usr/sbin/sysctl", "-n", "hw.memsize"); err == nil {
		n, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
		inv.MemoryGB = int(n >> 30)
	}
	if out, err := run(ctx, home, "/bin/df", "-k", home); err == nil {
		if lines := strings.Split(strings.TrimSpace(out), "\n"); len(lines) == 2 {
			if f := strings.Fields(lines[1]); len(f) > 3 {
				n, _ := strconv.ParseInt(f[3], 10, 64)
				inv.DiskFreeGB = int(n >> 20)
			}
		}
	}
	if out, err := run(ctx, home, "/usr/bin/pmset", "-g", "batt"); err == nil {
		on := strings.Contains(out, "'AC Power'")
		inv.PluggedIn = &on
	}
	for _, p := range probes {
		if v := find(ctx, home, p); v != "" {
			inv.Tools[p.name] = v
		} else {
			inv.MissingTools = append(inv.MissingTools, p.name)
		}
	}
	for _, p := range agents {
		if v := find(ctx, home, p); v != "" {
			inv.Tools[p.name] = v
		}
	}
	if v := nvmNodes(home); v != "" {
		inv.Tools["node"] = strings.TrimPrefix(inv.Tools["node"]+", "+v, ", ")
		inv.MissingTools = slices.DeleteFunc(inv.MissingTools, func(n string) bool { return n == "node" })
	}
	// The same search that chooses which Claude to start, so the two can't disagree.
	if c, err := FindClaude(ctx, home); c.Version != "" {
		inv.Tools["claude"] = c.Version
	} else if errors.Is(err, errNoClaude) {
		inv.MissingTools = append(inv.MissingTools, "claude")
	} else {
		inv.Tools["claude"] = "installed, but Fleet can't use it"
	}
	if key, err := HostKey(ctx, "127.0.0.1:22"); err == nil {
		inv.RemoteLogin, inv.HostKey = true, key
	}
	inv.Projects, inv.MoreProjects = projects(home, folders)
	return inv
}

// find gives a tool's version number, "installed" if it has none, or "" if it isn't there. Only the number
// is kept: a tool's other output could hold anything.
func find(ctx context.Context, home string, p probe) string {
	for _, path := range p.paths {
		if rest, ok := strings.CutPrefix(path, "~/"); ok {
			path = filepath.Join(home, rest)
		}
		if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
			continue
		}
		if p.args == nil {
			return "installed"
		}
		// Apple's stand-ins for tools that aren't installed fail, or ask to install them.
		out, err := run(ctx, home, path, p.args...)
		if err != nil {
			continue
		}
		if v := versionNumber.FindString(out); v != "" {
			return v
		}
		return "installed"
	}
	return ""
}

// projects lists the repos directly in folders. It follows no links, and runs no git, which could run a
// program a repo names. It reads only a repo's git settings, to leave out the ones in neverCopied.
func projects(home string, folders []string) (out []Project, more bool) {
	out = []Project{}
	never, ok := neverCopied(home)
	if !ok {
		return out, false // which repos offload refuses isn't known, so none is named
	}
	for _, f := range folders {
		dir := filepath.Join(home, f)
		if !folderName.MatchString(f) || !plainDir(dir) {
			continue
		}
		entries, err := os.ReadDir(dir) // sorted
		if err != nil {
			continue
		}
		for _, e := range entries {
			rel := f + "/" + e.Name()
			if !e.IsDir() || !projectName.MatchString(e.Name()) || blocked(home, rel, never) {
				continue
			}
			if _, err := os.Lstat(filepath.Join(home, rel, ".git")); err != nil {
				continue
			}
			if len(out) == maxProjects {
				return out, true
			}
			p := Project{Folder: rel, Files: []string{}}
			for _, m := range marks {
				if st, err := os.Lstat(filepath.Join(home, rel, m)); err == nil && st.Mode().IsRegular() {
					p.Files = append(p.Files, m)
				}
			}
			out = append(out, p)
		}
	}
	return out, false
}

func plainDir(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir()
}

// blocked says whether rel is one of never, or a worktree or clone of one under another name. Anything it
// can't tell counts as blocked.
func blocked(home, rel string, never []string) bool {
	if len(never) == 0 {
		return false
	}
	low := strings.ToLower(rel)
	for _, b := range never {
		if low == b || strings.HasPrefix(low, b+"/") || strings.HasPrefix(low, b+"-worktrees") {
			return true
		}
	}
	git := filepath.Join(home, rel, ".git")
	st, err := os.Lstat(git)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err == nil && st.IsDir() {
		return blockedClone(filepath.Join(git, "config"), never)
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 {
		return true
	}
	raw, err := os.ReadFile(git) // a worktree's one-line "gitdir: PATH"
	to, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "gitdir: ")
	if err != nil || !ok {
		return true
	}
	if !filepath.IsAbs(to) {
		to = filepath.Join(home, rel, to)
	}
	if slices.ContainsFunc(never, func(b string) bool { return within(to, filepath.Join(home, b)) }) {
		return true
	}
	// A worktree's settings are its main repo's: .git/worktrees/NAME is two folders below them.
	if filepath.Base(filepath.Dir(to)) != "worktrees" {
		return true
	}
	return blockedClone(filepath.Join(filepath.Dir(filepath.Dir(to)), "config"), never)
}

const maxGitConfig = 256 << 10

// blockedClone says whether the git settings at path name one of never as any remote, or can't be
// read in full. A repo with no settings file has no remote. Settings can include other files, which could
// name one, so those count as blocked too.
func blockedClone(path string, never []string) bool {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxGitConfig {
		return true
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	for _, line := range strings.Split(strings.ToLower(string(raw)), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[include") {
			return true
		}
		key, value, ok := strings.Cut(line, "=")
		if key = strings.TrimSpace(key); !ok || (key != "url" && key != "pushurl") {
			continue
		}
		if strings.ContainsAny(value, "\\\"#;") { // quoted, escaped or with a comment: not worth getting wrong
			return true
		}
		value = strings.TrimRight(strings.TrimSpace(value), "/")
		for strings.HasSuffix(value, ".git") { // both /x/app.git and /x/app/.git are the repo app
			value = strings.TrimRight(strings.TrimSuffix(value, ".git"), "/")
		}
		name := value[strings.LastIndexAny(value, "/:")+1:]
		if slices.ContainsFunc(never, func(b string) bool { return name == filepath.Base(b) }) {
			return true
		}
	}
	return false
}

var errGotKey = errors.New("got the key")

// HostKey is the public key the SSH server at addr shows. It connects only far enough to see the key, and
// never signs in.
func HostKey(ctx context.Context, addr string) (string, error) {
	var found ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User: "fleet", HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, Timeout: 3 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			found = key
			return errGotKey
		},
	}
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", errors.New("Remote Login is off")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if c, _, _, err := ssh.NewClientConn(conn, addr, cfg); err == nil {
		c.Close()
	}
	if found == nil || found.Type() != ssh.KeyAlgoED25519 {
		return "", errors.New("the SSH server didn't show an ed25519 key")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(found))), nil
}

var nvmVersion = regexp.MustCompile(`\Av[0-9]{1,3}\.[0-9]{1,4}\.[0-9]{1,4}\z`)

// nvmNodes are the Node versions nvm installed, by their folder names. None of them is run.
func nvmNodes(home string) string {
	dir := filepath.Join(home, ".nvm", "versions", "node")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var found []string
	for _, e := range entries {
		if !e.IsDir() || !nvmVersion.MatchString(e.Name()) { // a link isn't a folder here
			continue
		}
		if st, err := os.Lstat(filepath.Join(dir, e.Name(), "bin", "node")); err == nil && st.Mode().IsRegular() {
			found = append(found, e.Name())
		}
	}
	if len(found) == 0 {
		return ""
	}
	return strings.Join(found, ", ") + " (nvm)"
}
