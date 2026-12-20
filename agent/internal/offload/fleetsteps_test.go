package offload

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bundle is offload/ as git has it, the way Fleet.app's build copies it.
func bundle(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("/bin/sh", "-c", `git -C ../../.. archive HEAD:offload | tar -x -C "$1"`, "sh", dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	return dir
}

func TestOffloadTreeIsTheRepos(t *testing.T) {
	out, err := exec.Command("git", "-C", "../../..", "rev-parse", "HEAD:offload").Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != OffloadTree {
		t.Fatalf("OffloadTree is out of date: offload/ is %s", got)
	}
	if got, err := TreeHash(bundle(t)); err != nil || got != OffloadTree {
		t.Fatalf("TreeHash doesn't match git: %s %v", got, err)
	}
}

func TestInstallOffloadLeadsTheCommandToTheBundledTree(t *testing.T) {
	h, b := home(t), bundle(t)
	if _, err := InstallOffload(h, b); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(filepath.Join(h, ".local", "bin", "offload"))
	if err != nil || !treePath.MatchString(real) || !strings.Contains(real, OffloadTree) {
		t.Fatal(real, err)
	}
	if _, err := os.Lstat(filepath.Join(h, ".claude", "skills", "offload")); err == nil {
		t.Fatal("installed the skill, which only an approved step that names it may do")
	}
	if _, err := InstallOffload(h, b); err != nil {
		t.Fatal("installing again:", err)
	}
	put(t, filepath.Join(h, ".local", "share", "fleet-offload", OffloadTree, "README.md"), "changed", 0o644)
	if _, err := InstallOffload(h, b); err == nil || !strings.Contains(err.Error(), "has changed") {
		t.Fatal(err)
	}

	h2 := home(t)
	put(t, filepath.Join(b, "extra"), "x", 0o644)
	if _, err := InstallOffload(h2, b); err == nil {
		t.Fatal("installed a bundle that isn't the expected tree")
	}
	os.Remove(filepath.Join(b, "extra"))
	put(t, filepath.Join(h2, ".local", "bin", "offload"), "mine", 0o755)
	if _, err := InstallOffload(h2, b); err == nil || !strings.Contains(err.Error(), "isn't a link") {
		t.Fatal(err)
	}
}

func TestInstallSkillLinksItAndNeverReplacesAnything(t *testing.T) {
	h, b := home(t), bundle(t)
	if _, err := InstallOffload(h, b); err != nil {
		t.Fatal(err)
	}
	skill := filepath.Join(h, ".claude", "skills", "offload")
	for range 2 {
		if _, err := InstallSkill(h); err != nil {
			t.Fatal(err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(skill, "SKILL.md")); err != nil || !strings.Contains(string(data), "## Work in parallel") {
		t.Fatal(string(data), err)
	}
	// The user's own skill with that name, as a folder or as a link: left alone, and the plan says why.
	for _, link := range []bool{false, true} {
		h := home(t)
		mine := filepath.Join(h, ".claude", "skills", "offload")
		if link {
			put(t, filepath.Join(h, "mine", "SKILL.md"), "mine", 0o644)
			if err := os.MkdirAll(filepath.Dir(mine), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(h, "mine"), mine); err != nil {
				t.Fatal(err)
			}
		} else {
			put(t, filepath.Join(mine, "SKILL.md"), "mine", 0o644)
		}
		if _, err := InstallSkill(h); err == nil {
			t.Fatal("replaced the user's own skill")
		}
		if data, _ := os.ReadFile(filepath.Join(mine, "SKILL.md")); string(data) != "mine" {
			t.Fatal("changed it anyway")
		}
		if s := withSkill(h, Step{Input: map[string]string{}}); s.Input["skill"] != "" || !strings.Contains(s.Why, "isn't Fleet's") {
			t.Fatal(s)
		}
	}
}

func TestInstallEntryNeverReplacesADifferentScript(t *testing.T) {
	h, b := home(t), bundle(t)
	if _, err := InstallEntry(h, b); err != nil {
		t.Fatal(err)
	}
	if err := ownFolder(filepath.Join(h, "offload")); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(h, "offload")); st.Mode().Perm() != 0o700 {
		t.Fatal(st.Mode())
	}
	if _, err := InstallEntry(h, b); err != nil {
		t.Fatal("installing again:", err)
	}
	entry := filepath.Join(h, "offload", "entry.py")
	put(t, entry, "print('mine')\n", 0o644)
	if _, err := InstallEntry(h, b); err == nil {
		t.Fatal("replaced a different entry script")
	}
	if data, _ := os.ReadFile(entry); string(data) != "print('mine')\n" {
		t.Fatal("changed it anyway")
	}
	put(t, filepath.Join(b, "entry.py"), "print('other')\n", 0o644)
	if _, err := InstallEntry(home(t), b); err == nil {
		t.Fatal("installed an entry script that isn't Fleet's")
	}
}

func TestMakePairKeyKeepsThePrivateKeyAndNeverReplacesOne(t *testing.T) {
	h := home(t)
	key, err := MakePairKey(context.Background(), h, "follow")
	if err != nil || !ed25519Key.MatchString(key) {
		t.Fatal(key, err)
	}
	st, err := os.Stat(PairKeyPath(h, "follow"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	if ssh, _ := os.Stat(filepath.Dir(PairKeyPath(h, "follow"))); ssh.Mode().Perm() != 0o700 {
		t.Fatal(ssh.Mode())
	}
	if _, err := MakePairKey(context.Background(), h, "follow"); err == nil {
		t.Fatal("replaced the link's key")
	}
}

func TestAllowPairKeyAddsOnlyTheLimitedLine(t *testing.T) {
	h, b := home(t), bundle(t)
	if _, err := InstallEntry(h, b); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(h, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(keys), 0o700); err != nil {
		t.Fatal(err)
	}
	other := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat("B", 43) + " me@laptop"
	put(t, keys, other, 0o600) // no newline at the end
	for _, bad := range []string{"", pairKey + " comment", "restrict " + pairKey, "ssh-rsa AAAA"} {
		if _, err := AllowPairKey(h, bad, nil); err == nil {
			t.Errorf("added %q", bad)
		}
	}
	if _, err := AllowPairKey(h, pairKey, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := AllowPairKey(h, pairKey, nil); err != nil {
		t.Fatal("adding it again:", err)
	}
	data, _ := os.ReadFile(keys)
	if string(data) != other+"\n"+AuthorizedLine(h, pairKey, nil)+"\n" {
		t.Fatalf("%q", data)
	}
	tk := task()
	tk.Role = "follower"
	if err := (&Checks{Home: h}).Follower(tk); err != nil {
		t.Fatal("Fleet's final checks don't accept what Fleet's steps made:", err)
	}

	h2 := home(t)
	put(t, filepath.Join(h2, ".ssh", "authorized_keys"), pairKey+"\n", 0o600)
	if _, err := AllowPairKey(h2, pairKey, nil); err == nil || !strings.Contains(err.Error(), "another form") {
		t.Fatal(err)
	}
}

func TestPairKeyWaitsOnlyForThisRun(t *testing.T) {
	old := keyPoll
	keyPoll = time.Millisecond
	t.Cleanup(func() { keyPoll = old })
	tasks := []*Task{{Run: runID, State: "setting-up"}, {Run: runID, State: "setting-up", PairKey: pairKey}}
	r := &Runner{Wait: time.Second, Current: func(context.Context) (*Task, error) {
		t := tasks[0]
		if len(tasks) > 1 {
			tasks = tasks[1:]
		}
		return t, nil
	}}
	if k, err := r.pairKey(context.Background(), runID); err != nil || k != pairKey {
		t.Fatal(k, err)
	}
	r.Current = func(context.Context) (*Task, error) { return &Task{Run: runID, State: "checking"}, nil }
	if _, err := r.pairKey(context.Background(), runID); err == nil {
		t.Fatal("waited after the run moved on")
	}
	r.Wait = 20 * time.Millisecond
	r.Current = func(context.Context) (*Task, error) { return &Task{Run: runID, State: "setting-up"}, nil }
	if _, err := r.pairKey(context.Background(), runID); err == nil || !strings.Contains(err.Error(), "in time") {
		t.Fatal(err)
	}
}

func TestAFollowerWithFleetsAdminKeyIsRefused(t *testing.T) {
	h := home(t)
	tk := task()
	tk.Role = "follower"
	if p := PlanFor(h, "", tk, "", ""); len(p.Problems) != 0 {
		t.Fatal(p.Problems)
	}
	put(t, filepath.Join(h, ".ssh", "tunnelkit-admin"), "x", 0o600)
	if p := PlanFor(h, "", tk, "", ""); len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "admin key") {
		t.Fatal(p.Problems)
	}
}
