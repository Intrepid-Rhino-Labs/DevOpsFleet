package offload

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
)

// Fleet's own steps are the two Claude can't do inside its sandbox, whose commands can write only to its
// work folder: making the pair's key and installing offload. Claude asks for them, an admin approves each
// one, and then fixed code here does it. Neither takes any input from Claude, and neither replaces
// anything that's already there.

// OffloadTree is the git tree of the offload/ folder Fleet.app bundles. A test keeps it in step with the
// repo, and the bundle is installed only if it still has this tree.
const OffloadTree = "d4ea43c4accd3de6f38448289b90e4fa0ea897f8"

// legacyKeyHome is the one pair key a leader had before it could lead several followers. A pair set up
// then keeps using it until it's removed.
const legacyKeyHome = "~/.ssh/fleet_offload_ed25519"

// keyHomeFor is where Fleet makes a pair's key on the leader: one key per follower, so removing one
// follower revokes only that follower. follower must match safeName.
func keyHomeFor(follower string) string { return "~/.ssh/fleet_offload_" + follower + "_ed25519" }

// PairKeyPath is the pair's key on the leader.
func PairKeyPath(home, follower string) string { return expand(home, keyHomeFor(follower)) }

// pairKeyPaths are where this pair's key may be: its own path, or the one key from before.
func pairKeyPaths(home, follower string) []string {
	return []string{PairKeyPath(home, follower), expand(home, legacyKeyHome)}
}

// MakePairKey makes the pair's key and gives back its public half. The private half never leaves this Mac.
func MakePairKey(ctx context.Context, home, follower string) (string, error) {
	if !safeName.MatchString(follower) {
		return "", errors.New("the follower's name can't be part of a file name")
	}
	path := PairKeyPath(home, follower)
	for _, p := range []string{path, path + ".pub"} {
		if _, err := os.Lstat(p); err == nil {
			return "", fmt.Errorf("%s is already there, so it wasn't replaced", p)
		}
	}
	ssh := filepath.Dir(path)
	if _, err := os.Lstat(ssh); errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(ssh, 0o700); err != nil {
			return "", err
		}
	}
	if err := ownFolder(ssh); err != nil {
		return "", fmt.Errorf("~/.ssh: %w", err)
	}
	out, err := exec.CommandContext(ctx, "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", path).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ssh-keygen failed: %s", strings.TrimSpace(string(out)))
	}
	pub, err := ownFile(path+".pub", false)
	if err != nil {
		return "", fmt.Errorf("the new public key: %w", err)
	}
	key := strings.Join(strings.Fields(string(pub)), " ")
	if !ed25519Key.MatchString(key) {
		return "", errors.New("the new public key isn't a bare ed25519 key")
	}
	return key, nil
}

// skillHome is where Claude Code finds offload's skill, which tells every session on the leader to work in
// parallel and when to send heavy commands to a follower. It's a link into the installed offload, so it's
// updated with it.
const skillHome = "~/.claude/skills/offload"

func skillTarget(home string) string {
	return filepath.Join(home, ".local", "share", "fleet-offload", "current", "skill")
}

// skillState says whether offload's skill is linked on this Mac, and whether the link can be made: nothing is
// there yet. A skill of the user's own with that name is neither, and is left alone.
func skillState(home string) (linked, free bool) {
	link := expand(home, skillHome)
	if _, err := os.Lstat(link); err != nil {
		return false, errors.Is(err, fs.ErrNotExist)
	}
	target, err := os.Readlink(link)
	return err == nil && target == skillTarget(home), false
}

// InstallSkill links offload's skill for this user's Claude sessions. It never replaces anything.
func InstallSkill(home string) (string, error) {
	linked, free := skillState(home)
	switch {
	case linked:
		return "Its skill was already installed.", nil
	case !free:
		return "", fmt.Errorf("%s is already there and isn't Fleet's, so it wasn't replaced", skillHome)
	}
	link := expand(home, skillHome)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return "", err
	}
	if err := os.Symlink(skillTarget(home), link); err != nil {
		return "", err
	}
	return "Installed its skill: Claude sessions started from now on can use it.", nil
}

// InstallOffload installs the bundled offload on the leader, as offload/install does. Its skill is
// InstallSkill's, only when the approved step names it. The bundle must be OffloadTree.
func InstallOffload(home, bundle string) (string, error) {
	if got, err := TreeHash(bundle); err != nil || got != OffloadTree {
		return "", errors.New("Fleet's copy of offload isn't the one this build expects")
	}
	base := filepath.Join(home, ".local", "share", "fleet-offload")
	bin := filepath.Join(home, ".local", "bin")
	for _, link := range []string{filepath.Join(bin, "offload"), filepath.Join(base, "current")} {
		if st, err := os.Lstat(link); err == nil && st.Mode()&fs.ModeSymlink == 0 {
			return "", fmt.Errorf("%s isn't a link, so it wasn't replaced", link)
		}
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(bin, 0o755); err != nil {
		return "", err
	}
	dest := filepath.Join(base, OffloadTree)
	if st, err := os.Lstat(dest); err == nil {
		if got, err := TreeHash(dest); !st.IsDir() || err != nil || got != OffloadTree {
			return "", fmt.Errorf("%s has changed, so it wasn't used", dest)
		}
	} else {
		tmp, err := os.MkdirTemp(base, ".install.")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(tmp)
		if err := copyTree(bundle, tmp); err != nil {
			return "", err
		}
		if got, err := TreeHash(tmp); err != nil || got != OffloadTree {
			return "", errors.New("the copy of offload isn't complete")
		}
		if err := os.Chmod(tmp, 0o755); err != nil {
			return "", err
		}
		if err := os.Rename(tmp, dest); err != nil {
			return "", err
		}
	}
	// Recorded before the link moves: a tree Fleet pointed at is always one a later Fleet may replace.
	if err := recordInstalled(base, OffloadTree); err != nil {
		return "", err
	}
	if err := point(OffloadTree, filepath.Join(base, "current")); err != nil {
		return "", err
	}
	if err := point(filepath.Join(base, "current", "bin", "offload"), filepath.Join(bin, "offload")); err != nil {
		return "", err
	}
	return fmt.Sprintf("Installed offload %s. ~/.local/bin/offload now runs it.", OffloadTree[:12]), nil
}

// InstallEntry puts offload's entry script on the follower, in a private ~/offload. The pair's key can run
// only this script there.
func InstallEntry(home, bundle string) (string, error) {
	data, err := os.ReadFile(filepath.Join(bundle, "entry.py"))
	if sum := sha256.Sum256(data); err != nil || hex.EncodeToString(sum[:]) != EntrySHA {
		return "", errors.New("Fleet's copy of offload's entry script isn't the one this build expects")
	}
	dir := filepath.Join(home, "offload")
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return "", err
		}
	}
	if err := ownFolder(dir); err != nil {
		return "", fmt.Errorf("~/offload: %w", err)
	}
	entry := filepath.Join(dir, "entry.py")
	if _, err := os.Lstat(entry); err == nil {
		old, err := ownFile(entry, false)
		if err != nil || !bytes.Equal(old, data) {
			return "", errors.New("~/offload/entry.py is already there and different, so it wasn't replaced")
		}
		return "Offload's entry script was already in ~/offload.", nil
	}
	f, err := os.CreateTemp(dir, ".entry.")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Link(f.Name(), entry); err != nil { // fails if something appeared there meanwhile
		return "", err
	}
	return "Installed offload's entry script in ~/offload.", nil
}

// UpdateEntry replaces the follower's entry script with the one this Fleet ships, but only if the one there
// is from an earlier Fleet.
func UpdateEntry(home, bundle string) (string, error) {
	data, err := os.ReadFile(filepath.Join(bundle, "entry.py"))
	if sum := sha256.Sum256(data); err != nil || hex.EncodeToString(sum[:]) != EntrySHA {
		return "", errors.New("Fleet's copy of offload's entry script isn't the one this build expects")
	}
	dir := filepath.Join(home, "offload")
	if err := ownFolder(dir); err != nil {
		return "", fmt.Errorf("~/offload: %w", err)
	}
	entry := filepath.Join(dir, "entry.py")
	old, err := ownFile(entry, false)
	if err != nil {
		return "", fmt.Errorf("~/offload/entry.py: %w", err)
	}
	if bytes.Equal(old, data) {
		return "Offload's entry script was already this one.", nil
	}
	if !pastEntry(old) {
		return "", errors.New("~/offload/entry.py isn't one Fleet installed, so it wasn't replaced")
	}
	f, err := os.CreateTemp(dir, ".entry.")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(f.Name(), entry); err != nil {
		return "", err
	}
	return "Updated offload's entry script in ~/offload.", nil
}

func pastEntry(data []byte) bool {
	sum := sha256.Sum256(data)
	return slices.Contains(pastEntrySHAs, hex.EncodeToString(sum[:]))
}

// installedTree is the offload tree ~/.local/bin/offload runs, from Fleet's link, or "" if Fleet didn't install one.
func installedTree(home string) string {
	target, err := os.Readlink(filepath.Join(home, ".local", "share", "fleet-offload", "current"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

// installedByFleet is the record of the offload trees Fleet installed on this Mac, one to a line. offload/install
// from a checkout never writes it, so a copy from there isn't taken for one of Fleet's.
const installedByFleet = "installed-by-fleet"

func recordInstalled(base, tree string) error {
	path := filepath.Join(base, installedByFleet)
	if data, err := os.ReadFile(path); err == nil && slices.Contains(strings.Fields(string(data)), tree) {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(tree + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// fleets says Fleet installed this tree: this Fleet's, one in this Mac's record, or one an earlier Fleet bundled.
func fleets(home, tree string) bool {
	if tree == OffloadTree || slices.Contains(pastOffloadTrees, tree) {
		return true
	}
	data, err := os.ReadFile(filepath.Join(home, ".local", "share", "fleet-offload", installedByFleet))
	return err == nil && slices.Contains(strings.Fields(string(data)), tree)
}

// adopt puts the installed offload in this Mac's record when it is exactly the one this Fleet bundles, whoever
// installed it: one from a checkout that matches a release is that release's. Without this, a later Fleet would
// take it for a copy that isn't Fleet's and never update it. Its files are checked once, before it's recorded.
func adopt(home string) {
	base := filepath.Join(home, ".local", "share", "fleet-offload")
	if installedTree(home) != OffloadTree {
		return
	}
	if data, err := os.ReadFile(filepath.Join(base, installedByFleet)); err == nil && slices.Contains(strings.Fields(string(data)), OffloadTree) {
		return
	}
	if got, err := TreeHash(filepath.Join(base, OffloadTree)); err == nil && got == OffloadTree {
		recordInstalled(base, OffloadTree)
	}
}

// Stale says this Mac has an offload from an earlier Fleet: a leader's installed tree, or a follower's entry
// script. A pair it's in can then be updated, by Fleet itself if the pair allows that.
func Stale(home string) bool {
	adopt(home)
	if tree := installedTree(home); tree != "" && tree != OffloadTree && fleets(home, tree) {
		return true
	}
	data, err := os.ReadFile(filepath.Join(linkHome(home), "offload", "entry.py"))
	return err == nil && pastEntry(data)
}

// Other says this Mac's offload isn't one Fleet installed, such as one from a checkout. Fleet never replaces
// it by itself: it may be newer than Fleet's.
func Other(home string) bool {
	tree := installedTree(home)
	return tree != "" && !fleets(home, tree)
}

// point replaces a link in one step.
func point(target, link string) error {
	tmp := fmt.Sprintf("%s.new.%d", link, os.Getpid())
	os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// copyTree copies plain files and folders, keeping only whether a file can be run, as git does.
func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil || rel == "." {
			return err
		}
		dest := filepath.Join(to, rel)
		info, err := d.Info()
		switch {
		case err != nil:
			return err
		case d.IsDir():
			return os.Mkdir(dest, 0o755)
		case !info.Mode().IsRegular():
			return fmt.Errorf("%s isn't a plain file", rel)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		mode := fs.FileMode(0o644)
		if info.Mode()&0o100 != 0 {
			mode = 0o755
		}
		return os.WriteFile(dest, data, mode)
	})
}

// TreeHash is the git tree id of a folder of plain files, as git would record it. Links and other kinds
// of file aren't allowed.
func TreeHash(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	type entry struct {
		name, mode string
		sum        []byte
	}
	var all []entry
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		switch {
		case info.IsDir():
			h, err := TreeHash(path)
			if err != nil {
				return "", err
			}
			if h == emptyTree {
				continue // git doesn't keep empty folders
			}
			sum, _ := hex.DecodeString(h)
			all = append(all, entry{e.Name(), "40000", sum})
		case info.Mode().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			mode := "100644"
			if info.Mode()&0o100 != 0 {
				mode = "100755"
			}
			all = append(all, entry{e.Name(), mode, gitObject("blob", data)})
		default:
			return "", fmt.Errorf("%s isn't a plain file or folder", path)
		}
	}
	// git sorts a folder's name as if it ended in "/".
	key := func(e entry) string {
		if e.mode == "40000" {
			return e.name + "/"
		}
		return e.name
	}
	sort.Slice(all, func(i, j int) bool { return key(all[i]) < key(all[j]) })
	var body bytes.Buffer
	for _, e := range all {
		fmt.Fprintf(&body, "%s %s\x00", e.mode, e.name)
		body.Write(e.sum)
	}
	return hex.EncodeToString(gitObject("tree", body.Bytes())), nil
}

const emptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

func gitObject(kind string, data []byte) []byte {
	h := sha1.New()
	fmt.Fprintf(h, "%s %d\x00", kind, len(data))
	h.Write(data)
	return h.Sum(nil)
}

// AuthorizedLine is the only line for the pair's key in the follower's authorized_keys: it can run
// offload's entry script and nothing else. With ports, it may also listen on those of this Mac's loopback
// ports, and only those (forward.go).
func AuthorizedLine(home, key string, ports []int) string {
	return fmt.Sprintf(`restrict,%scommand="/usr/bin/python3 -I %s" %s`, forwardOptions(ports),
		filepath.Join(home, "offload", "entry.py"), key)
}

// AllowPairKey adds the pair's key to the follower's authorized_keys, limited to offload's entry script.
// The key is the one the relay approved, never one Claude typed. If the key is there already in any other
// form, nothing is changed.
func AllowPairKey(home, key string, ports []int) (string, error) {
	if !ed25519Key.MatchString(key) {
		return "", errors.New("the relay's key for this link isn't a bare ed25519 key")
	}
	if err := CheckForwards(ports); err != nil {
		return "", err
	}
	if !plainPath.MatchString(home) {
		return "", errors.New("this user's home folder has characters the key's command line can't hold")
	}
	ssh := filepath.Join(home, ".ssh")
	if _, err := os.Lstat(ssh); errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(ssh, 0o700); err != nil {
			return "", err
		}
	}
	if err := ownFolder(ssh); err != nil {
		return "", fmt.Errorf("~/.ssh: %w", err)
	}
	path, line := filepath.Join(ssh, "authorized_keys"), AuthorizedLine(home, key, ports)
	var old []byte
	if _, err := os.Lstat(path); err == nil {
		if old, err = ownFile(path, false); err != nil {
			return "", fmt.Errorf("~/.ssh/authorized_keys: %w", err)
		}
	}
	body := strings.Fields(key)[1]
	for _, l := range strings.Split(string(old), "\n") {
		if l = strings.TrimSpace(l); l == line {
			return "The link's key was already in ~/.ssh/authorized_keys.", nil
		} else if strings.Contains(l, body) {
			return "", errors.New("the link's key is already in ~/.ssh/authorized_keys in another form, so nothing was changed")
		}
	}
	note, err := guardKeyLine(line, key)
	if err != nil {
		return "", err
	}
	add := line + "\n"
	if len(old) > 0 && old[len(old)-1] != '\n' {
		add = "\n" + add
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(add); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return "Added the link's key to ~/.ssh/authorized_keys, limited to offload's entry script." + note, nil
}
