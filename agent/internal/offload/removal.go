package offload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Removing a pair. The relay ends its access first; then each Mac undoes what setup did that lets the
// leader in. Claude isn't started: the steps follow from the pair alone, and there's nothing to explain.
// Offload itself, ~/offload, its tools, Colima, job results and the user's other settings stay.

// RemovalPlan works out this Mac's cleanup. It only reads. key is the leader key the relay last approved
// for this pair, or "" if it never approved one.
func RemovalPlan(home string, t Task, key string) Plan {
	var p Plan
	if key != "" && !ed25519Key.MatchString(key) {
		p.Problems = append(p.Problems, "the relay's key for this link isn't a bare ed25519 key")
		return p
	}
	if t.Role == "follower" {
		home := linkHome(home)
		if key != "" {
			p.Steps = append(p.Steps, Step{Name: "remove_pair_key", Asks: true,
				Input: map[string]string{"path": "~/.ssh/authorized_keys", "line": AuthorizedLine(home, key, t.Forwards),
					"backup": "~/.ssh/authorized_keys.before-fleet-" + t.Run},
				Why: "Takes the leader's link key out, so it can't log in here even without the relay. ~/offload stays."})
		}
		return p
	}
	if !safeName.MatchString(t.Follower) {
		p.Problems = append(p.Problems, "the follower's name can't be part of a file name")
		return p
	}
	config, err := unpairedConfig(home, t.Follower)
	switch {
	case err != nil:
		p.Problems = append(p.Problems, fmt.Sprintf("~/%s/config.json: %v", settingsDir, err))
	case config != "":
		s, err := writeStep(home, "~/"+settingsDir+"/config.json", config, t.Run)
		if err != nil {
			p.Problems = append(p.Problems, fmt.Sprintf("~/%s/config.json: %v", settingsDir, err))
		} else {
			s.Why = "Offload stops sending jobs to " + t.Follower + ". Its other followers and settings stay."
			p.Steps = append(p.Steps, s)
		}
	}
	if key != "" {
		at := keyHomeFor(t.Follower)
		if _, err := os.Lstat(PairKeyPath(home, t.Follower)); err != nil {
			if _, err := os.Lstat(expand(home, legacyKeyHome)); err == nil {
				at = legacyKeyHome // a pair set up before a leader could have several followers
			}
		}
		p.Steps = append(p.Steps, Step{Name: "delete_pair_key", Asks: true,
			Input: map[string]string{"path": at, "key": key},
			Why:   "Deletes the link's private key and its public half, only if it's this link's key."})
	}
	return p
}

// legacyConnection says whether offload's config has the one pair connection of the old layout.
func legacyConnection(cfg map[string]any) bool {
	conn, _ := cfg["connection"].(map[string]any)
	return conn != nil && conn["key"] == legacyKeyHome && conn["relay_user"] == RelayLogin
}

// unpairedConfig is offload's config without this follower, or "" if it doesn't list it.
func unpairedConfig(home, follower string) (string, error) {
	cfg, err := readConfig(home)
	if err != nil {
		return "", err
	}
	followers, err := followersOf(cfg)
	if err != nil {
		return "", err
	}
	if _, there := followers[follower]; !there {
		return "", nil
	}
	delete(followers, follower)
	cfg["followers"] = followers
	delete(cfg, "connection")
	delete(cfg, "machine")
	out, err := json.MarshalIndent(cfg, "", "  ")
	return string(out) + "\n", err
}

// RemovePairKey takes the pair's line out of the follower's authorized_keys, after a backup: the line Fleet
// wrote, with whatever ports it had. If the key is there in any other form, nothing is changed: that's for a
// person to look at.
func RemovePairKey(home, key, backupAt string) (string, error) {
	if !ed25519Key.MatchString(key) {
		return "", errors.New("the relay's key for this link isn't a bare ed25519 key")
	}
	ssh := filepath.Join(home, ".ssh")
	path := filepath.Join(ssh, "authorized_keys")
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return "~/.ssh/authorized_keys isn't there, so there was nothing to take out.", nil
	}
	if err := ownFolder(ssh); err != nil {
		return "", fmt.Errorf("~/.ssh: %w", err)
	}
	old, err := ownFile(path, false)
	if err != nil {
		return "", fmt.Errorf("~/.ssh/authorized_keys: %w", err)
	}
	body := strings.Fields(key)[1]
	var keep []string
	removed := 0
	for _, l := range strings.SplitAfter(string(old), "\n") {
		t := strings.TrimSpace(l)
		_, fleets := fleetPorts(home, key, t)
		switch {
		case fleets:
			removed++
		case strings.Contains(t, body):
			return "", errors.New("the link's key is in ~/.ssh/authorized_keys in another form, so nothing was changed")
		default:
			keep = append(keep, l)
		}
	}
	if removed == 0 {
		return "The link's key wasn't in ~/.ssh/authorized_keys.", nil
	}
	backup := expand(home, backupAt)
	if !strings.HasPrefix(backupAt, "~/.ssh/authorized_keys.before-fleet-") || filepath.Dir(backup) != ssh {
		return "", errors.New("the backup isn't beside it")
	}
	if err := writeNew(backup, old); err != nil {
		return "", fmt.Errorf("the backup can't be made: %w", err)
	}
	if err := replaceFile(path, []byte(strings.Join(keep, ""))); err != nil {
		return "", err
	}
	return fmt.Sprintf("Took the link's key out of ~/.ssh/authorized_keys (backup: %s).", backupAt), nil
}

// DeletePairKey deletes the leader's key for this pair and its .pub, but only if it's the key given. It
// looks where this follower's key is made and where the one key from before was. Other keys stay.
func DeletePairKey(ctx context.Context, c *Checks, home, follower, key string) (string, error) {
	if !safeName.MatchString(follower) {
		return "", errors.New("the follower's name can't be part of a file name")
	}
	said := "The link key isn't there."
	for _, path := range pairKeyPaths(home, follower) {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if _, err := ownFile(path, true); err != nil {
			return "", fmt.Errorf("the link key there can't be checked: %v", err)
		}
		have, err := pairPublicKey(ctx, c, path)
		if err != nil {
			return "", err
		}
		if have != key {
			said = "The key there isn't this link's, so it was kept."
			continue
		}
		pub := path + ".pub"
		if st, err := os.Lstat(pub); err == nil {
			data, rerr := os.ReadFile(pub)
			if !st.Mode().IsRegular() || rerr != nil || keyOf(string(data)) != key {
				return "", errors.New("its .pub isn't this link's public key, so nothing was deleted")
			}
		}
		if err := os.Remove(path); err != nil {
			return "", err
		}
		if err := os.Remove(pub); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		return "Deleted the link's key.", nil
	}
	return said, nil
}

// writeNew writes a file that mustn't exist yet, never through a link.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// replaceFile puts data in place of path in one step, private to this user.
func replaceFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".fleet.")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// LeaderRemoved and FollowerRemoved are Fleet's checks after a removal: the pair's key can't be used here.
func LeaderRemoved(ctx context.Context, c *Checks, home, follower, key string) error {
	cfg := map[string]any{}
	if data, err := os.ReadFile(expand(home, "~/"+settingsDir+"/config.json")); err == nil {
		if json.Unmarshal(data, &cfg) != nil {
			return errors.New("offload's config can't be read")
		}
	}
	followers, err := followersOf(cfg)
	if err != nil {
		return errors.New("offload's config can't be read")
	}
	if _, there := followers[follower]; there {
		return fmt.Errorf("offload's config still sends jobs to %s", follower)
	}
	if key == "" {
		return nil
	}
	for _, path := range pairKeyPaths(home, follower) {
		if _, err := os.Lstat(path); err == nil {
			if have, err := pairPublicKey(ctx, c, path); err != nil || have == key {
				return errors.New("the link's key is still in ~/.ssh")
			}
		}
	}
	return nil
}

func FollowerRemoved(home, key string) error {
	if key == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(linkHome(home), ".ssh", "authorized_keys"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("~/.ssh/authorized_keys can't be read")
	}
	if strings.Contains(string(data), strings.Fields(key)[1]) {
		return errors.New("the link's key is still in ~/.ssh/authorized_keys")
	}
	return nil
}
