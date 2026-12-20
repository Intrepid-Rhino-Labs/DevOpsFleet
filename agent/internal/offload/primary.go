package offload

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// A follower may serve several leaders. One is primary: offload keeps its instruction files in the follower's
// ~/.claude, and each other leader's in a folder of its own. Fleet writes the primary's name in primaryHome, where
// offload's worker reads it. Without that file, whoever asks is taken for the only leader.

const primaryHome = "~/offload/primary"

// primaryStep writes the name, on the follower. name is "" when no leader is primary.
func primaryStep(name string) Step {
	why := "Keeps " + name + "'s instruction files in this Mac's ~/.claude, and any other leader's in a folder of its own under ~/offload/leaders."
	if name == "" {
		why = "No leader is this Mac's primary one, so each leader's instruction files go in a folder of its own under ~/offload/leaders."
	}
	return Step{Name: "set_primary", Input: map[string]string{"path": primaryHome, "primary": name}, Why: why}
}

func checkPrimary(t Task) error {
	if t.Primary == nil || (*t.Primary != "" && !safeName.MatchString(*t.Primary)) {
		return errors.New("the primary leader's name isn't valid")
	}
	return nil
}

// PrimaryPlan is an update that only changes which leader is primary. The leader then sends its instruction files,
// once the follower knows.
func PrimaryPlan(t Task) Plan {
	if err := checkPrimary(t); err != nil {
		return Plan{Problems: []string{err.Error()}}
	}
	if t.Role == "follower" {
		return Plan{Steps: []Step{primaryStep(*t.Primary)}}
	}
	return Plan{Steps: []Step{{Name: "offload", Later: true, Input: map[string]string{"command": "offload sync-instructions"},
		Why: "Copies this user's Claude instructions into " + t.Follower + "'s ~/.claude, in place of the last primary leader's."}}}
}

// SetPrimary writes the primary leader's name on the follower.
func SetPrimary(home, name string) (string, error) {
	dir, path := filepath.Join(home, "offload"), expand(home, primaryHome)
	if err := ownFolder(dir); err != nil {
		return "", fmt.Errorf("~/offload: %w", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		if _, err := ownFile(path, false); err != nil {
			return "", fmt.Errorf("%s: %w", primaryHome, err)
		}
	}
	if err := replaceFile(path, []byte(name+"\n")); err != nil {
		return "", err
	}
	if name == "" {
		return "No leader is primary here.", nil
	}
	return name + " is this Mac's primary leader.", nil
}

// primaryIs checks the name on the follower.
func primaryIs(home, name string) error {
	data, err := ownFile(expand(home, primaryHome), false)
	if err != nil {
		return fmt.Errorf("%s: %v", primaryHome, err)
	}
	if strings.TrimSpace(string(data)) != name {
		return fmt.Errorf("%s doesn't name the primary leader", primaryHome)
	}
	return nil
}

// CanShare says whether this Mac, id on Fleet, can be in a pair whose follower has several leaders: what's installed is this
// Fleet's offload, if anything is, and, if it leads, its jobs name it as the relay does.
func CanShare(home, id string) bool {
	if tree := installedTree(home); tree != "" && tree != OffloadTree {
		return false
	}
	cfg, err := readConfig(home)
	if err != nil {
		return false
	}
	followers, err := followersOf(cfg)
	if err != nil {
		return false
	}
	names, _ := cfg["names"].(map[string]any)
	leader, _ := names["leader_full"].(string)
	return len(followers) == 0 || leader == id
}
