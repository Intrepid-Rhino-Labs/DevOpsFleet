package offload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Account is a Claude account signed in on this Mac. Claude Code keeps one for each settings folder: ~/.claude, or
// the one CLAUDE_CONFIG_DIR names. Only a Mac's owner is told of its accounts.
type Account struct {
	ID    string `json:"id"` // "" is the one plain claude uses; otherwise accountID of its folder
	Email string `json:"email"`
	Plan  string `json:"plan"` // such as max; "" when Claude doesn't say
}

const maxAccounts = 8

var (
	accountName = regexp.MustCompile(`\A[0-9a-f]{16}\z`)
	errAccount  = errors.New("the Claude account chosen for the review isn't on this Mac now. Start again with another one, or without Claude's review")
)

// accountID names a settings folder without saying where it is.
func accountID(dir string) string {
	sum := sha256.Sum256([]byte("fleet claude account\n" + dir))
	return hex.EncodeToString(sum[:8])
}

// accountFolders are the settings folders beside ~/.claude, by id: those in the home folder and ~/.config with claude
// in their name that Claude has used. Claude writes to the folder it's given, so one it never used is left out, and
// so is a link or a folder others can change.
func accountFolders(home string) map[string]string {
	found := map[string]string{}
	for _, in := range []string{home, filepath.Join(home, ".config")} {
		entries, _ := os.ReadDir(in) // sorted by name
		for _, e := range entries {
			dir := filepath.Join(in, e.Name())
			if len(found) == maxAccounts-1 {
				return found
			}
			if !strings.Contains(strings.ToLower(e.Name()), "claude") || within(dir, filepath.Join(home, ".claude")) {
				continue
			}
			if _, err := Real(dir); err != nil || ownFolder(dir) != nil {
				continue
			}
			if st, err := os.Lstat(filepath.Join(dir, ".claude.json")); err == nil && st.Mode().IsRegular() && mine(st) {
				found[accountID(dir)] = dir
			}
		}
	}
	return found
}

// accountFolder is the settings folder of the account a run's review names. The id comes from the relay, so it only
// ever picks among the folders this Mac finds itself.
func accountFolder(home, id string) (string, error) {
	if dir := accountFolders(home)[id]; accountName.MatchString(id) && dir != "" {
		return dir, nil
	}
	return "", errAccount
}

// Accounts finds the Claude accounts signed in on this Mac, the one plain claude uses first.
type Accounts struct {
	Home, User string
	Find       func(context.Context) (Claude, error)

	mu   sync.Mutex
	at   time.Time
	kept []Account
}

const accountsKept = 30 * time.Second

func (a *Accounts) List(ctx context.Context) []Account {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.at.IsZero() && time.Since(a.at) < accountsKept {
		return a.kept
	}
	a.kept, a.at = []Account{}, time.Now()
	found, _ := a.Find(ctx)
	if found.Path == "" {
		return a.kept // an untested version won't do for a review, but it can say who is signed in
	}
	folders := accountFolders(a.Home)
	folders[""] = ""
	said := make(chan signedIn, len(folders))
	for id, dir := range folders {
		go func() { said <- a.ask(ctx, found.Path, id, dir) }()
	}
	var all []signedIn
	for range folders {
		if s := <-said; s.ok {
			all = append(all, s)
		}
	}
	slices.SortFunc(all, func(x, y signedIn) int { return strings.Compare(x.dir, y.dir) })
	same := map[string]bool{}
	for _, s := range all {
		if who := s.Email + "\n" + s.org; !same[who] { // one account signed in twice is one choice
			same[who] = true
			a.kept = append(a.kept, s.Account)
		}
	}
	return a.kept
}

type signedIn struct {
	Account
	dir, org string
	ok       bool
}

// ask has Claude Code say who is signed in with the settings folder dir. Fleet never reads a sign-in itself.
func (a *Accounts) ask(ctx context.Context, claude, id, dir string) signedIn {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, claude, "auth", "status", "--json")
	cmd.Env, cmd.Dir, cmd.WaitDelay = Launch{Home: a.Home, Config: dir}.env(a.User), "/", time.Second
	out := &limited{left: 16 << 10}
	cmd.Stdout = out
	var s struct {
		LoggedIn                       bool
		Email, OrgID, SubscriptionType string
	}
	if cmd.Run() != nil || json.Unmarshal(out.data, &s) != nil || !s.LoggedIn || !plainText(s.Email, 200) || s.Email == "" {
		return signedIn{}
	}
	if !plainText(s.SubscriptionType, 40) {
		s.SubscriptionType = ""
	}
	return signedIn{Account{id, s.Email, s.SubscriptionType}, dir, s.OrgID, true}
}

// plainText says whether s is short and has nothing but visible ASCII and spaces.
func plainText(s string, most int) bool {
	return len(s) <= most && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}
