package offload

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// protected are the places, in the home folder, where a change always needs its own approval, even in
// an approved plan. Claude's Bash sandbox must also refuse to write to them (see step 0 of the plan).
var protected = []string{
	".ssh", ".claude", ".claude.json", ".config/claude", ".gnupg", ".aws", ".netrc", ".npmrc",
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".bash_login",
	".bash_logout", ".profile", ".gitconfig", ".config/git", ".config/fleet", ".config/offload",
	"Library/LaunchAgents", "Library/Keychains", "Library/Application Support/Fleet",
	"Library/Application Support/ClaudeCode", "Applications/Fleet.app",
}

// secret are the places Claude can't read during setup at all.
var secret = []string{".ssh", ".gnupg", ".aws", ".netrc", ".npmrc", "Library/Keychains", ".config/gh",
	".config/gcloud", ".config/fleet", ".docker/config.json", ".git-credentials",
	"Library/Application Support/Fleet"}

// within says whether path is dir or in it. macOS disks usually ignore case, so this does too.
func within(path, dir string) bool {
	p, d := strings.ToLower(filepath.Clean(path)), strings.ToLower(filepath.Clean(dir))
	return p == d || strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/")
}

// Real checks that path is a full, plain path with no links anywhere in it, and returns it. The last
// part, or several, may not exist yet. Refusing every link means the path an admin sees is where the
// change happens. The gate checks again just before it allows the action.
func Real(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
		return "", errors.New("the path must be a full, plain path")
	}
	at := "/"
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		at = filepath.Join(at, part)
		st, err := os.Lstat(at)
		if errors.Is(err, os.ErrNotExist) {
			return path, nil // nothing below here can exist, so there are no more links
		}
		if err != nil {
			return "", fmt.Errorf("can't check %s", at)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%s is a link", at)
		}
		if at != path && !st.IsDir() {
			return "", fmt.Errorf("%s isn't a folder", at)
		}
		if at == path && !st.IsDir() && !st.Mode().IsRegular() {
			return "", fmt.Errorf("%s isn't a regular file", at)
		}
		if at == path && st.Mode().IsRegular() && links(st) > 1 {
			return "", fmt.Errorf("%s has another name elsewhere", at)
		}
	}
	return path, nil
}

// Protected says whether a change to path always needs its own approval. Anything outside the home
// folder does too, and so does a folder that holds a protected place.
func Protected(home, path string) bool {
	if !within(path, home) || within(home, path) {
		return true
	}
	for _, p := range protected {
		if place := filepath.Join(home, p); within(path, place) || within(place, path) {
			return true
		}
	}
	return false
}

// Readable says whether Claude may read path while it looks around: it must be in one of roots, and
// not a place or file that usually holds secrets.
func Readable(home string, roots []string, path string) bool {
	ok := false
	for _, r := range roots {
		ok = ok || (within(path, r) && !within(home, r))
	}
	for _, s := range secret {
		ok = ok && !within(path, filepath.Join(home, s))
	}
	for _, part := range strings.Split(strings.ToLower(path), "/") {
		ok = ok && !secretName(part)
	}
	return ok
}

func secretName(n string) bool {
	if n == ".env" || n == ".envrc" || strings.HasSuffix(n, ".env") || strings.HasPrefix(n, ".env.") {
		return !strings.HasSuffix(n, ".example") && !strings.HasSuffix(n, ".sample") && !strings.HasSuffix(n, ".template")
	}
	for _, s := range []string{".pem", ".p8", ".p12", ".pfx", ".key", ".jks", ".keystore", ".kdbx", ".tfvars",
		".tfstate", ".mobileprovision"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	for _, s := range []string{"id_rsa", "id_ed25519", "id_ecdsa", ".netrc", ".npmrc", ".pypirc", ".pgpass",
		".git-credentials", "credentials", "credentials.json", "secrets", "secrets.json"} {
		if n == s {
			return true
		}
	}
	return strings.Contains(n, ".tfstate.")
}
