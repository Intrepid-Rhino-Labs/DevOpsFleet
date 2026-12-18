package main

import (
	"bufio"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
	"golang.org/x/crypto/ssh"
)

// tunnelKit is where a TunnelKit relay (Caddy, oauth2-proxy, sshd, fleet-api) keeps what the Go relay
// takes over when it replaces it on the same host.
type tunnelKit struct {
	State     string // fleet-api's state: machines, enrollments, vaults, layouts, slots, offload, …
	HostKey   string // sshd's host key, which every Mac pins
	AdminPub  string // the key joining Macs trust for SSH logins through their tunnel
	WWW       string // the published release.json and join.sh
	Downloads string // the Fleet.app zips
	OAuth     string // oauth2-proxy's settings: CLIENT_ID and GITHUB_USER (the allowlist)
	Secrets   string // oauth2-proxy's secrets: OAUTH2_PROXY_CLIENT_SECRET
	RelayConf string // FLEET_RELAY_HOST
}

var tunnelKitPaths = tunnelKit{State: "/var/lib/fleet", HostKey: "/etc/ssh/ssh_host_ed25519_key",
	AdminPub: "/srv/fleet/admin.pub", WWW: "/srv/fleet/www", Downloads: "/srv/fleet/downloads",
	OAuth: "/etc/oauth2-proxy/settings.env", Secrets: "/etc/oauth2-proxy/secrets.env", RelayConf: "/etc/fleet/relay.conf"}

// importTunnelKit copies a TunnelKit relay into dir, which must hold no relay yet. It only reads the old
// relay's files, so stopping this relay and starting the old units again puts things back as they were.
// relay.json is written last: a failed import leaves no relay that would start.
func importTunnelKit(dir store.Dir, tk tunnelKit) error {
	for _, f := range []string{"relay.json", "machines.json", "people.json"} {
		if _, err := os.Stat(dir.Path(f)); err == nil {
			return fmt.Errorf("%s already has %s: import only into a new relay", dir, f)
		}
	}
	conf, err := envFile(tk.RelayConf)
	if err != nil {
		return err
	}
	oauth, err := envFile(tk.OAuth)
	if err != nil {
		return err
	}
	secrets, err := envFile(tk.Secrets)
	if err != nil {
		return err
	}
	host := conf["FLEET_RELAY_HOST"]
	if host == "" || strings.ContainsAny(host, "/: ") {
		return fmt.Errorf("%s names no FLEET_RELAY_HOST", tk.RelayConf)
	}
	var logins []string
	for _, l := range strings.Split(oauth["GITHUB_USER"], ",") {
		if l = strings.TrimSpace(l); l != "" {
			logins = append(logins, l)
		}
	}
	if len(logins) == 0 {
		return fmt.Errorf("%s names no GITHUB_USER: no one could sign in", tk.OAuth)
	}

	key, err := os.ReadFile(tk.HostKey)
	if err != nil {
		return err
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return fmt.Errorf("%s: %w", tk.HostKey, err)
	}
	if _, ok := signer.PublicKey().(ssh.CryptoPublicKey).CryptoPublicKey().(ed25519.PublicKey); !ok {
		return fmt.Errorf("%s isn't an ed25519 key", tk.HostKey)
	}

	if err := os.MkdirAll(string(dir), 0o700); err != nil {
		return err
	}
	if err := copyTree(tk.State, string(dir)); err != nil {
		return fmt.Errorf("copying %s: %w", tk.State, err)
	}
	// Every relay that has had a Mac has the registry; a copy without one copied the wrong thing.
	if _, err := os.Stat(dir.Path("machines.json")); err != nil {
		return fmt.Errorf("%s has no machines.json: is it the TunnelKit relay's state?", tk.State)
	}
	if err := os.WriteFile(dir.Path("ssh_host_ed25519_key"), key, 0o600); err != nil {
		return err
	}
	if b, err := os.ReadFile(tk.AdminPub); err == nil {
		if err := os.WriteFile(dir.Path("admin_pubkey"), b, 0o600); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	rel := dir.Path("release")
	for _, f := range []string{"release.json", "join.sh"} {
		if err := copyFile(filepath.Join(tk.WWW, f), filepath.Join(rel, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := copyTree(tk.Downloads, filepath.Join(rel, "download")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("copying %s: %w", tk.Downloads, err)
	}
	if err := (&auth.People{Dir: dir}).Import(logins); err != nil {
		return err
	}

	set := Settings{Host: host, SSHAddr: ":22", HTTPS: true}
	if oauth["CLIENT_ID"] != "" && secrets["OAUTH2_PROXY_CLIENT_SECRET"] != "" {
		set.GitHubID, set.GitHubSecret = oauth["CLIENT_ID"], secrets["OAUTH2_PROXY_CLIENT_SECRET"]
		set.GitHubCallback = "/oauth2/callback" // the GitHub app's callback stays as it was
	}
	return store.Save(dir.Path("relay.json"), set, 0o600)
}

// envFile reads KEY=VALUE lines, as systemd's EnvironmentFile does for the simple files TunnelKit wrote.
func envFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, sc.Err()
}

// copyTree copies the folders and regular files under from into to, private to the relay. from may be a
// link (fleet-api's DynamicUser state is /var/lib/fleet -> private/fleet); links inside it, and anything
// else that isn't a folder or a regular file, are left out.
func copyTree(from, to string) error {
	from, err := filepath.EvalSymlinks(from)
	if err != nil {
		return err
	}
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		dst := filepath.Join(to, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(dst, 0o700)
		case d.Type().IsRegular():
			return copyFile(p, dst)
		}
		return nil
	})
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
