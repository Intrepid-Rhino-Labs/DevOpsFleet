package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
	"golang.org/x/crypto/ssh"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// oldRelay is a TunnelKit relay's files, as its hosts hold them.
func oldRelay(t *testing.T) (tunnelKit, ssh.PublicKey) {
	root := t.TempDir()
	// As systemd's DynamicUser keeps it: /var/lib/fleet is a link to private/fleet.
	os.MkdirAll(root+"/var/lib/private/fleet", 0o700)
	os.Symlink("private/fleet", root+"/var/lib/fleet")
	tk := tunnelKit{State: root + "/var/lib/fleet", HostKey: root + "/etc/ssh/ssh_host_ed25519_key", AdminPub: root + "/srv/fleet/admin.pub",
		WWW: root + "/srv/fleet/www", Downloads: root + "/srv/fleet/downloads", OAuth: root + "/etc/oauth2-proxy/settings.env",
		Secrets: root + "/etc/oauth2-proxy/secrets.env", RelayConf: root + "/etc/fleet/relay.conf"}
	write(t, tk.State+"/machines.json", `[{"id":"studio","index":0,"status":"active","pubkey":"ssh-ed25519 AAAA"}]`)
	write(t, tk.State+"/vault/adalovelace.json", `{"v":1}`)
	write(t, tk.State+"/layouts/studio.json", `{}`)
	write(t, tk.State+"/offload-audit-2026-12.jsonl", "{}\n")
	os.Symlink("/etc/passwd", tk.State+"/link")
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	write(t, tk.HostKey, string(pem.EncodeToMemory(block)))
	signer, _ := ssh.NewSignerFromKey(priv)
	write(t, tk.AdminPub, "ssh-ed25519 AAAAadmin admin\n")
	write(t, tk.WWW+"/release.json", `{"version":"0.9.0"}`)
	write(t, tk.WWW+"/join.sh", "#!/bin/sh\n")
	write(t, tk.WWW+"/index.html", "old dashboard")
	write(t, tk.Downloads+"/Fleet-0.9.0.zip", "zip")
	write(t, tk.OAuth, "CLIENT_ID=abc123\nGITHUB_USER=AdaLovelace,ada\n")
	write(t, tk.Secrets, "OAUTH2_PROXY_CLIENT_SECRET=\"s3cret\"\nOAUTH2_PROXY_COOKIE_SECRET=x\n")
	write(t, tk.RelayConf, "FLEET_RELAY_HOST=fleet.example.com\n")
	return tk, signer.PublicKey()
}

func TestATunnelKitRelayIsImportedWhole(t *testing.T) {
	tk, hostPub := oldRelay(t)
	dir := store.Dir(t.TempDir() + "/fleet-relay")
	if err := importTunnelKit(dir, tk); err != nil {
		t.Fatal(err)
	}
	set, err := loadSettings(dir)
	if err != nil || set.Host != "fleet.example.com" || set.SSHAddr != ":22" || !set.HTTPS || set.SSHPort != 22 ||
		set.GitHubID != "abc123" || set.GitHubSecret != "s3cret" || set.GitHubCallback != "/oauth2/callback" {
		t.Fatalf("%+v %v", set, err)
	}
	key, err := hostKey(dir)
	if err != nil || !bytes.Equal(key.PublicKey().Marshal(), hostPub.Marshal()) {
		t.Fatal("the Macs' pinned host key wasn't kept", err)
	}
	for f, want := range map[string]string{"machines.json": "studio", "vault/adalovelace.json": `{"v":1}`, "layouts/studio.json": "{}",
		"offload-audit-2026-12.jsonl": "{}", "admin_pubkey": "AAAAadmin", "release/release.json": "0.9.0",
		"release/join.sh": "#!/bin/sh", "release/download/Fleet-0.9.0.zip": "zip"} {
		b, err := os.ReadFile(dir.Path(f))
		if err != nil || !strings.Contains(string(b), want) {
			t.Fatalf("%s: %q %v", f, b, err)
		}
		if st, _ := os.Stat(dir.Path(f)); st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v", f, st.Mode())
		}
	}
	for _, f := range []string{"link", "release/index.html"} {
		if _, err := os.Lstat(dir.Path(f)); err == nil {
			t.Fatalf("%s was copied", f)
		}
	}
	people, _ := (&auth.People{Dir: dir}).List()
	if len(people) != 2 || people[0].GitHubLogin != "AdaLovelace" || people[0].Role != auth.Owner || people[0].Vault() != "AdaLovelace" ||
		people[1].Role != auth.Admin {
		t.Fatalf("%+v", people)
	}
	// Once there, never again: a second import would overwrite what the relay has written since.
	if err := importTunnelKit(dir, tk); err == nil || !strings.Contains(err.Error(), "already has") {
		t.Fatal(err)
	}
	// The old relay's files are untouched, for a rollback.
	if b, _ := os.ReadFile(tk.State + "/machines.json"); !strings.Contains(string(b), "studio") {
		t.Fatal("the old state changed")
	}
}

func TestAnImportThatCantFinishLeavesNoRelayToStart(t *testing.T) {
	for name, spoil := range map[string]func(tk *tunnelKit){
		"no allowlist": func(tk *tunnelKit) { write(t, tk.OAuth, "CLIENT_ID=abc\n") },
		"no host":      func(tk *tunnelKit) { write(t, tk.RelayConf, "X=1\n") },
		"no host key":  func(tk *tunnelKit) { os.Remove(tk.HostKey) },
		"an RSA key": func(tk *tunnelKit) {
			write(t, tk.HostKey, "-----BEGIN OPENSSH PRIVATE KEY-----\nnope\n-----END OPENSSH PRIVATE KEY-----\n")
		},
		"no state":       func(tk *tunnelKit) { os.Remove(tk.State) },
		"no registry":    func(tk *tunnelKit) { os.Remove(tk.State + "/machines.json") },
		"no oauth files": func(tk *tunnelKit) { os.Remove(tk.Secrets) },
	} {
		tk, _ := oldRelay(t)
		spoil(&tk)
		dir := store.Dir(t.TempDir())
		if err := importTunnelKit(dir, tk); err == nil {
			t.Fatalf("%s: imported", name)
		}
		if _, err := os.Stat(dir.Path("relay.json")); err == nil {
			t.Fatalf("%s: left a relay.json", name)
		}
	}
}
