// Package enroll asks a fleet relay to let this Mac join, and waits for approval.
package enroll

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

type Request struct {
	Hostname string `json:"hostname"`
	Model    string `json:"model"`
	Arch     string `json:"arch"`
	OS       string `json:"os"`
	MacUser  string `json:"mac_user"`
	Pubkey   string `json:"pubkey"`
	Mode     string `json:"mode,omitempty"`
}

type Started struct {
	Request     string `json:"request"`
	Token       string `json:"token"`
	PairingCode string `json:"pairing_code"`
	PollSeconds int    `json:"poll_seconds"`
}

type Result struct {
	Status  string `json:"status"` // pending | rejected | approved
	Machine struct {
		ID       string       `json:"id"`
		Label    string       `json:"label"`
		Ports    config.Ports `json:"ports"`
		AgentKey string       `json:"agent_key"`
		Mode     string       `json:"mode"`
	} `json:"machine"`
	Compute     *config.Compute `json:"compute"`
	Relay       config.Relay    `json:"relay"`
	AdminPubkey string          `json:"admin_pubkey"`
	Dashboard   string          `json:"dashboard"`
}

var client = &http.Client{Timeout: 20 * time.Second}

func apiError(res *http.Response) error {
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&body)
	if body.Error != "" {
		return fmt.Errorf("relay: %s", body.Error)
	}
	return fmt.Errorf("relay: HTTP %d", res.StatusCode)
}

func Start(ctx context.Context, base string, req Request) (*Started, error) {
	b, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/enroll", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	res, err := client.Do(hr)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		return nil, apiError(res)
	}
	var s Started
	if err := json.NewDecoder(res.Body).Decode(&s); err != nil {
		return nil, err
	}
	if s.PollSeconds < 1 {
		s.PollSeconds = 3
	}
	return &s, nil
}

func Poll(ctx context.Context, base string, s *Started) (*Result, error) {
	hr, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/enroll/"+s.Request, nil)
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Authorization", "Bearer "+s.Token)
	res, err := client.Do(hr)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, apiError(res)
	}
	var r Result
	if err := json.NewDecoder(res.Body).Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Wait polls until the request is approved or rejected, calling tick after each pending answer.
func Wait(ctx context.Context, base string, s *Started, tick func()) (*Result, error) {
	for {
		r, err := Poll(ctx, base, s)
		if err != nil {
			return nil, err
		}
		if r.Status != "pending" {
			return r, nil
		}
		if tick != nil {
			tick()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(s.PollSeconds) * time.Second):
		}
	}
}

// EnsureKey loads the tunnel key, creating it on first use. Returns the signer and the bare
// "ssh-ed25519 AAAA..." public key.
func EnsureKey(path string) (ssh.Signer, string, error) {
	if b, err := os.ReadFile(path); err == nil {
		signer, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, "", err
		}
		return signer, bare(signer.PublicKey()), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "fleet tunnel")
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, "", err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, "", err
	}
	return signer, bare(signer.PublicKey()), nil
}

func bare(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// ThisMac describes this machine for the dashboard.
func ThisMac(pubkey string) Request {
	host := run("/usr/sbin/scutil", "--get", "ComputerName")
	if host == "" {
		host, _ = os.Hostname()
	}
	model, _ := unix.Sysctl("hw.model")
	ver, _ := unix.Sysctl("kern.osproductversion")
	arch := map[string]string{"arm64": "arm64", "amd64": "x86_64"}[runtime.GOARCH]
	u, _ := user.Current()
	name := ""
	if u != nil {
		name = u.Username
	}
	return Request{Hostname: clip(host), Model: clip(model), Arch: arch, OS: "macOS " + ver, MacUser: name, Pubkey: pubkey}
}

func run(name string, args ...string) string {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func clip(s string) string {
	if r := []rune(s); len(r) > 64 {
		return string(r[:64])
	}
	return s
}

// Agrees says whether the approval is for the mode this Mac asked to join in: the relay can't choose another.
func (r *Result) Agrees(mode string) bool {
	got := r.Machine.Mode
	if got == "" {
		got = config.ModeNative
	}
	return got == mode
}

// Apply turns an approval into the agent's config.
func Apply(dir string, r *Result) (*config.Config, error) {
	if r.Status != "approved" || r.Machine.ID == "" || r.Relay.HostKey == "" || r.Machine.AgentKey == "" {
		return nil, errors.New("approval is incomplete")
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.Relay.HostKey)); err != nil {
		return nil, fmt.Errorf("relay host key: %w", err)
	}
	c := &config.Config{ID: r.Machine.ID, Label: r.Machine.Label, Relay: r.Relay, Ports: r.Machine.Ports, Dashboard: r.Dashboard,
		AgentKey: r.Machine.AgentKey, Mode: r.Machine.Mode, Compute: r.Compute}
	if c.Mode == "" {
		c.Mode = config.ModeNative
	}
	if c.HasVM() && (c.Compute == nil || c.Ports.VMSSH == 0) {
		return nil, errors.New("approval for container mode is incomplete")
	}
	if c.Relay.Port == 0 {
		c.Relay.Port = 22
	}
	if c.Relay.User == "" {
		c.Relay.User = "tunnel"
	}
	return c, config.Save(dir, c)
}

// AllowAdmin adds the fleet admin key to ~/.ssh/authorized_keys (once), so the fleet CLI and
// deploys can log in to this Mac through the tunnel.
func AllowAdmin(adminPubkey string) error {
	k, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(adminPubkey))
	if err != nil {
		return fmt.Errorf("admin key: %w", err)
	}
	_ = comment
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "authorized_keys")
	existing, _ := os.ReadFile(path)
	line := bare(k)
	for _, l := range strings.Split(string(existing), "\n") {
		if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l)); err == nil && bare(pk) == line {
			return nil
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	prefix := ""
	if len(existing) > 0 && !bytes.HasSuffix(existing, []byte("\n")) {
		prefix = "\n"
	}
	_, err = f.WriteString(prefix + line + " fleet-admin\n")
	return err
}
