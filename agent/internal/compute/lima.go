// Package compute runs the container-mode VM: a Lima instance with Docker, where the agents server
// starts its containers over SSH. Lima is downloaded at a pinned version into Fleet's own folder,
// with its own LIMA_HOME, so it never touches a Lima or Colima the Mac already has.
package compute

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
)

const (
	LimaVersion = "2.2.1"
	Instance    = "fleet-compute"
)

// Release tarballs and their SHA-256, from Lima's SHA256SUMS for LimaVersion.
var limaSHA256 = map[string]string{
	"arm64":  "9e9eacce88f37e185c346bad73aa6136f738d8cdf8c3bb23cd42b071824bc66e",
	"x86_64": "6b776e4bc41f358e6ee01fefcc78e2eb26f11635a0fcff632234af77a566c6c4",
}

// Defaults when the Mac's owner set no size.
const (
	DefaultCPUs      = 4
	DefaultMemoryGiB = 8
	DefaultDiskGiB   = 60
)

func limaArch() string {
	if runtime.GOARCH == "amd64" {
		return "x86_64"
	}
	return "arm64"
}

// VM manages the instance. Status is refreshed in the background and read from a cache, so
// /status never waits on limactl.
type VM struct {
	Dir     string // Fleet's folder; Lima lives in Dir/lima, its instances in Dir/lima-home
	Spec    config.Compute
	mu      sync.Mutex
	status  Status
	sshAddr string
	link    link // the held SSH connection into the VM (link.go)
}

type Status struct {
	VM        string `json:"vm"` // installing, creating, starting, running, stopped, error
	Error     string `json:"error,omitempty"`
	CPUs      int    `json:"cpus"`
	MemoryGiB int    `json:"memory_gib"`
	DiskGiB   int    `json:"disk_gib"`
	Arch      string `json:"arch"`
	Boxes     *int   `json:"boxes,omitempty"`
	HostKey   string `json:"vm_host_key,omitempty"`
}

func (v *VM) limactl() string { return filepath.Join(v.Dir, "lima", "bin", "limactl") }

// limaHome is Dir/lima-home, unless that would make Lima's socket paths (LIMA_HOME/<instance>/
// ssh.sock.<hash>, capped at 104 bytes by macOS) too long, as with a long user name: then
// ~/.fleet-lima.
func (v *VM) limaHome() string {
	return limaHomeFor(v.Dir)
}

func limaHomeFor(dir string) string {
	return shortLimaHome(filepath.Join(dir, "lima-home"), Instance, ".fleet-lima")
}

// shortLimaHome is home, unless an instance's socket paths in it would be too long: then
// ~/<fallback>.
func shortLimaHome(home, instance, fallback string) string {
	if len(home)+len("/"+instance+"/ssh.sock.0123456789abcdef") <= 100 {
		return home
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, fallback)
}

func limaCmd(ctx context.Context, dir, home string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, filepath.Join(dir, "lima", "bin", "limactl"), args...)
	c.Env = append(os.Environ(), "LIMA_HOME="+home)
	return c
}

func (v *VM) cmd(ctx context.Context, args ...string) *exec.Cmd {
	return limaCmd(ctx, v.Dir, v.limaHome(), args...)
}

func (v *VM) set(f func(*Status)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	f(&v.status)
}

// Current is the "compute" part of /status.
func (v *VM) Current() any {
	v.mu.Lock()
	defer v.mu.Unlock()
	s := v.status
	return s
}

// SSHAddr is where the VM's sshd listens on this Mac (Lima picks the port).
func (v *VM) SSHAddr() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.sshAddr == "" || v.status.VM != "running" {
		return "", errors.New("the VM is not running")
	}
	return v.sshAddr, nil
}

// Run installs Lima, creates and starts the VM, and keeps its status fresh until ctx ends. The VM
// keeps running when the agent stops (Pause compute stops it).
func (v *VM) Run(ctx context.Context) {
	spec := withDefaults(v.Spec)
	v.set(func(s *Status) {
		*s = Status{VM: "installing", CPUs: spec.CPUs, MemoryGiB: spec.MemoryGiB, DiskGiB: spec.DiskGiB, Arch: limaArch()}
	})
	for ctx.Err() == nil {
		err := v.ensure(ctx, spec)
		if err == nil {
			v.refresh(ctx)
			select {
			case <-ctx.Done():
			case <-time.After(30 * time.Second):
			}
			continue
		}
		log.Printf("compute VM: %v", err)
		v.set(func(s *Status) { s.VM, s.Error = "error", err.Error() })
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
		}
	}
}

func withDefaults(c config.Compute) config.Compute {
	if c.CPUs == 0 {
		c.CPUs = DefaultCPUs
	}
	if c.MemoryGiB == 0 {
		c.MemoryGiB = DefaultMemoryGiB
	}
	if c.DiskGiB == 0 {
		c.DiskGiB = DefaultDiskGiB
	}
	return c
}

func (v *VM) ensure(ctx context.Context, spec config.Compute) error {
	if err := v.install(ctx); err != nil {
		return fmt.Errorf("installing Lima: %w", err)
	}
	inst, err := v.instance(ctx)
	if err != nil {
		return err
	}
	if inst == nil {
		v.set(func(s *Status) { s.VM, s.Error = "creating", "" })
		yaml, err := RenderConfig(spec)
		if err != nil {
			return err
		}
		path := filepath.Join(v.Dir, Instance+".yaml")
		if err := os.WriteFile(path, yaml, 0o600); err != nil {
			return err
		}
		if out, err := v.cmd(ctx, "create", "--tty=false", "--name", Instance, path).CombinedOutput(); err != nil {
			return fmt.Errorf("limactl create: %v: %s", err, tail(out))
		}
		inst, err = v.instance(ctx)
		if err != nil || inst == nil {
			return fmt.Errorf("instance missing after create: %v", err)
		}
	}
	if inst.Status != "Running" {
		if paused(v.Dir) {
			v.set(func(s *Status) { s.VM, s.Error = "stopped", "" })
			return nil
		}
		v.set(func(s *Status) { s.VM, s.Error = "starting", "" })
		if out, err := v.cmd(ctx, "start", "--tty=false", Instance).CombinedOutput(); err != nil {
			return fmt.Errorf("limactl start: %v: %s", err, tail(out))
		}
		if inst, err = v.instance(ctx); err != nil || inst == nil {
			return fmt.Errorf("instance missing after start: %v", err)
		}
	}
	v.mu.Lock()
	v.sshAddr = "127.0.0.1:" + strconv.Itoa(inst.SSHLocalPort)
	v.mu.Unlock()
	return nil
}

type limaInstance struct {
	Name         string `json:"name"`
	Status       string `json:"status"`
	SSHLocalPort int    `json:"sshLocalPort"`
	Config       struct {
		OS string `json:"os"` // Linux or Darwin
	} `json:"config"`
}

func (v *VM) instance(ctx context.Context) (*limaInstance, error) {
	out, err := v.cmd(ctx, "list", "--json", Instance).Output()
	if err != nil {
		// limactl list exits non-zero for an unknown instance on some versions
		if ee, ok := err.(*exec.ExitError); ok && strings.Contains(string(ee.Stderr), "No instance") {
			return nil, nil
		}
		return nil, fmt.Errorf("limactl list: %w", err)
	}
	for _, line := range bytes.Split(bytes.TrimSpace(out), []byte("\n")) {
		var i limaInstance
		if json.Unmarshal(line, &i) == nil && i.Name == Instance {
			return &i, nil
		}
	}
	return nil, nil
}

// refresh reads the VM's state, its sshd host key (once) and how many agents boxes run in it.
func (v *VM) refresh(ctx context.Context) {
	inst, err := v.instance(ctx)
	if err != nil || inst == nil {
		v.set(func(s *Status) { s.VM, s.Error = "error", fmt.Sprint("VM missing: ", err) })
		return
	}
	if inst.Status != "Running" {
		v.set(func(s *Status) { s.VM, s.Boxes = strings.ToLower(inst.Status), nil })
		return
	}
	if err := v.syncKey(ctx); err != nil {
		v.set(func(s *Status) { s.VM, s.Error = "error", "agents key: "+err.Error() })
		return
	}
	v.set(func(s *Status) { s.VM, s.Error = "running", "" })
	// Read every pass, not once: the dashboard and the agents server must see the key the VM has.
	if out, err := v.shell(ctx, "cat", "/etc/ssh/ssh_host_ed25519_key.pub"); err == nil {
		key := strings.Join(strings.Fields(out)[:min(2, len(strings.Fields(out)))], " ")
		v.set(func(s *Status) { s.HostKey = key })
	}
	// sudo: Lima's SSH session for its user can predate the user joining the docker group.
	if out, err := v.shell(ctx, "sudo", "docker", "ps", "-q", "--filter", "label=agents.instance"); err == nil {
		n := len(strings.Fields(out))
		v.set(func(s *Status) { s.Boxes = &n })
	}
}

// syncKey makes the VM's fleet login accept exactly the agents server's current key: the key is
// written at provisioning, and an existing VM must follow when the relay's key changes.
func (v *VM) syncKey(ctx context.Context) error {
	want := strings.TrimSpace(v.Spec.AgentsPubkey)
	if !bareKey.MatchString(want) {
		return errors.New("missing or malformed")
	}
	got, err := v.shell(ctx, "sudo", "cat", "/home/fleet/.ssh/authorized_keys")
	if err == nil && strings.TrimSpace(got) == want {
		return nil
	}
	c := v.cmd(ctx, "shell", Instance, "sudo", "sh", "-c",
		"umask 077 && cat > /home/fleet/.ssh/authorized_keys.new && chown fleet:fleet /home/fleet/.ssh/authorized_keys.new && mv /home/fleet/.ssh/authorized_keys.new /home/fleet/.ssh/authorized_keys")
	c.Stdin = strings.NewReader(want + "\n")
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, tail(out))
	}
	log.Print("compute VM: agents key updated")
	return nil
}

func (v *VM) shell(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := v.cmd(ctx, append([]string{"shell", Instance}, args...)...).Output()
	return string(out), err
}

// Stop stops the VM and records the pause, so Run doesn't start it again until Resume.
func (v *VM) Stop(ctx context.Context) error {
	if err := os.WriteFile(filepath.Join(v.Dir, "compute-paused"), nil, 0o600); err != nil {
		return err
	}
	v.link.close()
	if out, err := v.cmd(ctx, "stop", Instance).CombinedOutput(); err != nil {
		return fmt.Errorf("limactl stop: %v: %s", err, tail(out))
	}
	return nil
}

// Resume clears the pause; Run starts the VM on its next pass.
func Resume(dir string) error {
	err := os.Remove(filepath.Join(dir, "compute-paused"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func paused(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "compute-paused"))
	return err == nil
}

// Delete removes the VM and its disk (leaving the fleet).
func (v *VM) Delete(ctx context.Context) error {
	if _, err := os.Stat(v.limactl()); err != nil {
		return nil
	}
	out, err := v.cmd(ctx, "delete", "--force", Instance).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "not found") && !strings.Contains(string(out), "No instance") {
		return fmt.Errorf("limactl delete: %v: %s", err, tail(out))
	}
	return nil
}

var limaURL = func(arch string) string {
	return fmt.Sprintf("https://github.com/lima-vm/lima/releases/download/v%s/lima-%s-Darwin-%s.tar.gz", LimaVersion, LimaVersion, arch)
}

func (v *VM) install(ctx context.Context) error { return installLima(ctx, v.Dir) }

// installLima puts the pinned Lima in dir/lima, checking the tarball's SHA-256 first.
// InstallLima puts the pinned Lima in dir/lima, unless it is there.
func InstallLima(ctx context.Context, dir string) error { return installLima(ctx, dir) }

func installLima(ctx context.Context, dir string) error {
	dest := filepath.Join(dir, "lima")
	if b, err := os.ReadFile(filepath.Join(dest, "FLEET_VERSION")); err == nil && strings.TrimSpace(string(b)) == LimaVersion {
		return nil
	}
	arch := limaArch()
	want := limaSHA256[arch]
	req, _ := http.NewRequestWithContext(ctx, "GET", limaURL(arch), nil)
	res, err := (&http.Client{Timeout: 10 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("download: HTTP %d", res.StatusCode)
	}
	tmp, err := os.CreateTemp(dir, "lima-*.tar.gz")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), res.Body); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("Lima download has SHA-256 %s, want %s", got, want)
	}
	staging := dest + ".new"
	os.RemoveAll(staging)
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return err
	}
	if out, err := exec.CommandContext(ctx, "tar", "-xzf", tmp.Name(), "-C", staging).CombinedOutput(); err != nil {
		return fmt.Errorf("unpacking: %v: %s", err, tail(out))
	}
	if err := os.WriteFile(filepath.Join(staging, "FLEET_VERSION"), []byte(LimaVersion+"\n"), 0o644); err != nil {
		return err
	}
	os.RemoveAll(dest)
	return os.Rename(staging, dest)
}

func tail(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 400 {
		s = "…" + s[len(s)-400:]
	}
	return s
}
