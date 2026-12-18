package compute

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/slots"
	"golang.org/x/crypto/ssh"
)

// SlotPrefix names each leased slot's Lima instance: fleet-slot-<lease id>.
const SlotPrefix = "fleet-slot-"

// SlotVMs are the leased slots' VMs, one Lima instance per lease, in a LIMA_HOME of their own so
// they never meet the fleet-compute VM: a Linux VM made from a template, or a macOS guest cloned
// from a base in the same LIMA_HOME (macos.go). They use the same pinned Lima.
type SlotVMs struct {
	Dir   string // Fleet's folder: the pinned Lima is in Dir/lima
	Home  string // their LIMA_HOME; SlotsHome(Dir) when empty
	Agent string // the fleet-agent binary, which runs each VM's watchdog (Watch) and Lima's ssh (SSHShim)
	// Guard's limactl makes and starts every slot VM and macOS base, once its check passes, so each
	// VM's network leaves the Mac from behind the wall. Dir's Lima lists, reads, clones and deletes them.
	Guard Guard
	MacOS MacOSImage // the macOS of macOS slots; PinnedMacOS when zero

	startMu sync.Mutex // one create or start at a time: each is heavy, and Lima's image cache is shared
	mu      sync.Mutex
	ports   map[string]int   // lease id -> Lima's SSH port on this Mac, as last listed
	links   map[string]*link // lease id -> the held SSH link into its VM
}

// SlotsHome is dir/lima-slots, unless its socket paths would be too long, as with a long user name.
func SlotsHome(dir string) string {
	return shortLimaHome(filepath.Join(dir, "lima-slots"), SlotPrefix+"0123456789abcdef", ".fleet-lima-slots")
}

func (s *SlotVMs) home() string {
	if s.Home != "" {
		return s.Home
	}
	return SlotsHome(s.Dir)
}

func (s *SlotVMs) cmd(ctx context.Context, args ...string) *exec.Cmd {
	return limaCmd(ctx, s.Dir, s.home(), args...)
}

// guarded is a limactl command that runs a VM, create or start, whose hostagent carries the VM's
// network. Its PATH leads first to sshShim.
func (s *SlotVMs) guarded(ctx context.Context, shim string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, s.Guard.Limactl(), args...)
	c.Env = append(os.Environ(), "LIMA_HOME="+s.home(), "PATH="+shim+string(os.PathListSeparator)+os.Getenv("PATH"))
	return c
}

// sshShim is a folder whose ssh is the agent, which runs as SSHShim. Lima and its hostagent find ssh
// on their PATH, and the hostagent runs as the wall's group, whose connections to the Mac's
// loopback, where the VM's SSH listens, the wall's lo0 rule would refuse if pf evaluated lo0. macOS
// skips lo0 in pf, so that rule is inert today; the shim runs the real ssh without the group anyway.
func (s *SlotVMs) sshShim() (string, error) {
	if s.Agent == "" {
		return "", errors.New("no fleet-agent to run Lima's ssh")
	}
	dir := filepath.Join(s.home(), "_fleet-bin")
	link := filepath.Join(dir, "ssh")
	if cur, err := os.Readlink(link); err == nil && cur == s.Agent {
		return dir, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp := link + ".new"
	os.Remove(tmp)
	if err := os.Symlink(s.Agent, tmp); err != nil {
		return "", err
	}
	return dir, os.Rename(tmp, link)
}

// SSHShim is the agent run as Lima's ssh (sshShim): it leaves the group the wall's limactl gave it,
// then runs the real ssh.
func SSHShim(args []string) error {
	if err := syscall.Setegid(syscall.Getgid()); err != nil {
		return err
	}
	return syscall.Exec("/usr/bin/ssh", append([]string{"ssh"}, args...), os.Environ())
}

func slotName(id string) (string, error) {
	if !slotID.MatchString(id) {
		return "", fmt.Errorf("bad lease id %q", id)
	}
	return SlotPrefix + id, nil
}

// List is every slot VM in the slots' LIMA_HOME, by lease id, and whether it runs. With no Lima
// installed yet, or no LIMA_HOME made, no VM can exist.
func (s *SlotVMs) List(ctx context.Context) (map[string]bool, error) {
	for _, p := range []string{filepath.Join(s.Dir, "lima", "bin", "limactl"), s.home()} {
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			return map[string]bool{}, nil
		}
	}
	insts, err := s.list(ctx)
	if err != nil {
		return nil, err
	}
	out, ports := map[string]bool{}, map[string]int{}
	for _, i := range insts {
		id := strings.TrimPrefix(i.Name, SlotPrefix)
		if id == i.Name || !slotID.MatchString(id) {
			continue
		}
		running := i.Status == "Running" && (s.Guard == nil || s.Guard.Holds(filepath.Join(s.home(), i.Name)))
		out[id] = running
		if running {
			ports[id] = i.SSHLocalPort
		}
	}
	s.mu.Lock()
	s.ports = ports
	s.mu.Unlock()
	return out, nil
}

func (s *SlotVMs) list(ctx context.Context, names ...string) ([]limaInstance, error) {
	var stderr bytes.Buffer
	c := s.cmd(ctx, append([]string{"list", "--json"}, names...)...)
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		if strings.Contains(stderr.String(), "No instance") || strings.Contains(stderr.String(), "not found") {
			return nil, nil
		}
		return nil, fmt.Errorf("limactl list: %v: %s", err, tail(stderr.Bytes()))
	}
	var insts []limaInstance
	for _, line := range bytes.Split(bytes.TrimSpace(out), []byte("\n")) {
		var i limaInstance
		if json.Unmarshal(line, &i) == nil && i.Name != "" {
			insts = append(insts, i)
		}
	}
	return insts, nil
}

func (s *SlotVMs) instance(ctx context.Context, name string) (*limaInstance, error) {
	insts, err := s.list(ctx, name)
	if err != nil {
		return nil, err
	}
	for _, i := range insts {
		if i.Name == name {
			return &i, nil
		}
	}
	return nil, nil
}

// Start makes and starts the lease's VM as needed and returns its SSH host key. Each step reads
// what exists first, so a start that was cut off at any point is finished by the next one. A VM
// that Lima reports broken never came up whole, and is made again. A macOS guest is cloned from its
// base, built first if need be, and starts only beside fewer than two other macOS guests.
func (s *SlotVMs) Start(ctx context.Context, spec slots.Spec) (string, error) {
	name, err := slotName(spec.ID)
	if err != nil {
		return "", err
	}
	s.startMu.Lock()
	defer s.startMu.Unlock()
	if err := ctx.Err(); err != nil { // cancelled while another VM started
		return "", err
	}
	if s.Guard == nil {
		return "", errors.New("no slot network wall")
	}
	if err := s.Guard.Check(ctx); err != nil {
		return "", fmt.Errorf("the slot network wall isn't in force: %w", err)
	}
	if err := installLima(ctx, s.Dir); err != nil {
		return "", fmt.Errorf("installing Lima: %w", err)
	}
	if err := os.MkdirAll(s.home(), 0o700); err != nil {
		return "", err
	}
	shim, err := s.sshShim()
	if err != nil {
		return "", err
	}
	inst, err := s.instance(ctx, name)
	if err != nil {
		return "", err
	}
	if inst != nil && inst.Status == "Broken" {
		if err := s.delete(ctx, name); err != nil {
			return "", err
		}
		inst = nil
	}
	macOS := spec.Kind == slots.KindMacOS || (inst != nil && inst.Config.OS == "Darwin")
	if macOS && (inst == nil || inst.Status != "Running") {
		if err := s.roomForMacOS(ctx, name); err != nil {
			return "", err
		}
	}
	if inst == nil {
		build := s.createLinux
		if macOS {
			build = s.cloneMacOS
		}
		if err := build(ctx, shim, name, spec); err != nil {
			return "", err
		}
		if inst, err = s.instance(ctx, name); err != nil || inst == nil {
			return "", fmt.Errorf("instance missing after it was made: %v", err)
		}
	}
	if inst.Status == "Running" && !s.Guard.Holds(filepath.Join(s.home(), name)) {
		// Started some other way, as by Fleet's own Lima: its network isn't behind the wall.
		if out, err := s.cmd(ctx, "stop", "--force", name).CombinedOutput(); err != nil {
			return "", fmt.Errorf("limactl stop: %v: %s", err, tail(out))
		}
		inst.Status = "Stopped"
	}
	if inst.Status != "Running" {
		// The watchdog runs before the VM does, so no VM runs without one.
		if err := s.Renew(spec.ID); err != nil {
			return "", err
		}
		if out, err := s.guarded(ctx, shim, "start", "--tty=false", name).CombinedOutput(); err != nil {
			return "", fmt.Errorf("limactl start: %v: %s", err, tail(out))
		}
		if inst, err = s.instance(ctx, name); err != nil || inst == nil {
			return "", fmt.Errorf("instance missing after start: %v", err)
		}
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if macOS {
		if err := s.cloned(sctx, name); err != nil {
			return "", err
		}
	}
	out, err := s.cmd(sctx, "shell", name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub").Output()
	if err != nil {
		return "", fmt.Errorf("reading the VM's host key: %w", err)
	}
	f := strings.Fields(string(out))
	if len(f) < 2 || !holderKey.MatchString(f[0]+" "+f[1]) {
		return "", fmt.Errorf("the VM's host key is malformed: %q", tail(out))
	}
	if err := s.Renew(spec.ID); err != nil {
		return "", err
	}
	s.mu.Lock()
	if s.ports == nil {
		s.ports = map[string]int{}
	}
	s.ports[spec.ID] = inst.SSHLocalPort
	s.mu.Unlock()
	return f[0] + " " + f[1], nil
}

// createLinux makes lease spec's Linux VM, name, from its rendered template.
func (s *SlotVMs) createLinux(ctx context.Context, shim, name string, spec slots.Spec) error {
	yaml, err := RenderSlot(spec)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.home(), name+"-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(yaml)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if out, err := s.guarded(ctx, shim, "create", "--tty=false", "--name", name, f.Name()).CombinedOutput(); err != nil {
		return fmt.Errorf("limactl create: %v: %s", err, tail(out))
	}
	return nil
}

// Stop stops the lease's VM, keeping its disk, and drops the link into it.
func (s *SlotVMs) Stop(ctx context.Context, id string) error {
	name, err := slotName(id)
	if err != nil {
		return err
	}
	s.dropLink(id)
	if out, err := s.cmd(ctx, "stop", "--force", name).CombinedOutput(); err != nil {
		return fmt.Errorf("limactl stop: %v: %s", err, tail(out))
	}
	return nil
}

func (s *SlotVMs) dropLink(id string) {
	s.mu.Lock()
	l := s.links[id]
	delete(s.links, id)
	delete(s.ports, id)
	s.mu.Unlock()
	if l != nil {
		l.close()
	}
}

// Delete removes the lease's VM and its disk. A VM that doesn't exist is already deleted.
func (s *SlotVMs) Delete(ctx context.Context, id string) error {
	name, err := slotName(id)
	if err != nil {
		return err
	}
	s.dropLink(id)
	return s.delete(ctx, name)
}

func (s *SlotVMs) delete(ctx context.Context, name string) error {
	out, err := s.cmd(ctx, "delete", "--force", name).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "not found") && !strings.Contains(string(out), "No instance") {
		return fmt.Errorf("limactl delete: %v: %s", err, tail(out))
	}
	return nil
}

// Dial connects to the sshd of lease id's VM, pinned to hostKey, over a link held into the VM as
// Lima's user, as DialSSH does for fleet-compute.
func (s *SlotVMs) Dial(id, hostKey string) (net.Conn, error) {
	name, err := slotName(id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.links == nil {
		s.links = map[string]*link{}
	}
	l := s.links[id]
	if l == nil {
		l = &link{}
		s.links[id] = l
	}
	s.mu.Unlock()
	return l.dial(func() (linkTarget, error) {
		s.mu.Lock()
		port := s.ports[id]
		s.mu.Unlock()
		if port == 0 {
			return linkTarget{}, errors.New("the slot's VM is not running")
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostKey))
		if err != nil {
			return linkTarget{}, fmt.Errorf("slot host key: %w", err)
		}
		signer, user, err := limaLogin(s.home(), name)
		if err != nil {
			return linkTarget{}, err
		}
		return linkTarget{Addr: "127.0.0.1:" + strconv.Itoa(port), User: user, Signer: signer, HostKey: key}, nil
	})
}

// limaLogin is Lima's key and user for an instance in home.
func limaLogin(home, instance string) (ssh.Signer, string, error) {
	pem, err := os.ReadFile(filepath.Join(home, "_config", "user"))
	if err != nil {
		return nil, "", fmt.Errorf("Lima's key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return nil, "", fmt.Errorf("Lima's key: %w", err)
	}
	user, err := sshConfigUser(filepath.Join(home, instance, "ssh.config"))
	if err != nil {
		return nil, "", err
	}
	return signer, user, nil
}
