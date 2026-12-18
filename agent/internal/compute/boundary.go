package compute

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Where Fleet.app's fleet-slot-boundary.sh installs the wall around slot VMs, as root, and the
// group whose sockets its pf rule refuses the Mac's networks.
const (
	BoundaryDir   = "/Library/Application Support/Fleet/slot-boundary"
	BoundaryGroup = "_fleetslot"
)

// Guard is what keeps slot VMs off the Mac's networks: the limactl that makes and starts them, and
// a check that the wall is in force now.
type Guard interface {
	Limactl() string
	Check(ctx context.Context) error
	// Holds says whether the running VM in instance folder inst has its hostagent behind the wall.
	Holds(inst string) bool
}

// Boundary is the wall fleet-slot-boundary.sh installs in Dir. Every packet a slot VM sends leaves
// the Mac from its Lima hostagent's sockets, and the hostagent runs from Dir's limactl, setgid to
// BoundaryGroup, whose sockets pf refuses the LAN and every private range off the Mac. pf skips lo0
// on macOS, so it never sees the hostagent's traffic to the Mac's loopback or own addresses, and a
// slot VM reaches the Mac's own services. Dir's probe, a setgid copy of fleet-agent, tries an
// address off the Mac as that group (Probe).
type Boundary struct {
	Dir string
}

func (b Boundary) Limactl() string { return filepath.Join(b.Dir, "lima", "bin", "limactl") }

func (b Boundary) Holds(inst string) bool { return runsAs(inst, b.Limactl()) }

// runsAs says whether the hostagent of the running VM in inst runs as the group limactl is setgid to.
func runsAs(inst, limactl string) bool {
	pid, err := os.ReadFile(filepath.Join(inst, "ha.pid"))
	if err != nil {
		return false
	}
	out, err := exec.Command("ps", "-o", "gid=", "-p", strings.TrimSpace(string(pid))).Output()
	if err != nil {
		return false
	}
	fi, err := os.Stat(limactl)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && strings.TrimSpace(string(out)) == strconv.FormatUint(uint64(st.Gid), 10)
}

func (b Boundary) probe() string { return filepath.Join(b.Dir, "probe") }

// Check is nil when the wall is in force: its files are root's, its limactl and probe run as the
// slot group, its Lima is the pinned one, and pf refuses the probe an address off the Mac.
func (b Boundary) Check(ctx context.Context) error {
	g, err := user.LookupGroup(BoundaryGroup)
	if err != nil {
		return fmt.Errorf("the group %s doesn't exist: install the slot network wall from Fleet", BoundaryGroup)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return err
	}
	for _, f := range []struct {
		path   string
		setgid bool
	}{{b.Dir, false}, {filepath.Join(b.Dir, "lima"), false}, {filepath.Join(b.Dir, "lima", "bin"), false},
		{b.Limactl(), true}, {b.probe(), true}} {
		fi, err := os.Stat(f.path)
		if err != nil {
			return fmt.Errorf("the slot network wall isn't installed: %w", err)
		}
		if err := guardedFile(fi, uint32(gid), f.setgid); err != nil {
			return fmt.Errorf("%s: %w", f.path, err)
		}
	}
	out, err := exec.CommandContext(ctx, b.Limactl(), "--version").Output()
	if err != nil {
		return fmt.Errorf("the wall's limactl: %w", err)
	}
	if f := strings.Fields(string(out)); len(f) == 0 || f[len(f)-1] != LimaVersion {
		return fmt.Errorf("the wall's Lima is %q, not %s: install the wall again from Fleet", bytes.TrimSpace(out), LimaVersion)
	}
	return probeWall(ctx, b.probe(), wallTarget, controlWait)
}

// Probe is `fleet-agent probe <host> <port>`, run as the wall's probe: it says "connected" and
// succeeds when it reaches the port, and says "refused" when the port answers with a reset.
func Probe(host, port string) error {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 3*time.Second)
	if err == nil {
		c.Close()
		fmt.Println("connected")
		return nil
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return errors.New("refused")
	}
	return err
}

// guardedFile is nil when fi is root's and only root can change it, and, for a program the slot
// VMs' traffic runs under, when it is setgid to the slot group gid.
func guardedFile(fi os.FileInfo, gid uint32, setgid bool) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("no owner to check")
	}
	switch {
	case st.Uid != 0:
		return errors.New("not owned by root")
	case fi.Mode().Perm()&0o022 != 0:
		return errors.New("others can change it")
	case setgid && (fi.Mode()&os.ModeSetgid == 0 || st.Gid != gid):
		return fmt.Errorf("doesn't run as the group %s", BoundaryGroup)
	}
	return nil
}

// wallTarget is where Check's probe aims: an address in TEST-NET-1 (RFC 5737), which is in the
// wall's private table and is never routed, so nothing answers a connection there. pf skips lo0 on
// macOS, so the probe must aim off the Mac: a loopback or own address would pass the wall unseen.
var wallTarget = net.JoinHostPort("192.0.2.1", "9")

// controlWait is how long this process, which isn't in the slot group, waits on wallTarget itself.
const controlWait = time.Second

// probeWall runs probe, a fleet-agent that runs as the slot group, against target. With the wall in
// force pf's block return refuses that connection at once, so the probe says "refused"; without it
// the connection times out or is unreachable. Anything but that refusal means the wall isn't in
// force. A control dial from this process, outside the group, must not be refused or answered:
// otherwise something on the network answers target, and the probe's refusal proves nothing.
func probeWall(ctx context.Context, probe, target string, control time.Duration) error {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	controlled := make(chan error, 1)
	go func() {
		c, err := net.DialTimeout("tcp", target, control)
		if err == nil {
			c.Close()
			controlled <- fmt.Errorf("%s answers this process, so the wall's probe can't tell whether pf refused it", target)
		} else if errors.Is(err, syscall.ECONNREFUSED) {
			controlled <- fmt.Errorf("%s refuses this process too, so the wall's probe can't tell whether pf refused it", target)
		} else {
			controlled <- nil
		}
	}()
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pctx, probe, "probe", host, port).CombinedOutput()
	cerr := <-controlled
	var exit *exec.ExitError
	switch {
	case err == nil:
		return fmt.Errorf("the slot group reached %s, which the wall refuses: pf's rule isn't loaded or pf is off", target)
	case !errors.As(err, &exit):
		return fmt.Errorf("running the wall's probe: %w", err)
	case !bytes.Contains(out, []byte("refused")):
		return fmt.Errorf("the wall's probe wasn't refused at once, so pf's rule isn't in force: %s", bytes.TrimSpace(out))
	}
	return cerr
}
