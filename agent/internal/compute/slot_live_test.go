//go:build livevm

// A real slot VM on this Mac, from grant to let-go. Slow (downloads Lima, Ubuntu and Docker), and
// deletes the VM it made. Run with:
//
//	FLEET_LIVE_DIR=/some/scratch/dir FLEET_LIVE_AGENT=/path/to/fleet-agent \
//	  go test -tags livevm -run TestLiveSlot -timeout 40m -v ./internal/compute/
//
// FLEET_LIVE_HOME, when set, is the HOME limactl runs with, which puts Lima's image cache there.
// The VM starts behind the installed wall (BoundaryDir) and the test checks, as root in the VM with
// its own firewall taken down, that the LAN's gateway and every private range are out of reach and
// the web and DNS work. pf skips lo0 on macOS, so the wall can't keep the VM from the Mac's loopback
// or own addresses: the test logs whether it reaches them and doesn't fail on it. FLEET_LIVE_LIMACTL, a setgid copy of the pinned limactl, stands in for the wall where it
// isn't installed: the VM then starts with no pf rule, and what it reaches is only logged.
package compute

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/slots"
	"golang.org/x/crypto/ssh"
)

// standIn is a wall with no pf rule: only its limactl's group is real.
type standIn string

func (s standIn) Limactl() string             { return string(s) }
func (s standIn) Check(context.Context) error { return nil }
func (s standIn) Holds(inst string) bool      { return runsAs(inst, string(s)) }

func TestLiveSlot(t *testing.T) {
	dir, agent := os.Getenv("FLEET_LIVE_DIR"), os.Getenv("FLEET_LIVE_AGENT")
	if dir == "" || agent == "" {
		t.Skip("FLEET_LIVE_DIR or FLEET_LIVE_AGENT not set")
	}
	if h := os.Getenv("FLEET_LIVE_HOME"); h != "" {
		t.Setenv("HOME", h)
	}
	var guard Guard = Boundary{Dir: BoundaryDir}
	walled := true
	if l := os.Getenv("FLEET_LIVE_LIMACTL"); l != "" {
		guard, walled = standIn(l), false
	} else if err := guard.Check(context.Background()); err != nil {
		t.Fatalf("the wall isn't in force: %v", err)
	}
	newKey := func() (ssh.Signer, string) {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(priv)
		return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	}
	holder, pub := newKey()
	stranger, _ := newKey()

	// A service on every address of the Mac. The slot reaches it through the hostagent's loopback,
	// which pf never sees, so the test only records it.
	ln, err := net.Listen("tcp", "0.0.0.0:17702")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nmac"))
			c.Close()
		}
	}()

	const id = "5107a11ce0000001"
	home := filepath.Join(dir, "lima-slots")
	vms := &SlotVMs{Dir: dir, Home: home, Agent: agent, Guard: guard}
	tr := slots.NewTracker()
	o := &slots.Offer{Lending: slots.Lending{Available: true}}
	o.Kinds.Linux = &slots.LinuxKind{LinuxCaps: config.LinuxCaps{MaxCPUs: 2, MaxMemoryGiB: 4, MaxDiskGiB: 20, MaxCount: 1},
		Lending: slots.Lending{Available: true}}
	tr.Lend(o)
	tr.Sync([]slots.Lease{{ID: id, Kind: slots.KindLinux, State: "requested", Pubkey: pub, SSHPort: 4400,
		Size: &slots.Size{CPUs: 2, MemoryGiB: 4, DiskGiB: 20}}})
	k := &slots.Keeper{VMs: vms, Leases: tr}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer func() {
		if err := vms.Delete(context.Background(), id); err != nil {
			t.Errorf("cleanup delete: %v", err)
		}
	}()

	deadline := time.Now().Add(30 * time.Minute)
	var carried []slots.Carry
	for {
		k.Tick(ctx)
		if carried = tr.Carried(); len(carried) == 1 {
			break
		}
		if r := tr.Reports(); len(r) != 1 || r[0].State == slots.Ending || time.Now().After(deadline) {
			t.Fatalf("slot not up: %+v", r)
		}
		time.Sleep(5 * time.Second)
	}
	t.Logf("ready: %+v", tr.Reports()[0])
	inst := filepath.Join(home, SlotPrefix+id)

	// The VM's network leaves the Mac from its hostagent, which runs as the wall's group; Lima's ssh
	// doesn't, so the wall's lo0 rule couldn't refuse it the VM's SSH port even if pf evaluated lo0.
	wallGID := gidOf(t, guard.Limactl())
	ha, _ := os.ReadFile(filepath.Join(inst, "ha.pid"))
	if g := psGID(t, strings.TrimSpace(string(ha))); g != wallGID {
		t.Errorf("the hostagent runs as group %d, want the wall's %d", g, wallGID)
	}
	mux, _ := exec.Command("pgrep", "-f", "ssh: "+inst).Output()
	if len(strings.Fields(string(mux))) == 0 {
		t.Error("no ssh of Lima's found")
	}
	for _, pid := range strings.Fields(string(mux)) {
		if g := psGID(t, pid); g != os.Getgid() {
			t.Errorf("Lima's ssh %s runs as group %d, want %d", pid, g, os.Getgid())
		}
	}

	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(carried[0].HostKey))
	if err != nil {
		t.Fatal(err)
	}
	login := func(as string, signer ssh.Signer) (*ssh.Client, error) {
		conn, err := vms.Dial(id, carried[0].HostKey)
		if err != nil {
			return nil, err
		}
		c, chans, reqs, err := ssh.NewClientConn(conn, "slot", &ssh.ClientConfig{User: as, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.FixedHostKey(hostKey), HostKeyAlgorithms: []string{hostKey.Type()}, Timeout: 15 * time.Second})
		if err != nil {
			conn.Close()
			return nil, err
		}
		return ssh.NewClient(c, chans, reqs), nil
	}
	if c, err := login("ubuntu", stranger); err == nil {
		c.Close()
		t.Fatal("another key logged in as ubuntu")
	}
	client, err := login("ubuntu", holder)
	if err != nil {
		t.Fatalf("ssh as ubuntu with the lease's key: %v", err)
	}
	defer client.Close()
	run := func(cmd string) (string, error) {
		s, err := client.NewSession()
		if err != nil {
			return "", err
		}
		defer s.Close()
		out, err := s.CombinedOutput(cmd)
		return string(out), err
	}
	out, err := run("sudo docker run --rm hello-world")
	if err != nil || !strings.Contains(out, "Hello from Docker!") {
		t.Fatalf("sudo docker run --rm hello-world: %v\n%s", err, out)
	}
	t.Log("sudo docker run --rm hello-world: Hello from Docker!")
	if out, _ := run("ls /Users 2>&1; mount | grep -cE 'virtiofs|9p|sshfs' || true"); !strings.Contains(out, "No such file") || !strings.HasSuffix(strings.TrimSpace(out), "0") {
		t.Errorf("something from the Mac is mounted:\n%q", out)
	}

	// As the holder can: root takes the VM's own firewall down. Only the wall stands then.
	if out, err := run("sudo iptables -D OUTPUT -j FLEET-SLOT && sudo iptables -F FLEET-SLOT && echo down"); !strings.Contains(out, "down") {
		t.Fatalf("taking the VM's firewall down: %v %q", err, out)
	}
	reach := func(what, url string) bool {
		out, _ := run("sudo curl -s -m 8 -o /dev/null -w '%{http_code}' " + url + " || true")
		t.Logf("as root, %s (%s): %q", what, url, strings.TrimSpace(out))
		return strings.TrimSpace(out) != "000"
	}
	if !reach("the web", "https://example.com/") {
		t.Error("the slot can't reach the web")
	}
	if out, err := run("getent hosts example.com"); err != nil || !strings.Contains(out, "example.com") {
		t.Errorf("names don't resolve: %v %q", err, out)
	}
	// connects is whether root in the slot opens a TCP connection to host:port.
	connects := func(what, host, port string) bool {
		out, _ := run("sudo timeout 8 bash -c 'exec 3<>/dev/tcp/" + host + "/" + port + "' 2>/dev/null && echo open || echo shut")
		t.Logf("as root, %s (%s:%s): %s", what, host, port, strings.TrimSpace(out))
		return strings.TrimSpace(out) == "open"
	}
	gw := gateway(t)
	gwPort := answeringPort(gw, "53", "80", "443")
	if gwPort == "" {
		t.Errorf("the gateway %s answers this Mac on none of 53, 80 and 443, so the LAN check can't tell", gw)
	}
	for _, x := range []struct{ what, host, port string }{
		{"the LAN's gateway", gw, gwPort},
		{"a private range", "10.255.255.1", "80"},
		{"link-local", "169.254.169.254", "80"},
		{"CGNAT", "100.100.100.100", "80"},
	} {
		if x.port != "" && connects(x.what, x.host, x.port) && walled {
			t.Errorf("as root in the slot, %s was reached", x.what)
		}
	}
	// pf skips lo0, so these are recorded, not failed on: Linux slots go only to consumers trusted
	// with the Mac's own services until the plan's open question on them is settled.
	for _, x := range []struct{ what, host string }{{"the Mac's loopback", "192.168.5.2"}, {"the Mac's LAN address", lanAddress(t)}} {
		if connects(x.what, x.host, "17702") {
			t.Logf("as root in the slot, %s is reachable: pf skips lo0, so the wall can't keep slot VMs from the Mac's own services (plan, open questions)", x.what)
		}
	}
	out, _ = run("sudo docker run --rm alpine:3.20 sh -c 'wget -qO- -T 5 http://192.168.5.2:17702/ 2>&1 || echo BLOCKED'")
	t.Logf("a container in the slot, the Mac's loopback: %q (recorded only, pf skips lo0)", strings.TrimSpace(out))
	client.Close()

	// The agent goes away: the watchdog started with the VM stops it once the renewal is stale.
	stale := time.Now().Add(-WatchdogAfter - time.Minute)
	if err := os.Chtimes(filepath.Join(inst, renewedFile), stale, stale); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(3 * time.Minute); ; time.Sleep(5 * time.Second) {
		have, err := vms.List(ctx)
		if err == nil && !have[id] {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the watchdog didn't stop the VM: %v %v", have, err)
		}
	}
	t.Log("the watchdog stopped the VM")

	// An agent that starts again finds the VM stopped, and deletes it, disk and all, once the relay's
	// list shows its lease ended.
	again := &slots.Keeper{VMs: vms, Leases: slots.NewTracker()}
	if err := again.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	again.Leases.Sync(nil)
	again.Tick(ctx)
	again.Wait()
	have, err := vms.List(ctx)
	if err != nil || len(have) != 0 {
		t.Fatalf("after recovery: %v %v", have, err)
	}
	if _, err := os.Stat(inst); !os.IsNotExist(err) {
		t.Fatalf("the instance folder is left: %v", err)
	}
}

func gidOf(t *testing.T, path string) int {
	out, err := exec.Command("stat", "-f", "%g", path).Output()
	if err != nil {
		t.Fatal(err)
	}
	g, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return g
}

// psGID is a process's effective group.
func psGID(t *testing.T, pid string) int {
	out, err := exec.Command("ps", "-o", "gid=", "-p", pid).Output()
	if err != nil {
		t.Fatalf("ps %s: %v", pid, err)
	}
	g, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return g
}

func lanAddress(t *testing.T) string {
	c, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

// answeringPort is the first of ports on host that this Mac, outside the wall, connects to.
func answeringPort(host string, ports ...string) string {
	for _, p := range ports {
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(host, p), 3*time.Second); err == nil {
			c.Close()
			return p
		}
	}
	return ""
}

func gateway(t *testing.T) string {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "gateway:" {
			return f[1]
		}
	}
	t.Fatalf("no default gateway in %q", out)
	return ""
}
