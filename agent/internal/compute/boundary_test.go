package compute

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestASlotVMStartsOnlyBehindTheWall(t *testing.T) {
	dir, home := stubLima(t)
	vms := newSlotVMs(dir, home)
	vms.Guard.(*fakeGuard).down = errors.New("pf is off")
	if _, err := vms.Start(context.Background(), slotSpec); err == nil || !strings.Contains(err.Error(), "pf is off") {
		t.Fatalf("started with the wall down: %v", err)
	}
	if calls(t, home, "create") != 0 || calls(t, home, "start") != 0 {
		t.Fatal("a VM was made or started with the wall down")
	}
	if _, err := (&SlotVMs{Dir: dir, Home: home, Agent: vms.Agent}).Start(context.Background(), slotSpec); err == nil {
		t.Fatal("started with no wall at all")
	}

	// Up, the wall's own limactl makes and starts the VM, finding the agent first as Lima's ssh.
	wall := filepath.Join(t.TempDir(), "limactl")
	b, _ := os.ReadFile(filepath.Join(dir, "lima", "bin", "limactl"))
	os.WriteFile(wall, append([]byte("#!/bin/bash\nreadlink \"$(command -v ssh)\" >>\"$LIMA_HOME/ssh\"\n"), b[len("#!/bin/bash\n"):]...), 0o755)
	vms.Guard = &fakeGuard{limactl: wall}
	if _, err := vms.Start(context.Background(), slotSpec); err != nil {
		t.Fatal(err)
	}
	ssh, _ := os.ReadFile(filepath.Join(home, "ssh"))
	if want := vms.Agent + "\n"; string(ssh) != strings.Repeat(want, 2) {
		t.Fatalf("the wall's limactl found ssh at %q, want the agent for create and start", ssh)
	}
}

type fakeInfo struct {
	mode os.FileMode
	st   syscall.Stat_t
}

func (f fakeInfo) Name() string       { return "f" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() os.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return &f.st }

func TestProbeSaysWhetherItReachedThePort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if err := Probe("127.0.0.1", port); err != nil {
		t.Fatalf("a listening port: %v", err)
	}
	ln.Close()
	if err := Probe("127.0.0.1", port); err == nil || err.Error() != "refused" {
		t.Fatalf("a closed port: %v", err)
	}
}

func TestTheWallsFilesMustBeRootsAndRunAsTheSlotGroup(t *testing.T) {
	const gid = 401
	for _, c := range []struct {
		name   string
		info   fakeInfo
		setgid bool
		ok     bool
	}{
		{"root's folder", fakeInfo{0o755 | os.ModeDir, syscall.Stat_t{Uid: 0}}, false, true},
		{"a user's folder", fakeInfo{0o755 | os.ModeDir, syscall.Stat_t{Uid: 501}}, false, false},
		{"group-writable", fakeInfo{0o775 | os.ModeDir, syscall.Stat_t{Uid: 0}}, false, false},
		{"setgid limactl", fakeInfo{0o755 | os.ModeSetgid, syscall.Stat_t{Uid: 0, Gid: gid}}, true, true},
		{"limactl not setgid", fakeInfo{0o755, syscall.Stat_t{Uid: 0, Gid: gid}}, true, false},
		{"setgid to another group", fakeInfo{0o755 | os.ModeSetgid, syscall.Stat_t{Uid: 0, Gid: 20}}, true, false},
		{"world-writable limactl", fakeInfo{0o757 | os.ModeSetgid, syscall.Stat_t{Uid: 0, Gid: gid}}, true, false},
	} {
		if err := guardedFile(c.info, gid, c.setgid); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestTheProbeFindsTheWallDownUnlessPfRefusesIt(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755)
		return p
	}
	refused := script("refused", `echo "fleet-agent: refused" >&2; exit 1`)
	const wait = 200 * time.Millisecond
	if err := probeWall(ctx, refused, wallTarget, wait); err != nil {
		t.Fatalf("a refused probe: %v", err)
	}
	if err := probeWall(ctx, script("timeout", `echo "fleet-agent: dial tcp $2:$3: i/o timeout" >&2; exit 1`), wallTarget, wait); err == nil {
		t.Fatal("a probe that timed out passed")
	}
	if err := probeWall(ctx, script("unreachable", `echo "fleet-agent: connect: no route to host" >&2; exit 1`), wallTarget, wait); err == nil {
		t.Fatal("an unreachable probe passed")
	}
	if err := probeWall(ctx, filepath.Join(dir, "missing"), wallTarget, wait); err == nil {
		t.Fatal("a missing probe passed")
	}

	// Where something answers the target, for this process too, a refusal isn't pf's.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			c.Close()
		}
	}()
	open := ln.Addr().String()
	if err := probeWall(ctx, script("unwalled", `/usr/bin/nc -z "$2" "$3" && echo connected`), open, wait); err == nil || !strings.Contains(err.Error(), "the slot group reached") {
		t.Fatalf("a probe outside the slot group reached the port, yet: %v", err)
	}
	if err := probeWall(ctx, refused, open, wait); err == nil || !strings.Contains(err.Error(), "answers this process") {
		t.Fatalf("a target that answers this process passed: %v", err)
	}
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	shut := closed.Addr().String()
	closed.Close()
	if err := probeWall(ctx, refused, shut, wait); err == nil || !strings.Contains(err.Error(), "refuses this process too") {
		t.Fatalf("a target that refuses this process passed: %v", err)
	}
	if err := (Boundary{Dir: dir}).Check(ctx); err == nil {
		t.Fatal("a wall that isn't installed is in force")
	}
}

// pf skips lo0, so only an address off the Mac that the wall's rules refuse can show them in force.
func TestTheProbeAimsOffTheMacAtAnAddressTheWallRefuses(t *testing.T) {
	host, _, err := net.SplitHostPort(wallTarget)
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		t.Fatalf("the probe aims at %s, which pf never sees", host)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			t.Fatalf("the probe aims at %s, this Mac's own address, which pf never sees", host)
		}
	}
	out, err := exec.Command("/bin/sh", "../../../macapp/Resources/fleet-slot-boundary.sh", "rules", "staff").Output()
	if err != nil {
		t.Fatal(err)
	}
	var walled bool
	for _, f := range strings.Fields(string(out)) {
		if _, n, err := net.ParseCIDR(f); err == nil && n.Contains(ip) {
			walled = true
		}
	}
	if !walled {
		t.Fatalf("the probe aims at %s, which the wall's private table doesn't hold:\n%s", host, out)
	}
}

func TestARunningVMOutsideTheWallIsStartedAgainBehindIt(t *testing.T) {
	dir, home := stubLima(t)
	vms := newSlotVMs(dir, home)
	inst := runningSlot(t, home)
	vms.Guard.(*fakeGuard).outside = map[string]bool{filepath.Base(inst): true}
	if have, err := vms.List(context.Background()); err != nil || have[leaseA] {
		t.Fatalf("a VM outside the wall listed as running: %v %v", have, err)
	}
	if _, err := vms.Start(context.Background(), slotSpec); err != nil {
		t.Fatal(err)
	}
	if calls(t, home, "stop --force") != 1 || calls(t, home, "start") != 1 {
		t.Fatal("the VM wasn't stopped and started again behind the wall")
	}
}
