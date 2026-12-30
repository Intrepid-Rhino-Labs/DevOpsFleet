package compute

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/slots"
)

const (
	leaseA    = "aaaaaaaaaaaaaaaa"
	holderPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH"
	vmHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK"
)

var slotSpec = slots.Spec{ID: leaseA, Pubkey: holderPub, Size: slots.Size{CPUs: 2, MemoryGiB: 4, DiskGiB: 20}}

func TestRenderSlot(t *testing.T) {
	y, err := RenderSlot(slotSpec)
	if err != nil {
		t.Fatal(err)
	}
	s := string(y)
	for _, want := range []string{
		"mounts: []", "cpus: 2", `memory: "4GiB"`, `disk: "20GiB"`, "loadDotSSHPubKeys: false", "ignore: true",
		"printf '%s\\n' '" + holderPub + "' > /home/ubuntu/.ssh/authorized_keys",
		"ubuntu ALL=(ALL) NOPASSWD:ALL", "PasswordAuthentication no",
		"hook OUTPUT \"\" FLEET-SLOT", `hook DOCKER-USER "-i docker0" FLEET-SLOT`,
		"iptables -A FLEET-SLOT -d 192.168.0.0/16 -j DROP", "iptables -A FLEET-SLOT -d 10.0.0.0/8 -j DROP",
		"iptables -A FLEET-SLOT -p udp -d 192.168.5.2 --dport 53 -j RETURN",
		`cp -p "$keep"/ssh_host_* /etc/ssh/`, "Before=docker.service",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("slot config lacks %q", want)
		}
	}
	if strings.Contains(s, "17700") || strings.Contains(s, "/home/fleet") {
		t.Error("a slot reaches the agents API or has the agents server's login")
	}
	if strings.Index(s, "--dport 53 -j RETURN") > strings.Index(s, "-d 192.168.0.0/16 -j DROP") {
		t.Error("the DNS exception comes after the private-range drops")
	}
}

func TestRenderSlotRejectsBadInput(t *testing.T) {
	for _, s := range []slots.Spec{
		{ID: "../x", Pubkey: holderPub, Size: slotSpec.Size},
		{ID: leaseA, Pubkey: "", Size: slotSpec.Size},
		{ID: leaseA, Pubkey: holderPub + "' ; rm -rf / ; '", Size: slotSpec.Size},
		{ID: leaseA, Pubkey: "ssh-rsa AAAAB3NzaC1yc2E", Size: slotSpec.Size},
		{ID: leaseA, Pubkey: holderPub, Size: slots.Size{CPUs: 0, MemoryGiB: 4, DiskGiB: 20}},
		{ID: leaseA, Pubkey: holderPub, Size: slots.Size{CPUs: 2, MemoryGiB: 1, DiskGiB: 20}},
		{ID: leaseA, Pubkey: holderPub, Size: slots.Size{CPUs: 2, MemoryGiB: 4, DiskGiB: 5}},
	} {
		if _, err := RenderSlot(s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

func TestLimaValidatesSlot(t *testing.T) {
	limactl, err := exec.LookPath("limactl")
	if err != nil {
		t.Skip("no limactl")
	}
	y, _ := RenderSlot(slotSpec)
	path := filepath.Join(t.TempDir(), SlotPrefix+leaseA+".yaml")
	os.WriteFile(path, y, 0o600)
	cmd := exec.Command(limactl, "validate", path)
	cmd.Env = append(os.Environ(), "LIMA_HOME="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("limactl validate: %v\n%s", err, out)
	}
}

// stubLima puts the stand-in limactl where SlotVMs looks for the pinned one, and returns the dir.
func stubLima(t *testing.T) (dir, home string) {
	dir = t.TempDir()
	bin := filepath.Join(dir, "lima", "bin")
	os.MkdirAll(bin, 0o755)
	b, err := os.ReadFile("testdata/limactl")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(bin, "limactl"), b, 0o755)
	os.WriteFile(filepath.Join(dir, "lima", "FLEET_VERSION"), []byte(LimaVersion+"\n"), 0o644)
	// A stand-in fleet-agent: its slot-watchdog only records that it was started.
	os.WriteFile(filepath.Join(dir, "fleet-agent"), []byte("#!/bin/sh\necho \"$*\" >>\"$3/calls\"\n"), 0o755)
	home = filepath.Join(dir, "slots-home")
	// A stand-in can outlive its test, as a watchdog outlives the agent. Moving its folder away first keeps it
	// from adding calls to one that's being removed.
	t.Cleanup(func() {
		if err := os.Rename(home, home+"-done"); err != nil && !os.IsNotExist(err) {
			t.Error(err)
		}
	})
	return dir, home
}

func newSlotVMs(dir, home string) *SlotVMs {
	return &SlotVMs{Dir: dir, Home: home, Agent: filepath.Join(dir, "fleet-agent"),
		Guard: &fakeGuard{limactl: filepath.Join(dir, "lima", "bin", "limactl")}}
}

// fakeGuard is a wall that is in force unless down says why not, and holds every VM but the
// ones in outside.
type fakeGuard struct {
	limactl string
	down    error
	outside map[string]bool
}

func (g *fakeGuard) Limactl() string             { return g.limactl }
func (g *fakeGuard) Check(context.Context) error { return g.down }
func (g *fakeGuard) Holds(inst string) bool      { return !g.outside[filepath.Base(inst)] }

func calls(t *testing.T, home, verb string) int {
	b, _ := os.ReadFile(filepath.Join(home, "calls"))
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, verb+" ") {
			n++
		}
	}
	return n
}

func lendLinux() *slots.Offer {
	o := &slots.Offer{}
	o.Kinds.Linux = &slots.LinuxKind{LinuxCaps: config.LinuxCaps{MaxCPUs: 8, MaxMemoryGiB: 16, MaxDiskGiB: 200, MaxCount: 2},
		Lending: slots.Lending{Available: true}}
	o.Available = true
	return o
}

func report(tr *slots.Tracker, id string) *slots.Report {
	for _, r := range tr.Reports() {
		if r.ID == id {
			return &r
		}
	}
	return nil
}

func tick(k *slots.Keeper) {
	k.Tick(context.Background())
	k.Wait()
}

// A lease's VM from grant to let-go, through an agent restart, with limactl stubbed.
func TestSlotLifecycle(t *testing.T) {
	dir, home := stubLima(t)
	granted := slots.Lease{ID: leaseA, Kind: slots.KindLinux, State: "requested", Pubkey: holderPub, SSHPort: 4401,
		Size: &slots.Size{CPUs: 2, MemoryGiB: 4, DiskGiB: 20}}
	tr := slots.NewTracker()
	tr.Lend(lendLinux())
	tr.Sync([]slots.Lease{granted})
	vms := newSlotVMs(dir, home)
	k := &slots.Keeper{VMs: vms, Leases: tr}

	tick(k)
	r := report(tr, leaseA)
	if r == nil || r.State != slots.Ready || r.HostKey != vmHostKey {
		t.Fatalf("after the VM started: %+v", r)
	}
	yaml, err := os.ReadFile(filepath.Join(home, SlotPrefix+leaseA, "lima.yaml"))
	if err != nil || !strings.Contains(string(yaml), holderPub) || !strings.Contains(string(yaml), "cpus: 2") {
		t.Fatalf("the VM was made from another file: %v", err)
	}
	if c := tr.Carried(); len(c) != 1 || c[0].Port != 4401 || c[0].HostKey != vmHostKey {
		t.Fatalf("a ready lease's port is carried: %+v", c)
	}
	tick(k)
	if n := calls(t, home, "create"); n != 1 {
		t.Fatalf("a second tick made the VM again: %d creates", n)
	}

	// The agent restarts: the tracker is empty until the VMs are read, then holds the lease before
	// the relay is asked, and a VM whose lease the relay no longer lists is deleted once it answers.
	orphan := filepath.Join(home, SlotPrefix+"bbbbbbbbbbbbbbbb")
	os.MkdirAll(orphan, 0o755)
	os.WriteFile(filepath.Join(orphan, "status"), []byte("Running\n"), 0o644)
	os.WriteFile(filepath.Join(orphan, "port"), []byte("50999\n"), 0o644)
	tr = slots.NewTracker()
	tr.Lend(lendLinux())
	k = &slots.Keeper{VMs: newSlotVMs(dir, home), Leases: tr}
	if err := k.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := report(tr, leaseA); r == nil || r.State != slots.Starting {
		t.Fatalf("a restarted agent reports the lease of a VM it found: %+v", tr.Reports())
	}
	granted.State, granted.HostKey = "ready", vmHostKey
	tr.Sync([]slots.Lease{granted})
	tick(k)
	if r := report(tr, leaseA); r == nil || r.State != slots.Ready || r.HostKey != vmHostKey {
		t.Fatalf("after the restart: %+v", r)
	}
	if n := calls(t, home, "create"); n != 1 {
		t.Fatalf("the restart made the VM again: %d creates", n)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("a VM no lease holds was kept")
	}

	// Notice: the VM stays, and the port is carried, until the relay stops listing the lease.
	ends := 1795000000.0
	granted.State, granted.EndsAt = "ending", &ends
	tr.Sync([]slots.Lease{granted})
	tick(k)
	if r := report(tr, leaseA); r == nil || r.State != slots.Ending {
		t.Fatalf("during the notice: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(home, SlotPrefix+leaseA)); err != nil {
		t.Fatal("the VM went before its notice ran out")
	}
	if len(tr.Carried()) != 1 {
		t.Fatal("an ending lease that was ready stops being carried during its notice")
	}
	tr.Sync(nil)
	tick(k)
	if _, err := os.Stat(filepath.Join(home, SlotPrefix+leaseA)); !os.IsNotExist(err) {
		t.Fatal("the VM was kept after its lease ended")
	}
	if len(tr.Carried()) != 0 || len(tr.Reports()) != 0 {
		t.Fatalf("an ended lease is still held: %+v", tr.Reports())
	}
	tick(k)
	if n := calls(t, home, "delete"); n != 2 {
		t.Fatalf("deletes: %d, want the orphan's and the lease's", n)
	}
}

func TestSlotDeleteIsIdempotent(t *testing.T) {
	dir, home := stubLima(t)
	vms := newSlotVMs(dir, home)
	os.MkdirAll(home, 0o700)
	if err := vms.Delete(context.Background(), leaseA); err != nil {
		t.Fatalf("deleting a VM that doesn't exist: %v", err)
	}
	if err := vms.Delete(context.Background(), "../../etc"); err == nil {
		t.Fatal("deleted by a bad lease id")
	}
}

func TestSlotStartRemakesABrokenVM(t *testing.T) {
	dir, home := stubLima(t)
	broken := filepath.Join(home, SlotPrefix+leaseA)
	os.MkdirAll(broken, 0o755)
	os.WriteFile(filepath.Join(broken, "status"), []byte("Broken\n"), 0o644)
	os.WriteFile(filepath.Join(broken, "port"), []byte("0\n"), 0o644)
	key, err := newSlotVMs(dir, home).Start(context.Background(), slotSpec)
	if err != nil || key != vmHostKey {
		t.Fatalf("start: %q %v", key, err)
	}
	if calls(t, home, "delete") != 1 || calls(t, home, "create") != 1 {
		t.Fatal("a broken VM wasn't deleted and made again")
	}
}

func TestSlotsHomeStaysShort(t *testing.T) {
	if got := SlotsHome("/Users/sam/Fleet"); got != "/Users/sam/Fleet/lima-slots" {
		t.Errorf("short path moved: %s", got)
	}
	if got := SlotsHome("/Users/sam/Library/Application Support/Fleet"); !strings.HasSuffix(got, "/.fleet-lima-slots") {
		t.Errorf("long path kept: %s", got)
	}
}
