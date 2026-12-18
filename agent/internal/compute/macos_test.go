package compute

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/slots"
)

const leaseB = "bbbbbbbbbbbbbbbb"

var (
	macSpec = slots.Spec{ID: leaseA, Kind: slots.KindMacOS, Pubkey: holderPub}
	base    = BasePrefix + PinnedMacOS.Version
)

func TestRenderMacOSBase(t *testing.T) {
	y, err := RenderMacOSBase(PinnedMacOS)
	if err != nil {
		t.Fatal(err)
	}
	s := string(y)
	for _, want := range []string{
		"os: Darwin", "vmType: vz", "mounts: []", "loadDotSSHPubKeys: false", "forwardAgent: false", "ignore: true",
		`location: "` + PinnedMacOS.Location + `"`, `digest: "` + PinnedMacOS.Digest + `"`,
		"name: lima", "comment: Lima", "home: /Users/lima",
		"sysadminctl -addUser runner", "runner ALL=(ALL) NOPASSWD: ALL", "install -d -m 700 -o runner -g staff /Users/runner/.ssh",
		"mv /Users/lima/password /var/db/fleet/lima-password", "chmod 600 /var/db/fleet/lima-password",
		"PasswordAuthentication no", "KbdInteractiveAuthentication no", "AllowUsers lima runner", "sshd -t",
		"echo whole > /var/db/fleet-base",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("base config lacks %q", want)
		}
	}
	if strings.Contains(s, "template:") {
		t.Error("the base takes a template's mounts or settings")
	}
	for _, bad := range []MacOSImage{
		{Version: "26.6.2", Location: PinnedMacOS.Location + "\"\nmounts: [~]", Digest: PinnedMacOS.Digest},
		{Version: "26.6.2", Location: "http://example.com/a.ipsw", Digest: PinnedMacOS.Digest},
		{Version: "26.6.2", Location: PinnedMacOS.Location, Digest: "sha256:nope"},
		{Version: "../26", Location: PinnedMacOS.Location, Digest: PinnedMacOS.Digest},
	} {
		if _, err := RenderMacOSBase(bad); err == nil {
			t.Errorf("rendered %+v", bad)
		}
	}
}

func TestMacOSCloneArgs(t *testing.T) {
	args, err := MacOSCloneArgs(base, SlotPrefix+leaseA, macSpec)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "\n")
	for _, want := range []string{"clone\n--tty=false\n" + base + "\n" + SlotPrefix + leaseA, "--cpus\n4", "--memory\n6", `.video.display = "none"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("clone args lack %q: %q", want, args)
		}
	}
	var prov []provision
	last := args[len(args)-1]
	if strings.Contains(last, `\u00`) {
		t.Errorf("limactl reads JSON's \\u escapes as text, so the script breaks: %q", last)
	}
	if !strings.HasPrefix(last, ".provision = ") || json.Unmarshal([]byte(strings.TrimPrefix(last, ".provision = ")), &prov) != nil || len(prov) != 2 {
		t.Fatalf("provision: %q", last)
	}
	keys := prov[1]
	if keys != (provision{Mode: "data", Path: "/Users/runner/.ssh/authorized_keys", Owner: "runner:staff", Permissions: "600", Content: holderPub + "\n"}) {
		t.Errorf("runner's authorized_keys must hold the lease's key alone: %+v", keys)
	}
	for _, want := range []string{"rm -f /etc/ssh/ssh_host_*", "ssh-keygen -A", "dscl . -passwd /Users/runner", `dscl . -passwd /Users/lima "$(cat /var/db/fleet/lima-password)"`, "rm -f /var/db/fleet/lima-password", `mark=/var/db/fleet-instance`, "dseditgroup -o edit -a runner -t user com.apple.access_ssh"} {
		if prov[0].Mode != "system" || !strings.Contains(prov[0].Script, want) {
			t.Errorf("the clone's own provisioning lacks %q", want)
		}
	}
	if strings.Index(prov[0].Script, `echo "$id" > "$mark"`) < strings.Index(prov[0].Script, "rm -f /var/db/fleet/lima-password") {
		t.Error("the clone is marked before its keys and passwords are its own")
	}

	sized := macSpec
	sized.Size = slots.Size{CPUs: 2, MemoryGiB: 8}
	if args, _ := MacOSCloneArgs(base, SlotPrefix+leaseA, sized); !strings.Contains(strings.Join(args, " "), "--cpus 2 --memory 8") {
		t.Errorf("the lease's size is ignored: %q", args)
	}
	for _, s := range []slots.Spec{
		{ID: "../x", Kind: slots.KindMacOS, Pubkey: holderPub},
		{ID: leaseA, Kind: slots.KindMacOS, Pubkey: holderPub + "\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM"},
		{ID: leaseA, Kind: slots.KindMacOS, Pubkey: ""},
		{ID: leaseA, Kind: slots.KindMacOS, Pubkey: holderPub, Size: slots.Size{CPUs: 2, MemoryGiB: 2}},
	} {
		if _, err := MacOSCloneArgs(base, SlotPrefix+s.ID, s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

func TestLimaValidatesMacOSBase(t *testing.T) {
	limactl, err := exec.LookPath("limactl")
	if err != nil {
		t.Skip("no limactl")
	}
	y, _ := RenderMacOSBase(PinnedMacOS)
	path := filepath.Join(t.TempDir(), base+".yaml")
	os.WriteFile(path, y, 0o600)
	cmd := exec.Command(limactl, "validate", path)
	cmd.Env = append(os.Environ(), "LIMA_HOME="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("limactl validate: %v\n%s", err, out)
	}
}

// running makes a macOS guest name in home that runs now, as another lease's or a base's would.
func running(t *testing.T, home, name string) {
	d := filepath.Join(home, name)
	os.MkdirAll(d, 0o755)
	for f, v := range map[string]string{"status": "Running", "port": "50111", "os": "Darwin"} {
		os.WriteFile(filepath.Join(d, f), []byte(v+"\n"), 0o644)
	}
}

// A macOS lease's guest, with limactl stubbed: the base is built once, behind the wall, and each
// lease is a clone of it, deleted when it ends while the base stays.
func TestMacOSSlotLifecycle(t *testing.T) {
	dir, home := stubLima(t)
	tr := slots.NewTracker()
	o := &slots.Offer{Lending: slots.Lending{Available: true}}
	o.Kinds.MacOS = &slots.MacOSKind{Lending: slots.Lending{Available: true}}
	o.Kinds.MacOS.MaxCount = 2
	tr.Lend(o)
	lease := func(id string, port int) slots.Lease {
		return slots.Lease{ID: id, Kind: slots.KindMacOS, State: "requested", Pubkey: holderPub, SSHPort: port}
	}
	tr.Sync([]slots.Lease{lease(leaseA, 4401)})
	vms := newSlotVMs(dir, home)
	k := &slots.Keeper{VMs: vms, Leases: tr}

	tick(k)
	r := report(tr, leaseA)
	if r == nil || r.State != slots.Ready || r.HostKey != vmHostKey {
		t.Fatalf("after the guest started: %+v", r)
	}
	if c := tr.Carried(); len(c) != 1 || c[0].Port != 4401 {
		t.Fatalf("a ready macOS lease's port is carried: %+v", c)
	}
	b, _ := os.ReadFile(filepath.Join(home, "calls"))
	log := string(b)
	for _, want := range []string{
		"create --tty=false --name " + base, "start --tty=false --timeout " + baseStartLimit.String() + " " + base,
		"shell " + base + " sw_vers -productVersion", "shell " + base + " cat /var/db/fleet-base", "stop " + base,
		"clone --tty=false " + base + " " + SlotPrefix + leaseA, "start --tty=false " + SlotPrefix + leaseA,
		"shell " + SlotPrefix + leaseA + " cat /var/db/fleet-instance",
	} {
		if !strings.Contains("\n"+log, "\n"+want+"\n") && !strings.Contains("\n"+log, "\n"+want+" ") {
			t.Errorf("no %q in\n%s", want, log)
		}
	}
	if strings.Index(log, "stop "+base) > strings.Index(log, "clone ") {
		t.Error("cloned the base before it was shut down")
	}
	if rec, err := os.ReadFile(filepath.Join(home, base, baseRecord)); err != nil || !strings.Contains(string(rec), PinnedMacOS.Version) {
		t.Fatalf("the base's record: %q %v", rec, err)
	}
	if got, _ := os.ReadFile(filepath.Join(home, SlotPrefix+leaseA, "clone-args")); !strings.Contains(string(got), holderPub) {
		t.Fatalf("the clone wasn't given the lease's key: %s", got)
	}

	tr.Sync([]slots.Lease{lease(leaseA, 4401), lease(leaseB, 4402)})
	tick(k)
	if r := report(tr, leaseB); r == nil || r.State != slots.Ready {
		t.Fatalf("a second lease: %+v", r)
	}
	if n := calls(t, home, "create"); n != 1 {
		t.Fatalf("the base was built %d times", n)
	}
	if have, _ := vms.List(context.Background()); len(have) != 2 {
		t.Fatalf("the base is listed as a lease's VM: %v", have)
	}

	tr.Sync([]slots.Lease{lease(leaseB, 4402)})
	tick(k)
	if _, err := os.Stat(filepath.Join(home, SlotPrefix+leaseA)); !os.IsNotExist(err) {
		t.Fatal("the guest was kept after its lease ended")
	}
	if _, err := os.Stat(filepath.Join(home, base, baseRecord)); err != nil {
		t.Fatal("a lease's end took the base")
	}
	if err := vms.DeleteBases(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, base)); !os.IsNotExist(err) {
		t.Fatal("the base outlived DeleteBases")
	}
	if _, err := os.Stat(filepath.Join(home, SlotPrefix+leaseB)); err != nil {
		t.Fatal("DeleteBases took a lease's guest")
	}
}

func TestAnUnfinishedBaseIsDeletedAsTheAgentStarts(t *testing.T) {
	dir, home := stubLima(t)
	running(t, home, base)
	done := BasePrefix + "26.5"
	running(t, home, done)
	os.WriteFile(filepath.Join(home, done, baseRecord), []byte("{}"), 0o600)
	if err := newSlotVMs(dir, home).DeleteUnfinishedBases(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, base)); !os.IsNotExist(err) {
		t.Error("a base without its record was kept")
	}
	if _, err := os.Stat(filepath.Join(home, done)); err != nil {
		t.Error("a whole base was deleted")
	}
}

func TestACutOffBaseIsBuiltAgain(t *testing.T) {
	dir, home := stubLima(t)
	half := filepath.Join(home, base)
	os.MkdirAll(half, 0o755)
	for f, v := range map[string]string{"status": "Stopped", "port": "0", "os": "Darwin"} {
		os.WriteFile(filepath.Join(half, f), []byte(v+"\n"), 0o644)
	}
	if _, err := newSlotVMs(dir, home).Start(context.Background(), macSpec); err != nil {
		t.Fatal(err)
	}
	if calls(t, home, "delete") != 1 || calls(t, home, "create") != 1 {
		t.Fatal("a base with no record wasn't made again")
	}
}

func TestABaseThatIsntWholeIsNotRecorded(t *testing.T) {
	for name, mark := range map[string]string{"another version": "macos-version", "provisioning cut off": "base-unfinished"} {
		dir, home := stubLima(t)
		os.MkdirAll(home, 0o700)
		os.WriteFile(filepath.Join(home, mark), []byte("26.5\n"), 0o644)
		if _, err := newSlotVMs(dir, home).Start(context.Background(), macSpec); err == nil {
			t.Errorf("%s: started a lease", name)
		}
		if _, err := os.Stat(filepath.Join(home, base, baseRecord)); !os.IsNotExist(err) {
			t.Errorf("%s: recorded the base whole", name)
		}
		if calls(t, home, "clone") != 0 {
			t.Errorf("%s: cloned it", name)
		}
		if _, err := os.Stat(filepath.Join(home, base)); !os.IsNotExist(err) {
			t.Errorf("%s: left the unfinished base behind", name)
		}
	}
}

// Apple's license allows two macOS guests per Mac: a third, beside two running, never starts.
func TestAThirdMacOSGuestIsRefused(t *testing.T) {
	dir, home := stubLima(t)
	running(t, home, SlotPrefix+"1111111111111111")
	running(t, home, base) // a base being built counts as a guest too
	if _, err := newSlotVMs(dir, home).Start(context.Background(), macSpec); err == nil || !strings.Contains(err.Error(), "2 macOS guests run") {
		t.Fatalf("a third guest: %v", err)
	}
	if calls(t, home, "clone") != 0 || calls(t, home, "start") != 0 || calls(t, home, "create") != 0 {
		t.Fatal("made or started a third guest")
	}
	// A Linux slot beside them is no macOS guest.
	if _, err := newSlotVMs(dir, home).Start(context.Background(), slotSpec); err != nil {
		t.Fatalf("a linux slot beside two macOS guests: %v", err)
	}
}

func TestLinuxSlotsDontCountAsMacOSGuests(t *testing.T) {
	dir, home := stubLima(t)
	for _, id := range []string{"1111111111111111", "2222222222222222"} {
		running(t, home, SlotPrefix+id)
		os.WriteFile(filepath.Join(home, SlotPrefix+id, "os"), []byte("Linux\n"), 0o644)
	}
	if _, err := newSlotVMs(dir, home).Start(context.Background(), macSpec); err != nil {
		t.Fatalf("a macOS guest beside two linux slots: %v", err)
	}
}

func TestAMacOSGuestWithTheBasesKeysIsNotPinned(t *testing.T) {
	dir, home := stubLima(t)
	os.MkdirAll(home, 0o700)
	os.WriteFile(filepath.Join(home, "no-own-keys"), nil, 0o644)
	if key, err := newSlotVMs(dir, home).Start(context.Background(), macSpec); err == nil {
		t.Fatalf("pinned %q from a guest still holding its base's host keys", key)
	}
}
