//go:build livevm

// Two macOS slots on this Mac, one after the other, from grant to let-go, behind the installed wall.
// The first builds the macOS base unless FLEET_LIVE_SLOTS_HOME holds one. Run with:
//
//	FLEET_LIVE_DIR=/dir/with/lima FLEET_LIVE_AGENT=/path/to/fleet-agent FLEET_LIVE_IPSW=/path/to/26.6.2.ipsw \
//	  FLEET_LIVE_SLOTS_HOME=/dir/for/lima-slots go test -tags livevm -run TestLiveMacOSSlot -timeout 60m -v ./internal/compute/
//
// FLEET_LIVE_IPSW is a local copy of PinnedMacOS's image, with its digest. The test checks that only
// the lease's key logs in as runner and nothing logs in as runner but it, that the host key is
// pinned and is the guest's own, that runner has passwordless sudo and no password it shares with
// another guest, that nothing of the Mac is mounted, that root in the guest reaches the web and not
// the LAN, and that a release leaves nothing behind but the base.
package compute

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/slots"
	"golang.org/x/crypto/ssh"
)

type macGuest struct {
	hostKey      string
	runnerShadow string
	limaShadow   string
}

func TestLiveMacOSSlot(t *testing.T) {
	dir, agent, ipsw, home := os.Getenv("FLEET_LIVE_DIR"), os.Getenv("FLEET_LIVE_AGENT"), os.Getenv("FLEET_LIVE_IPSW"), os.Getenv("FLEET_LIVE_SLOTS_HOME")
	if dir == "" || agent == "" || ipsw == "" || home == "" {
		t.Skip("FLEET_LIVE_DIR, FLEET_LIVE_AGENT, FLEET_LIVE_IPSW or FLEET_LIVE_SLOTS_HOME not set")
	}
	if h := os.Getenv("FLEET_LIVE_HOME"); h != "" {
		t.Setenv("HOME", h)
	}
	guard := Boundary{Dir: BoundaryDir}
	if err := guard.Check(context.Background()); err != nil {
		t.Fatalf("the wall isn't in force: %v", err)
	}
	vms := &SlotVMs{Dir: dir, Home: home, Agent: agent, Guard: guard,
		MacOS: MacOSImage{Version: PinnedMacOS.Version, Location: ipsw, Digest: PinnedMacOS.Digest}}
	_, built := os.Stat(filepath.Join(home, BasePrefix+PinnedMacOS.Version, baseRecord))
	a := leaseMacOS(t, vms, "3ac05a11ce000001", built != nil)
	b := leaseMacOS(t, vms, "3ac05a11ce000002", false)
	if a.hostKey == b.hostKey {
		t.Error("two guests share a host key")
	}
	if a.runnerShadow == b.runnerShadow || a.limaShadow == b.limaShadow {
		t.Error("two guests share a login's password")
	}
	insts, err := vms.list(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range insts {
		if i.Name != BasePrefix+PinnedMacOS.Version || i.Status != "Stopped" {
			t.Errorf("left behind: %s, %s", i.Name, i.Status)
		}
	}
}

// leaseMacOS takes up one macOS lease, checks its guest, releases it and checks that it is gone.
func leaseMacOS(t *testing.T, vms *SlotVMs, id string, buildsBase bool) macGuest {
	newKey := func() (ssh.Signer, string) {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(priv)
		return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	}
	holder, pub := newKey()
	stranger, _ := newKey()

	tr := slots.NewTracker()
	o := &slots.Offer{Lending: slots.Lending{Available: true}}
	o.Kinds.MacOS = &slots.MacOSKind{Lending: slots.Lending{Available: true}}
	o.Kinds.MacOS.MaxCount = slots.MacOSMaxCount
	tr.Lend(o)
	granted := []slots.Lease{{ID: id, Kind: slots.KindMacOS, State: "requested", Pubkey: pub, SSHPort: 4400}}
	tr.Sync(granted)
	k := &slots.Keeper{VMs: vms, Leases: tr}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer func() {
		if err := vms.Delete(context.Background(), id); err != nil {
			t.Errorf("cleanup delete: %v", err)
		}
	}()

	began := time.Now()
	deadline := began.Add(45 * time.Minute)
	var carried []slots.Carry
	for {
		tr.Sync(granted) // as the agent's loop reads the relay's list every 15 seconds
		k.Tick(ctx)
		if carried = tr.Carried(); len(carried) == 1 {
			break
		}
		if r := tr.Reports(); len(r) != 1 || r[0].State == slots.Ending || time.Now().After(deadline) {
			t.Fatalf("slot not up: %+v", r)
		}
		time.Sleep(time.Second)
	}
	what := "clone and boot"
	if buildsBase {
		what = "base build, then clone and boot"
	}
	t.Logf("lease %s ready after %s (%s)", id, time.Since(began).Round(100*time.Millisecond), what)
	name := SlotPrefix + id
	inst := filepath.Join(vms.home(), name)

	wallGID := gidOf(t, vms.Guard.Limactl())
	ha, _ := os.ReadFile(filepath.Join(inst, "ha.pid"))
	if g := psGID(t, strings.TrimSpace(string(ha))); g != wallGID {
		t.Errorf("the hostagent runs as group %d, want the wall's %d", g, wallGID)
	}
	var listed struct {
		Config struct {
			Video struct {
				Display string `json:"display"`
			} `json:"video"`
		} `json:"config"`
	}
	out, err := vms.cmd(ctx, "list", "--json", name).Output()
	if err == nil {
		err = json.Unmarshal(bytes.TrimSpace(out), &listed)
	}
	if err != nil || listed.Config.Video.Display != "none" {
		t.Errorf("the guest has a display: %v %+v", err, listed)
	}

	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(carried[0].HostKey))
	if err != nil {
		t.Fatal(err)
	}
	limaPEM, err := os.ReadFile(filepath.Join(vms.home(), "_config", "user"))
	if err != nil {
		t.Fatal(err)
	}
	limaKey, err := ssh.ParsePrivateKey(limaPEM)
	if err != nil {
		t.Fatal(err)
	}
	login := func(as string, signer ssh.Signer, pinned ssh.PublicKey) (*ssh.Client, error) {
		conn, err := vms.Dial(id, carried[0].HostKey)
		if err != nil {
			return nil, err
		}
		c, chans, reqs, err := ssh.NewClientConn(conn, "slot", &ssh.ClientConfig{User: as, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.FixedHostKey(pinned), HostKeyAlgorithms: []string{pinned.Type()}, Timeout: 15 * time.Second})
		if err != nil {
			conn.Close()
			return nil, err
		}
		return ssh.NewClient(c, chans, reqs), nil
	}
	for _, x := range []struct {
		what   string
		as     string
		signer ssh.Signer
	}{{"another key", "runner", stranger}, {"Lima's own key", "runner", limaKey}, {"the lease's key as Lima's login", "lima", holder}} {
		if c, err := login(x.as, x.signer, hostKey); err == nil {
			c.Close()
			t.Errorf("%s logged in as %s", x.what, x.as)
		}
	}
	other, _ := newKey()
	if c, err := login("runner", holder, other.PublicKey()); err == nil {
		c.Close()
		t.Error("a connection pinned to another host key went through")
	}
	client, err := login("runner", holder, hostKey)
	if err != nil {
		t.Fatalf("ssh as runner with the lease's key: %v", err)
	}
	defer client.Close()
	run := func(cmd string) (string, error) {
		s, err := client.NewSession()
		if err != nil {
			return "", err
		}
		defer s.Close()
		out, err := s.CombinedOutput(cmd)
		return strings.TrimSpace(string(out)), err
	}
	must := func(cmd, want string) {
		out, err := run(cmd)
		if err != nil || out != want {
			t.Errorf("%s: %v %q, want %q", cmd, err, out, want)
		} else {
			t.Logf("%s: %s", cmd, out)
		}
	}
	must("whoami", "runner")
	must("sudo -n whoami", "root")
	must("cat ~/.ssh/authorized_keys", pub)
	must("sw_vers -productVersion", PinnedMacOS.Version)
	must("cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub", carried[0].HostKey)
	must("cat /var/db/fleet-instance", "lima-"+name)
	must("sudo test -e /var/db/fleet/lima-password || sudo test -e /Users/lima/password || sudo test -e /Users/runner/password || echo none", "none")
	must("id -F lima", "Lima")
	must("mount | grep -cE 'virtiofs|9p|sshfs|smbfs|nfs' || true", "0")
	must("sudo sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication) ' | sort | tr '\\n' ' '", "kbdinteractiveauthentication no passwordauthentication no")
	limaPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(limaKey.PublicKey())))
	if out, _ := run("sudo cat /Users/lima/.ssh/authorized_keys"); !strings.Contains(out, limaPub) {
		t.Errorf("Lima's login lacks Lima's key: %q", out)
	}
	var g macGuest
	g.hostKey = carried[0].HostKey
	g.runnerShadow, _ = run("sudo dscl . -read /Users/runner dsAttrTypeNative:ShadowHashData | shasum")
	g.limaShadow, _ = run("sudo dscl . -read /Users/lima dsAttrTypeNative:ShadowHashData | shasum")
	if len(g.runnerShadow) < 40 || len(g.limaShadow) < 40 {
		t.Errorf("reading the logins' password hashes: %q %q", g.runnerShadow, g.limaShadow)
	}

	reach := func(url string) string {
		out, _ := run("sudo curl -s -m 10 -o /dev/null -w '%{http_code}' " + url + " || true")
		return out
	}
	if code := reach("https://example.com/"); code == "000" || code == "" {
		t.Error("the guest can't reach the web")
	} else {
		t.Logf("as root in the guest, https://example.com/: %s", code)
	}
	connects := func(what, host, port string) bool {
		out, _ := run("sudo /usr/bin/nc -z -G 5 " + host + " " + port + " >/dev/null 2>&1 && echo open || echo shut")
		t.Logf("as root in the guest, %s (%s:%s): %s", what, host, port, out)
		return out == "open"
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
		if x.port != "" && connects(x.what, x.host, x.port) {
			t.Errorf("as root in the guest, %s was reached", x.what)
		}
	}
	client.Close()

	began = time.Now()
	tr.Sync(nil)
	k.Tick(ctx)
	k.Wait()
	t.Logf("lease %s released and its guest deleted in %s", id, time.Since(began).Round(10*time.Millisecond))
	have, err := vms.List(ctx)
	if err != nil || len(have) != 0 {
		t.Fatalf("after release: %v %v", have, err)
	}
	if _, err := os.Stat(inst); !os.IsNotExist(err) {
		t.Fatalf("the instance folder is left: %v", err)
	}
	if out, _ := exec.Command("pgrep", "-f", inst).Output(); len(bytes.TrimSpace(out)) != 0 {
		t.Errorf("processes of the guest are left: %s", out)
	}
	return g
}
