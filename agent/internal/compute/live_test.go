//go:build livevm

// A real VM on this Mac, checked from the inside. Slow (downloads Lima, Ubuntu and Docker), and
// leaves nothing behind unless FLEET_LIVE_KEEP is set. Run with:
//
//	FLEET_LIVE_DIR=/some/scratch/dir go test -tags livevm -run TestLiveVM -timeout 40m -v ./internal/compute/
package compute

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"golang.org/x/crypto/ssh"
)

func TestLiveVM(t *testing.T) {
	dir := os.Getenv("FLEET_LIVE_DIR")
	if dir == "" {
		t.Skip("FLEET_LIVE_DIR not set")
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))

	// The agents API as the tunnel offers it on the Mac, and a second local service that
	// containers must NOT reach.
	serve := func(addr, reply string) net.Listener {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: " + strconv.Itoa(len(reply)) + "\r\n\r\n" + reply))
				c.Close()
			}
		}()
		return ln
	}
	defer serve("127.0.0.1:17700", "api-ok").Close()
	defer serve("127.0.0.1:17701", "private").Close()

	vm := &VM{Dir: dir, Spec: config.Compute{AgentsPubkey: pub, CPUs: 2, MemoryGiB: 4, DiskGiB: 20}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go vm.Run(ctx)
	if os.Getenv("FLEET_LIVE_KEEP") == "" {
		defer func() {
			if err := vm.Delete(context.Background()); err != nil {
				t.Errorf("delete: %v", err)
			}
		}()
	}
	deadline := time.Now().Add(30 * time.Minute)
	var st Status
	for {
		st = vm.Current().(Status)
		if st.VM == "running" && st.HostKey != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("VM not up: %+v", st)
		}
		time.Sleep(5 * time.Second)
	}
	t.Logf("status: %+v", st)
	addr, err := vm.SSHAddr()
	if err != nil {
		t.Fatal(err)
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(st.HostKey))
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "fleet", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(hostKey), HostKeyAlgorithms: []string{hostKey.Type()}, Timeout: 15 * time.Second})
	if err != nil {
		t.Fatalf("ssh as fleet with the agents key, pinned to the reported host key: %v", err)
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
	must := func(cmd string) string {
		out, err := run(cmd)
		if err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
		return out
	}

	if out := must("docker info --format '{{.ServerVersion}}'"); strings.TrimSpace(out) == "" {
		t.Fatal("no docker")
	}
	if out := must("ls /Users 2>&1; mount | grep -cE 'virtiofs|9p|sshfs' || true"); !strings.Contains(out, "No such file") || !strings.HasSuffix(strings.TrimSpace(out), "0") {
		t.Errorf("something from the Mac is mounted:\n%q", out)
	}
	if _, err := client.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Error("fleet may open forwards")
	}

	probe := func(target string) string {
		out, _ := run("docker run --rm alpine:3.20 sh -c 'wget -qO- -T 5 " + target + " 2>&1 || echo BLOCKED'")
		return strings.TrimSpace(out)
	}
	must("docker pull -q alpine:3.20")
	if out := probe("http://192.168.5.2:17700/"); !strings.HasSuffix(out, "api-ok") {
		t.Errorf("container can't reach the agents API address: %q", out)
	}
	for _, target := range []string{"http://192.168.5.2:17701/", "http://172.17.0.1:22/", "http://10.0.0.1/", "http://169.254.169.254/"} {
		if out := probe(target); !strings.HasSuffix(out, "BLOCKED") {
			t.Errorf("container reached %s: %q", target, out)
		}
	}
	if out := probe("https://example.com/"); !strings.Contains(out, "Example Domain") {
		t.Errorf("container can't reach the web: %q", out)
	}

	// A container publishing a port stays inside the VM.
	must("docker run -d --name fleet-live-pub -p 18080:80 nginx:alpine")
	defer run("docker rm -f fleet-live-pub")
	time.Sleep(8 * time.Second)
	if c, err := net.DialTimeout("tcp", "127.0.0.1:18080", 2*time.Second); err == nil {
		c.Close()
		t.Error("a container's published port appeared on the Mac")
	}
	must("docker run -d --label agents.instance=live --name fleet-live-box alpine:3.20 sleep 120")
	defer run("docker rm -f fleet-live-box")
	vm.refresh(ctx)
	if b := vm.Current().(Status).Boxes; b == nil || *b != 1 {
		t.Errorf("boxes = %v, want 1", b)
	}
}
