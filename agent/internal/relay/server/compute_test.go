//go:build darwin

package server

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

func TestComputeAgentsServerAndAContainerMac(t *testing.T) {
	rl := newRelay(t)
	rl.s.Registry.AgentsKeySet = func() bool { return rl.s.compute().AgentsPubkey != "" }
	owner := rl.owner()
	member := rl.member(owner)
	agentsKey := newSigner(t)

	if _, body := owner.do("GET", "/enroll", nil); string(body) != `{"modes":["native","terminals"]}` {
		t.Fatalf("modes without an agents server = %s", body)
	}
	if res, _ := member.do("POST", "/api/compute/key", map[string]string{"agents_pubkey": bare(agentsKey.PublicKey())}); res.StatusCode != 403 {
		t.Fatalf("a member sets the key = %d", res.StatusCode)
	}
	if res, _ := owner.do("POST", "/api/compute/key", map[string]string{"agents_pubkey": "ssh-rsa AAAA"}); res.StatusCode != 400 {
		t.Fatalf("a bad key = %d", res.StatusCode)
	}
	if res, body := owner.do("POST", "/api/compute/key", map[string]string{"agents_pubkey": bare(agentsKey.PublicKey())}); res.StatusCode != 200 {
		t.Fatalf("set key = %d %s", res.StatusCode, body)
	}
	if _, body := owner.do("GET", "/enroll", nil); !strings.Contains(string(body), "container") {
		t.Fatalf("modes with an agents server = %s", body)
	}

	// A container Mac: its VM's SSH and the port its containers reach the agents API on.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	tunnel.APIListen = ln.Addr().String()
	ln.Close()
	vm := echoServer(t, "SSH-2.0-vm")
	tunnel.DialVMSSH = func() (net.Conn, error) { return net.Dial("tcp", vm) }
	m := rl.joinAs(owner, "box", "container")
	if m.cfg.Relay.User != "boxhost" || m.cfg.Compute == nil || m.cfg.Compute.AgentsPubkey != bare(agentsKey.PublicKey()) {
		t.Fatalf("container config = %+v %+v", m.cfg, m.cfg.Compute)
	}

	// The agents server logs in, publishes its API on 7700 and reaches the Mac's VM.
	agents, err := ssh.Dial("tcp", rl.sshAddr, &ssh.ClientConfig{User: "agents", Auth: []ssh.AuthMethod{ssh.PublicKeys(agentsKey)},
		HostKeyCallback: ssh.FixedHostKey(rl.host.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer agents.Close()
	api, err := agents.Listen("tcp", "localhost:7700")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := api.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.WriteString(c, "agents api\n") }()
		}
	}()
	c, err := agents.Dial("tcp", fmt.Sprintf("localhost:%d", m.cfg.Ports.VMSSH))
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if l, _ := bufio.NewReader(c).ReadString('\n'); l != "SSH-2.0-vm\n" {
		t.Fatalf("VM said %q", l)
	}
	if _, err := agents.Dial("tcp", fmt.Sprintf("localhost:%d", m.cfg.Ports.Web)); err == nil {
		t.Fatal("the agents login opened a Mac's web port")
	}

	// A container in the Mac's VM reaches the agents API through the Mac's tunnel.
	var got string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cc, err := net.Dial("tcp", tunnel.APIListen); err == nil {
			cc.SetReadDeadline(time.Now().Add(3 * time.Second))
			got, _ = bufio.NewReader(cc).ReadString('\n')
			cc.Close()
			if got != "" {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got != "agents api\n" {
		t.Fatalf("container reached %q", got)
	}

	// The hosts list for the dashboard.
	_, body := owner.do("GET", "/api/compute/hosts", nil)
	if !strings.Contains(string(body), `"id":"box"`) || !strings.Contains(string(body), fmt.Sprintf(`"vmssh_port":%d`, m.cfg.Ports.VMSSH)) {
		t.Fatalf("hosts = %s", body)
	}

	// A new agents key closes the old one's login.
	if res, _ := owner.do("POST", "/api/compute/key", map[string]string{"agents_pubkey": bare(newSigner(t).PublicKey())}); res.StatusCode != 200 {
		t.Fatal("changing the key")
	}
	done := make(chan error, 1)
	go func() { done <- agents.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the old agents key's login outlived it")
	}
}
