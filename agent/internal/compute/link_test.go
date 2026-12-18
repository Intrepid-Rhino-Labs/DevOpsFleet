package compute

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
)

// fakeVM stands in for Lima's SSH port: an SSH server that carries direct-tcpip channels to a
// fake sshd, and counts the TCP connections it takes.
type fakeVM struct {
	ln       net.Listener
	hostKey  ssh.Signer
	accepts  atomic.Int32
	mu       sync.Mutex
	targets  []string
	conns    []net.Conn
	sshdAddr string
}

func newFakeVM(t *testing.T, client ssh.PublicKey) *fakeVM {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := ssh.NewSignerFromKey(hk)
	sshd, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sshd.Close() })
	go func() {
		for {
			c, err := sshd.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-vm-sshd\r\n"))
			c.Close()
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeVM{ln: ln, hostKey: hostKey, sshdAddr: sshd.Addr().String()}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) == string(client.Marshal()) {
			return nil, nil
		}
		return nil, io.EOF
	}}
	cfg.AddHostKey(hostKey)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.accepts.Add(1)
			f.mu.Lock()
			f.conns = append(f.conns, c)
			f.mu.Unlock()
			go f.serve(c, cfg)
		}
	}()
	return f
}

func (f *fakeVM) serve(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		var p struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if nc.ChannelType() != "direct-tcpip" || ssh.Unmarshal(nc.ExtraData(), &p) != nil {
			nc.Reject(ssh.Prohibited, "no")
			continue
		}
		f.mu.Lock()
		f.targets = append(f.targets, net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
		f.mu.Unlock()
		ch, rq, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(rq)
		go func() {
			d, err := net.Dial("tcp", f.sshdAddr)
			if err != nil {
				ch.Close()
				return
			}
			io.Copy(ch, d)
			ch.Close()
			d.Close()
		}()
	}
}

// dropAll cuts every connection, as a VM restart would.
func (f *fakeVM) dropAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.conns {
		c.Close()
	}
	f.conns = nil
}

func banner(t *testing.T, c net.Conn) string {
	t.Helper()
	defer c.Close()
	b := make([]byte, 64)
	n, _ := io.ReadAtLeast(c, b, 4)
	return string(b[:n])
}

func TestLinkCarriesManyConnectionsOverOne(t *testing.T) {
	_, ck, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(ck)
	vm := newFakeVM(t, signer.PublicKey())
	target := func() (linkTarget, error) {
		return linkTarget{Addr: vm.ln.Addr().String(), User: "lima", Signer: signer, HostKey: vm.hostKey.PublicKey()}, nil
	}
	var l link
	defer l.close()
	for i := 0; i < 20; i++ {
		c, err := l.dial(target)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		if got := banner(t, c); got != "SSH-2.0-vm-sshd\r\n" {
			t.Fatalf("dial %d read %q", i, got)
		}
	}
	if n := vm.accepts.Load(); n != 1 {
		t.Fatalf("20 dials made %d connections to Lima's port, want 1", n)
	}
	vm.mu.Lock()
	for _, tg := range vm.targets {
		if tg != vmSSHD {
			t.Fatalf("channel to %s, want the VM's own sshd %s", tg, vmSSHD)
		}
	}
	vm.mu.Unlock()

	vm.dropAll() // the VM restarts: the next dial makes a new link
	c, err := l.dial(target)
	if err != nil {
		t.Fatalf("dial after the link dropped: %v", err)
	}
	banner(t, c)
	if n := vm.accepts.Load(); n != 2 {
		t.Fatalf("after a drop: %d connections, want 2", n)
	}
}

func TestLinkRefusesAnotherHostKey(t *testing.T) {
	_, ck, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(ck)
	vm := newFakeVM(t, signer.PublicKey())
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	wrong, _ := ssh.NewSignerFromKey(other)
	var l link
	_, err := l.dial(func() (linkTarget, error) {
		return linkTarget{Addr: vm.ln.Addr().String(), User: "lima", Signer: signer, HostKey: wrong.PublicKey()}, nil
	})
	if err == nil {
		t.Fatal("the link connected to a VM with a different host key")
	}
}

func TestSSHConfigUser(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ssh.config")
	os.WriteFile(p, []byte("Host lima-fleet-compute\n  IdentitiesOnly yes\n  User someone\n  Port 60970\n"), 0o600)
	if u, err := sshConfigUser(p); err != nil || u != "someone" {
		t.Fatalf("got %q, %v", u, err)
	}
	os.WriteFile(p, []byte("Host x\n  Port 1\n"), 0o600)
	if _, err := sshConfigUser(p); err == nil {
		t.Fatal("a config with no User line gave a user")
	}
}
