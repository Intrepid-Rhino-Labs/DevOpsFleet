package compute

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// The relay's connections to the VM's sshd ride one SSH connection that the agent holds into the
// VM, as channels to the VM's own 127.0.0.1:22. Lima's SSH port forwarder on the Mac is slow and
// drops connections when they come one after another, which is how docker over ssh:// uses it;
// Lima's own tools avoid that the same way, with one ControlMaster connection.

const vmSSHD = "127.0.0.1:22" // the VM's sshd, seen from inside the VM

var (
	linkDialTimeout = 15 * time.Second
	linkKeepalive   = 15 * time.Second
)

// link is the held connection. Zero value is ready to use.
type link struct {
	mu     sync.Mutex
	client *ssh.Client
	addr   string
}

// linkTarget is how to reach the VM: Lima's SSH port on the Mac, Lima's user and key, and the VM's
// host key, which pins the connection.
type linkTarget struct {
	Addr    string
	User    string
	Signer  ssh.Signer
	HostKey ssh.PublicKey
}

// dial opens a connection to the VM's sshd over the held link, making the link first if needed.
// A link that fails is dropped and made again once.
func (l *link) dial(target func() (linkTarget, error)) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		c, err := l.get(target)
		if err != nil {
			return nil, err
		}
		conn, err := c.Dial("tcp", vmSSHD)
		if err == nil {
			return conn, nil
		}
		l.drop(c)
		if attempt == 1 {
			return nil, fmt.Errorf("VM link: %w", err)
		}
	}
}

func (l *link) get(target func() (linkTarget, error)) (*ssh.Client, error) {
	t, err := target()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.client != nil && l.addr == t.Addr {
		return l.client, nil
	}
	if l.client != nil {
		l.client.Close() // Lima's port changed: the VM was restarted
	}
	l.client, l.addr = nil, ""
	c, err := ssh.Dial("tcp", t.Addr, &ssh.ClientConfig{
		User:              t.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(t.Signer)},
		HostKeyCallback:   ssh.FixedHostKey(t.HostKey),
		HostKeyAlgorithms: []string{t.HostKey.Type()},
		Timeout:           linkDialTimeout,
	})
	if err != nil {
		return nil, fmt.Errorf("VM link: %w", err)
	}
	l.client, l.addr = c, t.Addr
	go l.keepalive(c)
	return c, nil
}

// keepalive drops the link when the VM stops answering, so the next dial makes a new one.
func (l *link) keepalive(c *ssh.Client) {
	for {
		time.Sleep(linkKeepalive)
		if _, _, err := c.SendRequest("keepalive@openssh.com", true, nil); err != nil {
			l.drop(c)
			return
		}
	}
}

func (l *link) drop(c *ssh.Client) {
	l.mu.Lock()
	if l.client == c {
		l.client, l.addr = nil, ""
	}
	l.mu.Unlock()
	c.Close()
}

func (l *link) close() {
	l.mu.Lock()
	c := l.client
	l.client, l.addr = nil, ""
	l.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

// DialSSH connects to the VM's sshd, for the relay's vmssh port.
func (v *VM) DialSSH() (net.Conn, error) {
	return v.link.dial(v.linkTarget)
}

func (v *VM) linkTarget() (linkTarget, error) {
	addr, err := v.SSHAddr()
	if err != nil {
		return linkTarget{}, err
	}
	v.mu.Lock()
	known := v.status.HostKey
	v.mu.Unlock()
	if known == "" {
		return linkTarget{}, errors.New("the VM's host key isn't known yet")
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(known))
	if err != nil {
		return linkTarget{}, fmt.Errorf("VM host key: %w", err)
	}
	signer, user, err := limaLogin(v.limaHome(), Instance)
	if err != nil {
		return linkTarget{}, err
	}
	return linkTarget{Addr: addr, User: user, Signer: signer, HostKey: hostKey}, nil
}

// sshConfigUser reads the User line of the ssh config Lima writes for the instance.
func sshConfigUser(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("Lima's ssh config: %w", err)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) == 2 && strings.EqualFold(fields[0], "User") {
			return strings.Trim(fields[1], `"`), nil
		}
	}
	return "", errors.New("Lima's ssh config names no user")
}
