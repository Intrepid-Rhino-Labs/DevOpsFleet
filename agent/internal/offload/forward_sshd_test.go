package offload

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The pair's key line is checked by a real sshd, on a loopback port, with this user's own throwaway keys:
// a line sshd calls a bad option is ignored entirely, and the leader can't connect (0.2.21 and 0.2.22 wrote
// permitopen="none", which unit tests that compare text never caught).
func TestARealSshdTakesTheKeyLineAndRefusesLocalForwards(t *testing.T) {
	// Never skipped on a Mac without -short: the release build runs this, and must not pass without it.
	if testing.Short() {
		t.Skip("starts sshd")
	}
	if _, err := os.Stat("/usr/sbin/sshd"); err != nil {
		if runtime.GOOS == "darwin" {
			t.Fatal("no /usr/sbin/sshd to check the key line with")
		}
		t.Skip("no sshd here")
	}
	dir := t.TempDir()
	for _, k := range []string{"host", "user"} {
		if out, err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, k)).CombinedOutput(); err != nil {
			t.Fatalf("%s %v", out, err)
		}
	}
	pub, _ := os.ReadFile(filepath.Join(dir, "user.pub"))
	key := strings.Join(strings.Fields(string(pub))[:2], " ")

	// Something on the "follower" a -L would reach if it were allowed.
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
			c.Write([]byte("REACHED\n"))
			c.Close()
		}
	}()
	target := ln.Addr().(*net.TCPAddr).Port

	for _, tc := range []struct {
		name  string
		line  string
		works bool
	}{
		{"now", AuthorizedLine(dir, key, []int{54329}), true},
		{"no ports", AuthorizedLine(dir, key, nil), true},
		{"0.2.22", strings.Replace(AuthorizedLine(dir, key, []int{54329}), openNothing, pastOpenNothing, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ak := filepath.Join(dir, "authorized_keys")
			if err := os.WriteFile(ak, []byte(tc.line+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			free, _ := net.Listen("tcp", "127.0.0.1:0")
			port := free.Addr().(*net.TCPAddr).Port
			free.Close()
			var log bytes.Buffer
			sshd := exec.Command("/usr/sbin/sshd", "-d", "-p", fmt.Sprint(port), "-h", filepath.Join(dir, "host"), "-f", "/dev/null",
				"-o", "ListenAddress=127.0.0.1", "-o", "AuthorizedKeysFile="+ak, "-o", "StrictModes=no", "-o", "PidFile=none", "-o", "UsePAM=no")
			sshd.Stdout, sshd.Stderr = &log, &log
			if err := sshd.Start(); err != nil {
				t.Fatal("sshd won't start, so the key line isn't checked:", err)
			}
			defer func() { sshd.Process.Kill(); sshd.Wait() }()
			time.Sleep(500 * time.Millisecond)

			local, _ := net.Listen("tcp", "127.0.0.1:0")
			lport := local.Addr().(*net.TCPAddr).Port
			local.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			ssh := exec.CommandContext(ctx, "/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", filepath.Join(dir, "user"),
				"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-p", fmt.Sprint(port),
				"-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", lport, target), "127.0.0.1", "-N")
			var out bytes.Buffer
			ssh.Stderr = &out
			if err := ssh.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { ssh.Process.Kill(); ssh.Wait() }()
			time.Sleep(1500 * time.Millisecond)
			// sshd has to have read the line: a port in use or a refused start leaves no such entry.
			if !strings.Contains(log.String(), "authorized_keys") {
				t.Fatalf("sshd never read the key line: %s", log.String())
			}
			if strings.Contains(log.String(), "bad key options") == tc.works {
				t.Fatalf("sshd on %q: %s", tc.line, log.String())
			}
			if strings.Contains(log.String(), "Accepted publickey") != tc.works {
				t.Fatalf("sshd let the key in: %v, want %v: %s", !tc.works, tc.works, log.String())
			}
			if !tc.works {
				return
			}
			if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", lport), time.Second); err == nil {
				c.SetDeadline(time.Now().Add(2 * time.Second))
				got, _ := io.ReadAll(c)
				c.Close()
				if strings.Contains(string(got), "REACHED") {
					t.Fatalf("the link key opened a connection from the follower: %q", tc.line)
				}
			}
		})
	}
}

func TestALineSshdRefusesIsStillFleetsAndIsRepaired(t *testing.T) {
	h := followerHome(t)
	keys := filepath.Join(h, ".ssh", "authorized_keys")
	broken := strings.Replace(AuthorizedLine(h, pairKey, []int{54329}), openNothing, pastOpenNothing, 1)
	put(t, keys, otherKey+" laptop\n"+broken+" lead\n", 0o600)
	if ports, ok := fleetPorts(h, pairKey, broken+" lead"); !ok || len(ports) != 1 || !pastLine(h, pairKey, broken) {
		t.Fatal("0.2.22's line isn't recognised")
	}
	s, err := keyLineStep(h, updateTask([]int{54329})) // the same ports: still repaired
	if err != nil || s == nil || !strings.Contains(s.Why, "Repairs") || s.Input["line"] != AuthorizedLine(h, pairKey, []int{54329}) {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := ReplacePairKey(h, pairKey, nil, s.Input["backup"]); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(keys); string(data) != otherKey+" laptop\n"+AuthorizedLine(h, pairKey, nil)+" lead\n" {
		t.Fatalf("%s", data)
	}
}

// The check Fleet runs before it writes the line, with the real sshd: the line it writes now is taken, and
// 0.2.22's is refused.
func TestThisMacsSshdTakesTheLineFleetWritesAndRefusesTheOldOne(t *testing.T) {
	if testing.Short() {
		t.Skip("starts sshd")
	}
	if _, err := os.Stat("/usr/sbin/sshd"); err != nil && runtime.GOOS != "darwin" {
		t.Skip("no sshd here")
	}
	h := home(t)
	ctx := context.Background()
	for _, ports := range [][]int{nil, {54329, 5432}} {
		if checked, err := SshdTakesLine(ctx, AuthorizedLine(h, pairKey, ports), pairKey); !checked || err != nil {
			t.Fatalf("ports %v: checked %v, %v", ports, checked, err)
		}
	}
	old := strings.Replace(AuthorizedLine(h, pairKey, []int{54329}), openNothing, pastOpenNothing, 1)
	if checked, err := SshdTakesLine(ctx, old, pairKey); !checked || err == nil || !strings.Contains(err.Error(), "bad key options") {
		t.Fatalf("0.2.22's line: checked %v, %v", checked, err)
	}
	if checked, _ := SshdTakesLine(ctx, "restrict "+otherKey, pairKey); checked {
		t.Fatal("a line without the key was checked")
	}
}

func TestALineSshdRefusesIsNeverWritten(t *testing.T) {
	keep := checkKeyLine
	t.Cleanup(func() { checkKeyLine = keep })
	checkKeyLine = func(context.Context, string, string) (bool, error) {
		return true, errors.New("bad key options: invalid permission port")
	}
	h := followerHome(t)
	keys := filepath.Join(h, ".ssh", "authorized_keys")
	before := otherKey + " laptop\n" + AuthorizedLine(h, pairKey, nil) + " lead\n"
	put(t, keys, before, 0o600)
	if _, err := ReplacePairKey(h, pairKey, []int{54329}, "~/.ssh/authorized_keys.before-fleet-"+runID); err == nil ||
		!strings.Contains(err.Error(), "sshd would ignore") {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(keys); string(data) != before {
		t.Fatalf("changed: %s", data)
	}
	if _, err := os.Stat(keys + ".before-fleet-" + runID); err == nil {
		t.Fatal("a backup was made for a change that wasn't")
	}
	put(t, keys, otherKey+" laptop\n", 0o600)
	if _, err := AllowPairKey(h, pairKey, nil); err == nil {
		t.Fatal("added")
	}
	if data, _ := os.ReadFile(keys); string(data) != otherKey+" laptop\n" {
		t.Fatalf("changed: %s", data)
	}

	// A check that can't run doesn't keep the Mac from its pair, and says so.
	checkKeyLine = func(context.Context, string, string) (bool, error) { return false, errors.New("sshd won't start") }
	if text, err := AllowPairKey(h, pairKey, nil); err != nil || !strings.Contains(text, "wasn't checked with this Mac's sshd: sshd won't start") {
		t.Fatal(text, err)
	}
}
