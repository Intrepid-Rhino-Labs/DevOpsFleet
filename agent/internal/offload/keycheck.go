package offload

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Before Fleet writes the pair key's line into authorized_keys, this Mac's own sshd reads the same line, with a
// throwaway key in place of the pair's, on a loopback port of its own. sshd ignores a whole line whose options
// it doesn't take, which locks the leader out: 0.2.21 and 0.2.22 wrote one that macOS 15's sshd refused. The
// release build checks the line with the build Mac's sshd; this checks it with the sshd that will read it.
//
// A line sshd refuses is never written. If the check can't run (no sshd, it won't start), the line is written
// anyway and the step says it wasn't checked: a Mac must not be kept from its pair by a check that can't run.

// checkKeyLine is replaced in tests, which would otherwise start sshd for every key they write.
var checkKeyLine = SshdTakesLine

// SshdTakesLine has this Mac's sshd read line, with a throwaway key in place of key. checked is false when it
// couldn't be done; then err says why. When checked, err is sshd's refusal, or nil if sshd let the key in.
func SshdTakesLine(ctx context.Context, line, key string) (checked bool, err error) {
	if !strings.Contains(line, key) {
		return false, errors.New("the line doesn't hold the key")
	}
	for _, tool := range []string{"/usr/sbin/sshd", "/usr/bin/ssh", "/usr/bin/ssh-keygen"} {
		if _, err := os.Stat(tool); err != nil {
			return false, fmt.Errorf("%s isn't there", tool)
		}
	}
	dir, err := os.MkdirTemp("", "fleet-keycheck-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(dir)
	for _, k := range []string{"host", "user"} {
		if out, err := exec.CommandContext(ctx, "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, k)).CombinedOutput(); err != nil {
			return false, fmt.Errorf("ssh-keygen: %v %s", err, bytes.TrimSpace(out))
		}
	}
	pub, err := os.ReadFile(filepath.Join(dir, "user.pub"))
	if err != nil || len(strings.Fields(string(pub))) < 2 {
		return false, errors.New("ssh-keygen made no key")
	}
	throwaway := strings.Join(strings.Fields(string(pub))[:2], " ")
	ak := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(ak, []byte(strings.Replace(line, key, throwaway, 1)+"\n"), 0o600); err != nil {
		return false, err
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err
	}
	port := fmt.Sprint(free.Addr().(*net.TCPAddr).Port)
	free.Close()

	var log lockedBuffer
	sshd := exec.Command("/usr/sbin/sshd", "-d", "-p", port, "-h", filepath.Join(dir, "host"), "-f", "/dev/null",
		"-o", "ListenAddress=127.0.0.1", "-o", "AuthorizedKeysFile="+ak, "-o", "StrictModes=no", "-o", "PidFile=none",
		"-o", "UsePAM=no")
	sshd.Stdout, sshd.Stderr = &log, &log
	if err := sshd.Start(); err != nil {
		return false, fmt.Errorf("sshd won't start: %v", err)
	}
	defer func() { sshd.Process.Kill(); sshd.Wait() }() // its own child, by its handle
	// Not by connecting: with -d, sshd serves one connection and ends.
	if !logSays(ctx, &log, "Server listening on 127.0.0.1 port "+port, 3*time.Second) {
		return false, errors.New("sshd didn't start listening")
	}
	ssh := exec.Command("/usr/bin/ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
		"-i", filepath.Join(dir, "user"), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=5", "-p", port, "-N", "127.0.0.1")
	if err := ssh.Start(); err != nil {
		return false, fmt.Errorf("ssh won't start: %v", err)
	}
	defer func() { ssh.Process.Kill(); ssh.Wait() }()

	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	limit := time.NewTimer(10 * time.Second)
	defer limit.Stop()
	for {
		text := log.String()
		if i := strings.Index(text, "bad key options"); i >= 0 {
			why, _, _ := strings.Cut(text[i:], "\n")
			return true, errors.New(strings.TrimSpace(why))
		}
		if strings.Contains(text, "Accepted publickey") {
			return true, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-limit.C:
			return false, errors.New("sshd never said whether it took the key")
		case <-tick.C:
		}
	}
}

func logSays(ctx context.Context, log *lockedBuffer, what string, wait time.Duration) bool {
	for end := time.Now().Add(wait); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(50 * time.Millisecond) {
		if strings.Contains(log.String(), what) {
			return true
		}
	}
	return false
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// guardKeyLine is what the steps that write the pair key's line call first: an error if sshd refuses it, or a
// note for the step's output.
func guardKeyLine(line, key string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	checked, err := checkKeyLine(ctx, line, key)
	switch {
	case checked && err != nil:
		return "", fmt.Errorf("this Mac's sshd would ignore the link key's new line (%v), so nothing was changed", err)
	case err != nil:
		return " The line wasn't checked with this Mac's sshd: " + err.Error() + ".", nil
	}
	return " This Mac's sshd takes the line.", nil
}
