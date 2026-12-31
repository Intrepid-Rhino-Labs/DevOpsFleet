//go:build darwin

package enclave

import (
	"crypto"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct/proving"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

func helper(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "helper")
	if out, err := exec.Command("xcrun", "swiftc", "-O", "-o", bin, "helper/main.swift").CombinedOutput(); err != nil {
		t.Fatalf("building the helper: %v\n%s", err, out)
	}
	return bin
}

func TestKeysInTheEnclave(t *testing.T) {
	h, dir := helper(t), t.TempDir()
	path := filepath.Join(dir, "admin.json")
	k, err := New(h, path)
	if errors.Is(err, ErrNone) {
		t.Skip("NOT TESTED:", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(h, path); !errors.Is(err, os.ErrExist) {
		t.Fatal("wrote over a key:", err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	again, err := Load(h, path)
	if err != nil || string(again.PublicKey().Marshal()) != string(k.PublicKey().Marshal()) {
		t.Fatal("not the same key when loaded again:", err)
	}
	if _, err := (&key{helper: h}).Sign(nil, nil, crypto.SHA512); err == nil {
		t.Fatal("signed another kind of digest")
	}
	if _, err := (&key{helper: h, handle: "AAAA"}).Sign(nil, make([]byte, 32), crypto.SHA256); err == nil {
		t.Fatal("signed with a handle that isn't one")
	}
	b, _ := os.ReadFile(path)
	bad := filepath.Join(dir, "bad.json")
	for _, text := range []string{"", "{}", strings.Replace(string(b), `"public":"B`, `"public":"!`, 1), strings.Replace(string(b), `"public":"B`, `"public":"C`, 1)} {
		os.WriteFile(bad, []byte(text), 0o600)
		if _, err := Load(h, bad); err == nil {
			t.Fatalf("loaded %q", text)
		}
	}

	// The whole of it with real Enclave keys: a company, a Mac and a device that join, a permission and a terminal.
	n := 0
	w, err := proving.Start(proving.Options{NewKey: func() (ssh.Signer, error) {
		n++
		return New(h, filepath.Join(dir, strconv.Itoa(n)))
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	p, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.Connect(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if s.RequestPty("xterm", 24, 80, nil) != nil || s.Shell() != nil {
		t.Fatal("no terminal")
	}
}
