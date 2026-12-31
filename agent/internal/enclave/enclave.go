// Package enclave keeps the prototype's admin and device keys in a Mac's Secure Enclave, where they can sign but can't
// be copied. The Enclave is reached through a small Swift helper, built from helper/main.swift. Signing doesn't ask the
// person for Touch ID yet.
package enclave

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ErrNone means that this Mac has no Secure Enclave.
var ErrNone = errors.New("this Mac has no Secure Enclave")

// kept is a key's file. Handle is encrypted by the Enclave and is of no use on another Mac.
type kept struct {
	Handle string `json:"handle"`
	Public string `json:"public"`
}

type key struct {
	helper, handle string
	pub            *ecdsa.PublicKey
}

func (k *key) Public() crypto.PublicKey { return k.pub }

func (k *key) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("an Enclave key signs only SHA-256 digests")
	}
	out, err := run(k.helper, "sign", k.handle, base64.StdEncoding.EncodeToString(digest))
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(out)
	if err != nil || !ecdsa.VerifyASN1(k.pub, digest, sig) {
		return nil, errors.New("the Enclave's signature is wrong")
	}
	return sig, nil
}

func run(helper string, args ...string) (string, error) {
	out, err := exec.Command(helper, args...).Output()
	var e *exec.ExitError
	if errors.As(err, &e) {
		if e.ExitCode() == 3 {
			return "", ErrNone
		}
		return "", fmt.Errorf("the Enclave: %s", strings.TrimSpace(string(e.Stderr)))
	}
	return strings.TrimSpace(string(out)), err
}

// New makes a key in the Enclave and keeps its handle in path, which must not exist yet.
func New(helper, path string) (ssh.Signer, error) {
	out, err := run(helper, "new")
	if err != nil {
		return nil, err
	}
	handle, pub, _ := strings.Cut(out, " ")
	b, err := json.Marshal(kept{handle, pub})
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return nil, errors.Join(err, os.Remove(path)) // or the next try would find it in the way
	}
	d, err := os.Open(filepath.Dir(path)) // the file's name has to be on the disk too, before anyone relies on the key
	if err != nil {
		return nil, err
	}
	if err := errors.Join(d.Sync(), d.Close()); err != nil {
		return nil, err
	}
	return Load(helper, path)
}

// Load opens a key that New made.
func Load(helper, path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var k kept
	if err := json.Unmarshal(b, &k); err != nil || k.Handle == "" {
		return nil, fmt.Errorf("%s can't be read", path)
	}
	if _, err := base64.StdEncoding.DecodeString(k.Handle); err != nil {
		return nil, fmt.Errorf("%s can't be read", path)
	}
	raw, err := base64.StdEncoding.DecodeString(k.Public)
	if err != nil {
		return nil, fmt.Errorf("%s can't be read", path)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ssh.NewSignerFromSigner(&key{helper, k.Handle, pub})
}
