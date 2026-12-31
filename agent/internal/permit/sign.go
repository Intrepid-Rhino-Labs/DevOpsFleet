// Package permit is the prototype's one set of rules for who may use a Mac. A Mac, a person's device and the owner's app
// all use it, and none of them takes the relay's word for anything.
//
// A company is its recovery key, which is on paper and names the owner. The owner signs one complete list of who the
// admins are and which keys were removed. The owner and the admins let devices use Macs. Nothing here is part of a Fleet
// release.
package permit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// Refusal is why something wasn't accepted.
type Refusal struct{ Why string }

func (r *Refusal) Error() string { return r.Why }

func refuse(format string, args ...any) error { return &Refusal{fmt.Sprintf(format, args...)} }

// What a signature is about goes in front of what is signed, so one kind can't pass for another. An SSH certificate or
// sign-in starts with a length, never with these letters. Each kind has its own longest size, as it is sent.
type kind struct {
	label string
	max   int
}

var (
	recordKind  = kind{"fleet owner record v1\n", 4 << 10}
	listKind    = kind{"fleet owner's list v1\n", 2 << 20}
	removalKind = kind{"fleet removal v2\n", 4 << 10}
	newMacKind  = kind{"fleet new mac v1\n", 4 << 10}
	receiptKind = kind{"fleet receipt v3\n", 4 << 20}
	requestKind = kind{"fleet join request v2\n", 4 << 10}
)

const maxSig = 128 // the longest of the kinds of key in use is about 105

// signed is a body as it was signed, and who signed it.
type signed struct {
	Body []byte `json:"body"`
	Key  string `json:"key"`
	Sig  []byte `json:"sig"`
}

// plainKey refuses anything but the two kinds of key Fleet makes. A certificate is never a key here.
func plainKey(k ssh.PublicKey) error {
	if k == nil || (k.Type() != ssh.KeyAlgoED25519 && k.Type() != ssh.KeyAlgoECDSA256) {
		return refuse("only Ed25519 and P-256 keys are used")
	}
	return nil
}

func same(a, b ssh.PublicKey) bool {
	return a != nil && b != nil && bytes.Equal(a.Marshal(), b.Marshal())
}

func keyText(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func parseKey(text string) (ssh.PublicKey, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || keyText(k) != text {
		return nil, refuse("a key can't be read")
	}
	return k, plainKey(k)
}

// fingerprint is a key's fingerprint, which is how keys are named once they are removed.
func fingerprint(k ssh.PublicKey) string { return ssh.FingerprintSHA256(k) }

func isPrint(s string) bool {
	b, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(s, "SHA256:"))
	return err == nil && len(b) == sha256.Size && strings.HasPrefix(s, "SHA256:")
}

const maxName = 64

func plainName(s string) bool {
	return s != "" && len(s) <= maxName && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

func (k kind) hash(body []byte) string {
	h := sha256.Sum256(append([]byte(k.label), body...))
	return hex.EncodeToString(h[:])
}

func (k kind) seal(v any, by ssh.Signer) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil { // backstop: these types always marshal
		return nil, err
	}
	return k.sealBody(body, by)
}

func (k kind) sealBody(body []byte, by ssh.Signer) ([]byte, error) {
	sig, err := by.Sign(rand.Reader, append([]byte(k.label), body...))
	if err != nil {
		return nil, err
	}
	return json.Marshal(signed{body, keyText(by.PublicKey()), ssh.Marshal(sig)})
}

func strict(raw []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(into)
}

// exact reads raw only if it is written the one way this package writes it: no repeated, misspelled or extra parts, and
// nothing after it.
func exact(raw []byte, into any) error {
	if err := strict(raw, into); err != nil {
		return refuse("it can't be read")
	}
	if again, err := json.Marshal(into); err != nil || !bytes.Equal(again, raw) {
		return refuse("it isn't in its usual form")
	}
	return nil
}

// open reads raw into v and gives back its body and who really signed it.
func (k kind) open(raw []byte, v any) (body []byte, by ssh.PublicKey, err error) {
	if len(raw) > k.max {
		return nil, nil, refuse("it's too long")
	}
	var s signed
	if err := exact(raw, &s); err != nil {
		return nil, nil, err
	}
	if by, err = parseKey(s.Key); err != nil {
		return nil, nil, err
	}
	// SSH ignores what is added to a signature. Without a limit a carrier could make small messages large, until the rest
	// of the news had no room.
	if len(s.Sig) > maxSig {
		return nil, nil, refuse("its signature is too long")
	}
	var sig ssh.Signature
	if ssh.Unmarshal(s.Sig, &sig) != nil || by.Verify(append([]byte(k.label), s.Body...), &sig) != nil {
		return nil, nil, refuse("its signature is wrong")
	}
	if err := exact(s.Body, v); err != nil {
		return nil, nil, err
	}
	return s.Body, by, nil
}

// peek reads what a signed message says without checking who signed it. Nothing may be believed because of it: it's for
// the service, which only decides what to pass on.
func peek(raw []byte, v any) (body []byte, ok bool) {
	var s signed
	return s.Body, strict(raw, &s) == nil && strict(s.Body, v) == nil
}

// code is 16 letters for people to compare. It comes from b alone and is long enough that nobody can make something else
// with the same one.
func code(label string, b []byte) string {
	h := sha256.Sum256(append([]byte(label), b...))
	s := base32.StdEncoding.EncodeToString(h[:10])
	return s[:4] + " " + s[4:8] + " " + s[8:12] + " " + s[12:]
}

// flush waits until the disk has it. A test with thousands of saves leaves it out.
var flush = (*os.File).Sync

// hold keeps anyone else from writing path for as long as the file it gives back is open.
func hold(path string) (*os.File, error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, refuse("%s is already open", path)
	}
	return f, nil
}

// sum ends a file, to show damage that would otherwise change what it says.
func sum(b []byte) string { return fmt.Sprintf("\n%x\n", sha256.Sum256(b)) }

// read gives back what write saved.
func read(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	n := len(b) - len(sum(nil))
	if n < 0 || string(b[n:]) != sum(b[:n]) {
		return nil, refuse("%s is damaged, so it can't be read", path)
	}
	return b[:n], nil
}

// write replaces path with b so that a crash leaves either the old file or the new one, whole.
func write(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".saving.*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b[:len(b):len(b)], sum(b)...))
	if err = errors.Join(err, flush(f), f.Close()); err != nil { // backstop: needs a failing disk
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil { // backstop: it was open a moment ago
		return err
	}
	defer d.Close()
	return flush(d) // the new name itself
}
