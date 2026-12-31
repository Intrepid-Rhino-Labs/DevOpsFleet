// Package permit is the prototype's one set of rules for who may use a Mac. A Mac and a person's client both use it,
// and neither takes the relay's word for anything.
//
// A company is a signed list of admins. Any one admin can let a device use a Mac (an SSH certificate) or take a device's
// access away for good. Changing the list takes two of the admins on it. Nothing here is part of a Fleet release.
package permit

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// Use is one thing a permission allows. Terminal and Offload each give full control of the Mac's user account.
type Use string

const (
	Offload  Use = "offload"
	Screen   Use = "screen"
	Slots    Use = "slots"
	Terminal Use = "terminal"
)

var allUses = []Use{Offload, Screen, Slots, Terminal}

const (
	// MaxLife is the longest a permission may last. A relay that hides a removal from a Mac gains at most this.
	MaxLife = 30 * 24 * time.Hour
	// Backdate is how far before now Grant starts a permission, for a Mac whose clock is a little behind.
	Backdate = 5 * time.Minute

	usesOption = "uses@fleet"
	maxPerson  = 64
)

// Refusal is why something wasn't accepted.
type Refusal struct{ Why string }

func (r *Refusal) Error() string { return r.Why }

func refuse(format string, args ...any) error { return &Refusal{fmt.Sprintf(format, args...)} }

// Permission is what a checked certificate allows.
type Permission struct {
	Device ssh.PublicKey
	Person string // what the admin called its holder, for logs: nothing is decided by it
	Uses   []Use
	Ends   time.Time
}

// May says whether the permission allows use.
func (p *Permission) May(use Use) bool { return p != nil && slices.Contains(p.Uses, use) }

// MacName is how certificates name a Mac: by its key, so no one else can take its name.
func MacName(mac ssh.PublicKey) string { return "mac:" + ssh.FingerprintSHA256(mac) }

// plainKey refuses anything but the two kinds of key Fleet makes. A certificate is never a key here.
func plainKey(k ssh.PublicKey) error {
	if k == nil || (k.Type() != ssh.KeyAlgoED25519 && k.Type() != ssh.KeyAlgoECDSA256) {
		return refuse("only Ed25519 and P-256 keys are used")
	}
	return nil
}

func same(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }

func plainName(s string) bool {
	return s != "" && len(s) <= maxPerson && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

func usesText(uses []Use) (string, error) {
	if len(uses) == 0 {
		return "", refuse("a permission needs at least one use")
	}
	var out []string
	for _, u := range allUses {
		if slices.Contains(uses, u) {
			out = append(out, string(u))
		}
	}
	if len(out) != len(uses) {
		return "", refuse("a use is unknown or named twice")
	}
	return strings.Join(out, ","), nil
}

// parseUses takes only the one way usesText writes a set of uses.
func parseUses(text string) ([]Use, error) {
	var uses []Use
	for _, u := range strings.Split(text, ",") {
		uses = append(uses, Use(u))
	}
	if again, err := usesText(uses); err != nil || again != text {
		return nil, refuse("the permission's uses can't be read")
	}
	return uses, nil
}

// Grant signs a permission for device to use mac until ends.
func Grant(admin ssh.Signer, device, mac ssh.PublicKey, person string, uses []Use, now, ends time.Time) (*ssh.Certificate, error) {
	text, err := usesText(uses)
	if err != nil {
		return nil, err
	}
	for _, k := range []ssh.PublicKey{admin.PublicKey(), device, mac} {
		if err := plainKey(k); err != nil {
			return nil, err
		}
	}
	if !plainName(person) {
		return nil, refuse("a person's name must be short printable text")
	}
	from := now.Add(-Backdate)
	if !ends.After(now) || ends.Sub(from) > MaxLife {
		return nil, refuse("a permission ends within %d days", int(MaxLife.Hours()/24))
	}
	c := &ssh.Certificate{Key: device, CertType: ssh.UserCert, KeyId: person, ValidPrincipals: []string{MacName(mac)},
		ValidAfter: uint64(from.Unix()), ValidBefore: uint64(ends.Unix()),
		Permissions: ssh.Permissions{CriticalOptions: map[string]string{usesOption: text}}}
	return c, c.SignCert(rand.Reader, admin)
}

// SignMac signs a Mac's key as one of the company's. It has no end date: it stops counting when the admin who signed it
// leaves the list, or the Mac's key is removed.
func SignMac(admin ssh.Signer, mac ssh.PublicKey, now time.Time) (*ssh.Certificate, error) {
	for _, k := range []ssh.PublicKey{admin.PublicKey(), mac} {
		if err := plainKey(k); err != nil {
			return nil, err
		}
	}
	c := &ssh.Certificate{Key: mac, CertType: ssh.HostCert, KeyId: "mac", ValidPrincipals: []string{MacName(mac)},
		ValidAfter: uint64(now.Add(-Backdate).Unix()), ValidBefore: ssh.CertTimeInfinity}
	return c, c.SignCert(rand.Reader, admin)
}

// CheckPermission is the Mac's check of the key a device signs in with.
func (t *Trust) CheckPermission(key, mac ssh.PublicKey, now time.Time) (*Permission, error) {
	c, ok := key.(*ssh.Certificate)
	if !ok {
		return nil, refuse("this device has no permission for this Mac")
	}
	if c.CertType != ssh.UserCert {
		return nil, refuse("that certificate isn't a permission")
	}
	if err := t.checkSigned(c, MacName(mac), now); err != nil {
		return nil, err
	}
	if len(c.Extensions) != 0 {
		return nil, refuse("the permission has parts this Fleet doesn't know")
	}
	// Both are real dates by now: checkSigned refused one that hasn't started or has ended, and "never ends" is caught here.
	if c.ValidBefore-c.ValidAfter > uint64(MaxLife/time.Second) {
		return nil, refuse("the permission lasts too long")
	}
	if !plainName(c.KeyId) {
		return nil, refuse("the permission's name can't be read")
	}
	uses, err := parseUses(c.CriticalOptions[usesOption])
	if err != nil {
		return nil, err
	}
	return &Permission{Device: c.Key, Person: c.KeyId, Uses: uses, Ends: time.Unix(int64(c.ValidBefore), 0)}, nil
}

// CheckMac is the client's check that it reached the Mac named want (a MacName), and no other Mac of the company.
func (t *Trust) CheckMac(key ssh.PublicKey, want string, now time.Time) error {
	c, ok := key.(*ssh.Certificate)
	if !ok {
		return refuse("this Mac isn't signed by the company")
	}
	if c.CertType != ssh.HostCert {
		return refuse("that certificate isn't a Mac's")
	}
	if err := t.checkSigned(c, want, now); err != nil {
		return err
	}
	if MacName(c.Key) != want {
		return refuse("the certificate names a different Mac")
	}
	if len(c.CriticalOptions) != 0 || len(c.Extensions) != 0 {
		return refuse("the Mac's certificate has parts this Fleet doesn't know")
	}
	return nil
}

// checkSigned is what both kinds of certificate share: a current admin's signature, for exactly name, now, about a key
// nobody has removed.
func (t *Trust) checkSigned(c *ssh.Certificate, name string, now time.Time) error {
	if err := plainKey(c.Key); err != nil {
		return err
	}
	t.mu.RLock()
	admin, removed := t.isAdmin(c.SignatureKey), t.removed[ssh.FingerprintSHA256(c.Key)]
	t.mu.RUnlock()
	if !admin {
		return refuse("it isn't signed by one of the company's admins")
	}
	if removed {
		return refuse("that key's access was removed")
	}
	if len(c.ValidPrincipals) != 1 {
		return refuse("the certificate must name one Mac")
	}
	// The Mac, the dates, unknown critical options and the signature.
	check := ssh.CertChecker{SupportedCriticalOptions: []string{usesOption}, Clock: func() time.Time { return now }}
	if err := check.CheckCert(name, c); err != nil {
		return refuse("%s", strings.TrimPrefix(err.Error(), "ssh: "))
	}
	return nil
}
