package permit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"time"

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
	usesOption    = "uses@fleet"
	companyOption = "company@fleet"
)

// Permission is what a checked certificate allows.
type Permission struct {
	Device ssh.PublicKey
	Person string // what its signer called its holder, for logs: nothing is decided by it
	Uses   []Use
	Ends   time.Time
	Kept   bool // the owner keeps this device: no admin can remove it, and it has room set aside for it

	by, id string // to remember that it ended
}

// May says whether the permission allows use.
func (p *Permission) May(use Use) bool { return p != nil && slices.Contains(p.Uses, use) }

// MacName is how certificates name a Mac: by its key, so no one else can take its name.
func MacName(mac ssh.PublicKey) string { return "mac:" + fingerprint(mac) }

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

// Grant signs a permission for device to use mac until ends. by is the owner or an admin of company.
func Grant(by ssh.Signer, company string, device, mac ssh.PublicKey, person string, uses []Use, now, ends time.Time) (*ssh.Certificate, error) {
	text, err := usesText(uses)
	if err != nil {
		return nil, err
	}
	for _, k := range []ssh.PublicKey{by.PublicKey(), device, mac} {
		if err := plainKey(k); err != nil {
			return nil, err
		}
	}
	if same(device, by.PublicKey()) || same(device, mac) {
		return nil, refuse("each key has one job")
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
		Permissions: ssh.Permissions{CriticalOptions: map[string]string{usesOption: text, companyOption: company}}}
	return c, c.SignCert(rand.Reader, by)
}

// permission is every rule for a permission. A Mac asks it about a device that signs in, and a device about its own
// permission before it connects. t.mu is held.
func (t *Trust) permission(key, mac ssh.PublicKey, clock time.Time) (*Permission, *ssh.Certificate, error) {
	now, err := t.current(clock)
	if err != nil {
		return nil, nil, err
	}
	l := t.list
	c, ok := key.(*ssh.Certificate)
	if !ok {
		return nil, nil, refuse("this device has no permission for this Mac")
	}
	if c.CertType != ssh.UserCert {
		return nil, nil, refuse("that certificate isn't a permission")
	}
	if err := plainKey(c.Key); err != nil {
		return nil, nil, err
	}
	if l.removed[fingerprint(mac)] {
		return nil, nil, refuse("this Mac was removed")
	}
	signer, device := keyText(c.SignatureKey), keyText(c.Key)
	if signer != l.owner.Owner && !has(l.Admins, signer) {
		return nil, nil, refuse("it isn't signed by the owner or an admin")
	}
	if l.removed[fingerprint(c.Key)] {
		return nil, nil, refuse("that key was removed")
	}
	if device == l.owner.Owner || has(l.Admins, device) || has(l.Macs, device) || same(c.Key, mac) || CompanyOf(c.Key) == t.company {
		return nil, nil, refuse("each key has one job, and that one's isn't to open a session")
	}
	kept := l.kept[fingerprint(c.Key)]
	if !kept && t.removedByAdmin(fingerprint(c.Key)) {
		return nil, nil, refuse("an admin removed that device")
	}
	if c.CriticalOptions[companyOption] != t.company {
		return nil, nil, refuse("the permission is for another company")
	}
	if len(c.ValidPrincipals) != 1 {
		return nil, nil, refuse("the permission must name one Mac")
	}
	if len(c.Extensions) != 0 {
		return nil, nil, refuse("the permission has parts this Fleet doesn't know")
	}
	if c.ValidBefore <= c.ValidAfter || c.ValidBefore-c.ValidAfter > uint64(MaxLife/time.Second) {
		return nil, nil, refuse("the permission lasts too long")
	}
	if !plainName(c.KeyId) {
		return nil, nil, refuse("the permission's name can't be read")
	}
	uses, err := parseUses(c.CriticalOptions[usesOption])
	if err != nil {
		return nil, nil, err
	}
	// The Mac, unknown critical options and the signature. The dates come after it, since an end that has passed is
	// remembered, and that mustn't be for something nobody signed.
	check := ssh.CertChecker{SupportedCriticalOptions: []string{usesOption, companyOption}, Clock: func() time.Time { return time.Unix(int64(c.ValidAfter), 0) }}
	if err := check.CheckCert(MacName(mac), c); err != nil {
		return nil, nil, refuse("%s", strings.TrimPrefix(err.Error(), "ssh: "))
	}
	ends, id := time.Unix(int64(c.ValidBefore), 0), certID(c)
	if now.Before(time.Unix(int64(c.ValidAfter), 0)) {
		return nil, nil, refuse("the permission hasn't started")
	}
	if _, over := t.ended[signer][id]; over || !now.Before(ends) {
		t.permissionOver(signer, id, ends.Unix())
		return nil, nil, refuse("the permission has ended")
	}
	return &Permission{Device: c.Key, Person: c.KeyId, Uses: uses, Ends: ends, Kept: kept, by: signer, id: id}, c, nil
}

// certID names a permission by all that was signed. The signature isn't part of it, since it can be written in more ways
// than one.
func certID(c *ssh.Certificate) string {
	bare := *c
	bare.Signature = nil
	h := sha256.Sum256(bare.Marshal())
	return base64.RawStdEncoding.EncodeToString(h[:])
}

// onMac is permission as a Mac asks it, with the Mac's own rule about whose permissions it takes. t.mu is held.
func (t *Trust) onMac(key, mac ssh.PublicKey, clock time.Time) (*Permission, error) {
	p, c, err := t.permission(key, mac, clock)
	if err != nil {
		return nil, err
	}
	if by := keyText(c.SignatureKey); t.guarded && by != t.list.owner.Owner && by != t.guard {
		return nil, refuse("this Mac holds a key that signs for the company, so only the owner lets people in")
	}
	return p, nil
}

// onDevice is permission as a person's device asks it about its own. t.mu is held.
func (t *Trust) onDevice(p *ssh.Certificate, device, mac ssh.PublicKey, clock time.Time) (*Permission, error) {
	if p == nil || !same(p.Key, device) {
		return nil, refuse("that permission is for another device")
	}
	out, _, err := t.permission(p, mac, clock)
	return out, err
}

// CheckPermission is the Mac's check of the key a device signs in with. It lets nothing start: see Admit.
func (t *Trust) CheckPermission(key, mac ssh.PublicKey, now time.Time) (*Permission, error) {
	var p *Permission
	err := t.decide(func() (err error) { p, err = t.onMac(key, mac, now); return err })
	return p, err
}

// Choice is the Mac that a person means to reach.
type Choice struct {
	Key       ssh.PublicKey
	Name      string
	Confirmed bool // it's on the owner's list, under this name
}

// Macs are those on the owner's list, for a person to choose from.
func (t *Trust) Macs() (out []Choice) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.list != nil {
		for _, m := range t.list.Macs {
			out = append(out, Choice{m.Public(), m.Name, true})
		}
	}
	return out
}

// Choose finds a Mac by its name on the owner's list, never by what the relay calls it.
func (t *Trust) Choose(name string) (Choice, error) {
	var found []Choice
	for _, m := range t.Macs() {
		if m.Name == name {
			found = append(found, m)
		}
	}
	if len(found) != 1 {
		return Choice{}, refuse("there are %d Macs named %s on the owner's list", len(found), name)
	}
	return found[0], nil
}

// ChooseNew is for a Mac that isn't on the owner's list yet. compared is the code that the person read at the Mac itself.
func ChooseNew(mac ssh.PublicKey, name, compared string) (Choice, error) {
	if err := plainKey(mac); err != nil {
		return Choice{}, err
	}
	if compared != Compare(mac) {
		return Choice{}, refuse("the codes are different: this isn't the Mac you mean")
	}
	return Choice{Key: mac, Name: name}, nil
}
