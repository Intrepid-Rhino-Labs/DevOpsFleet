package permit

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Joining. An admin's device makes an invitation, and the admin takes it to the new Mac or device themselves, never
// through the service. It holds the company's id and a secret. The newcomer answers with its key, the admin's device
// approves, and both messages can go through a relay that would like to swap a key: each is tied to the secret.

// Joiner is what an invitation is for.
type Joiner string

const (
	JoinMac    Joiner = "mac"
	JoinDevice Joiner = "device" // a person's, which may become an admin's later

	inviteLife   = 30 * time.Minute
	secretSize   = 16
	requestKind  = "fleet join request v1\n"
	approvalKind = "fleet join approval v1\n"
)

var b64 = base64.RawURLEncoding

// Invite is an open invitation, on the admin's device. It is kept in memory: it ends with the program or after half
// an hour, and is used up by its first approval.
type Invite struct {
	For     Joiner
	company string
	secret  []byte
	ends    time.Time

	mu        sync.Mutex
	request   *joinRequest
	contested bool
	used      bool
}

type joinRequest struct {
	For     Joiner `json:"for"`
	Company string `json:"company"`
	Key     string `json:"key"`
	Name    string `json:"name"`
}

// joinApproval says which list is in use and what was removed, so that a relay can't show a newcomer an old list.
type joinApproval struct {
	For     Joiner   `json:"for"`
	Company string   `json:"company"`
	Key     string   `json:"key"`
	List    string   `json:"list"`
	Removed []string `json:"removed"`
	Cert    []byte   `json:"cert"` // a Mac's, else empty
}

// tagged is a signed message and proof that its sender knows the invitation's secret.
type tagged struct {
	Signed []byte `json:"signed"`
	Tag    []byte `json:"tag"`
}

func tag(kind string, secret, signed []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(kind))
	m.Write(signed)
	return m.Sum(nil)
}

func sealTagged(kind string, secret []byte, v any, by ssh.Signer) ([]byte, error) {
	raw, err := seal(kind, v, []ssh.Signer{by})
	if err != nil {
		return nil, err
	}
	return json.Marshal(tagged{raw, tag(kind, secret, raw)})
}

// openTagged checks the tag before it reads anything else.
func openTagged(kind string, secret, raw []byte, v any) (by []string, err error) {
	if len(raw) > 2*maxSigned {
		return nil, refuse("it's too long")
	}
	var t tagged
	if err := strict(raw, &t); err != nil {
		return nil, refuse("it can't be read")
	}
	if !hmac.Equal(t.Tag, tag(kind, secret, t.Signed)) {
		return nil, refuse("it doesn't come from this invitation")
	}
	_, by, err = open(kind, t.Signed, v)
	return by, err
}

// Invite starts an invitation. Code is what the admin takes to the newcomer.
func (t *Trust) Invite(what Joiner, now time.Time) (*Invite, error) {
	if what != JoinMac && what != JoinDevice {
		return nil, refuse("an invitation is for a Mac or a device")
	}
	i := &Invite{For: what, company: t.company, secret: make([]byte, secretSize), ends: now.Add(inviteLife)}
	rand.Read(i.secret)
	return i, nil
}

// Code is the invitation as text. Whoever sees it before it is used could answer it, so it is shown only to be moved.
func (i *Invite) Code() string {
	id, _ := hex.DecodeString(i.company)
	return "fleet-" + string(i.For) + "-" + b64.EncodeToString(append(id, i.secret...))
}

// Join is the newcomer's side of one invitation.
type Join struct {
	For     Joiner
	company string
	secret  []byte
	key     ssh.Signer
	name    string
}

// Answer reads an invitation's code on the Mac or device whose key is given. name is what the admin will see.
func Answer(code string, key ssh.Signer, name string) (*Join, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(code), "fleet-")
	what, body, ok2 := strings.Cut(rest, "-")
	raw, err := b64.Strict().DecodeString(body)
	if !ok || !ok2 || err != nil || len(raw) != sha256.Size+secretSize || (Joiner(what) != JoinMac && Joiner(what) != JoinDevice) {
		return nil, refuse("that isn't an invitation")
	}
	if err := plainKey(key.PublicKey()); err != nil {
		return nil, err
	}
	if !plainName(name) {
		return nil, refuse("a name must be short printable text")
	}
	return &Join{Joiner(what), hex.EncodeToString(raw[:sha256.Size]), raw[sha256.Size:], key, name}, nil
}

// Request is the newcomer's message to the admin. Its signature shows that it holds the key.
func (j *Join) Request() ([]byte, error) {
	return sealTagged(requestKind, j.secret, joinRequest{j.For, j.company, keyText(j.key.PublicKey()), j.name}, j.key)
}

// Compare is a code for the person to see on both screens. It comes from the key alone and is long enough that nobody
// can make another key with the same one.
func Compare(k ssh.PublicKey) string {
	h := sha256.Sum256(append([]byte("fleet compare v1\n"), k.Marshal()...))
	s := base32.StdEncoding.EncodeToString(h[:10])
	return s[:4] + " " + s[4:8] + " " + s[8:12] + " " + s[12:]
}

// Compare is the newcomer's code, to show while it waits.
func (j *Join) Compare() string { return Compare(j.key.PublicKey()) }

// Newcomer is who answered an invitation, for the admin to look at. Name is only what it calls itself.
type Newcomer struct {
	Key     ssh.PublicKey
	Name    string
	Compare string
}

// Receive takes an answer. A second one with another key means that someone else has seen the invitation, and nothing
// can tell which is the right one, so the invitation is over.
func (i *Invite) Receive(raw []byte, now time.Time) (*Newcomer, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.open(now); err != nil {
		return nil, err
	}
	var r joinRequest
	by, err := openTagged(requestKind, i.secret, raw, &r)
	if err != nil {
		return nil, err
	}
	if r.Company != i.company || r.For != i.For {
		return nil, refuse("it answers a different invitation")
	}
	k, err := parseKey(r.Key)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(by, []string{r.Key}) {
		return nil, refuse("it isn't signed by the key it brings")
	}
	if !plainName(r.Name) {
		return nil, refuse("its name can't be read")
	}
	if i.request != nil && *i.request != r {
		i.contested = true
		return nil, i.open(now)
	}
	i.request = &r
	return &Newcomer{k, r.Name, Compare(k)}, nil
}

func (i *Invite) open(now time.Time) error {
	if i.contested {
		return refuse("two different answers came to this invitation, so someone else has seen it: make a new one")
	}
	if i.used {
		return refuse("this invitation was used")
	}
	if !now.Before(i.ends) {
		return refuse("this invitation has ended")
	}
	return nil
}

// Approve lets the newcomer in, once the admin has compared the codes and passes the one they saw. It uses the
// invitation up.
func (i *Invite) Approve(t *Trust, admin ssh.Signer, compared string, now time.Time) ([]byte, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.open(now); err != nil {
		return nil, err
	}
	if i.request == nil {
		return nil, refuse("nobody has answered this invitation")
	}
	k, err := parseKey(i.request.Key)
	if err != nil { // backstop: Receive has read it
		return nil, err
	}
	if compared != Compare(k) {
		return nil, refuse("the codes are different: this isn't the one you mean to add")
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.company != i.company {
		return nil, refuse("that invitation is another company's")
	}
	if !t.isAdmin(admin.PublicKey()) {
		return nil, refuse("only one of the admins can approve")
	}
	if t.removed[ssh.FingerprintSHA256(k)] {
		return nil, refuse("that key's access was removed: it needs a new one")
	}
	a := joinApproval{For: i.For, Company: i.company, Key: i.request.Key, List: t.hash, Removed: []string{}, Cert: []byte{}}
	for r := range t.removed {
		a.Removed = append(a.Removed, r)
	}
	slices.Sort(a.Removed)
	if i.For == JoinMac {
		c, err := SignMac(admin, k, now)
		if err != nil {
			return nil, err
		}
		a.Cert = c.Marshal()
	}
	raw, err := sealTagged(approvalKind, i.secret, a, admin)
	if err != nil {
		return nil, err
	}
	i.used = true
	return raw, nil
}

// Finish checks an approval and starts trusting the company. lists are its admin lists, first to newest, from anyone
// at all: they have to lead to the very list the admin has in use. A Mac also gets its certificate.
func (j *Join) Finish(approval []byte, lists [][]byte, now time.Time) (*Trust, *ssh.Certificate, error) {
	var a joinApproval
	by, err := openTagged(approvalKind, j.secret, approval, &a)
	if err != nil {
		return nil, nil, err
	}
	if a.For != j.For || a.Company != j.company || a.Key != keyText(j.key.PublicKey()) {
		return nil, nil, refuse("that approval is for someone else")
	}
	if len(lists) == 0 {
		return nil, nil, refuse("the company's admin lists are missing")
	}
	t, err := Found(lists[0], j.company)
	if err != nil {
		return nil, nil, err
	}
	for _, l := range lists[1:] {
		if err := t.Advance(l); err != nil {
			return nil, nil, err
		}
	}
	if t.hash != a.List {
		return nil, nil, refuse("those aren't the admin lists in use now")
	}
	if len(by) != 1 || !slices.Contains(t.list.Admins, by[0]) {
		return nil, nil, refuse("the approval isn't signed by one of the company's admins")
	}
	if len(a.Removed) > maxRemoved {
		return nil, nil, refuse("too many keys were removed")
	}
	for _, r := range a.Removed {
		t.removed[r] = true
	}
	if j.For != JoinMac {
		return t, nil, nil
	}
	k, err := ssh.ParsePublicKey(a.Cert)
	if err != nil {
		return nil, nil, refuse("the Mac's certificate can't be read")
	}
	if err := t.CheckMac(k, MacName(j.key.PublicKey()), now); err != nil {
		return nil, nil, err
	}
	return t, k.(*ssh.Certificate), nil
}
