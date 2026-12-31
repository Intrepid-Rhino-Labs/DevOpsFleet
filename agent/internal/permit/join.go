package permit

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Joining. An admin's device makes an invitation, and the admin takes it to the new Mac or device themselves, never
// through the service. The newcomer learns from it which company to trust, once a person there has compared the company's
// code. It answers with its key, tied to the invitation's secret, and the admin compares the key's code. Nothing goes back:
// what the newcomer may do, or who may use it, comes as permissions and on the owner's list like everything else.

// Joiner is what an invitation is for.
type Joiner string

const (
	JoinMac    Joiner = "mac"
	JoinDevice Joiner = "device" // a person's
	JoinAdmin  Joiner = "admin"  // an admin's key, which only the owner can add

	inviteLife = 30 * time.Minute
	secretSize = 16
	inviteSize = sha256.Size + secretSize + 3*8
)

var b64 = base64.RawURLEncoding

func isJoiner(j Joiner) bool { return j == JoinMac || j == JoinDevice || j == JoinAdmin }

// Invite is an open invitation, on the admin's device. It is kept in memory: it ends with the program or after half
// an hour, and is used up by its first approval.
type Invite struct {
	For     Joiner
	company string
	secret  []byte
	ends    time.Time
	least   [2]uint64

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

// tagged is a signed message and proof that its sender knows the invitation's secret.
type tagged struct {
	Signed []byte `json:"signed"`
	Tag    []byte `json:"tag"`
}

func tag(secret, signed []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(requestKind.label))
	m.Write(signed)
	return m.Sum(nil)
}

// Invite starts an invitation. Code is what the admin takes to the newcomer.
func (t *Trust) Invite(what Joiner, now time.Time) (*Invite, error) {
	var owner, list uint64
	err := t.decide(func() (err error) {
		owner, list = t.numbers()
		_, err = t.current(now)
		return err
	})
	if err != nil { // the newcomer would learn too little from it
		return nil, err
	}
	return invite(t.company, [2]uint64{owner, list}, what, now)
}

func invite(company string, least [2]uint64, what Joiner, now time.Time) (*Invite, error) {
	if !isJoiner(what) {
		return nil, refuse("an invitation is for a Mac, a device or an admin")
	}
	i := &Invite{For: what, company: company, secret: make([]byte, secretSize), ends: now.Add(inviteLife), least: least}
	rand.Read(i.secret)
	return i, nil
}

// Code is the invitation as text. Whoever sees it before it is used could answer it, so it is shown only to be moved. It
// says how new the owner's list is, so that a relay can't show a newcomer an old one.
func (i *Invite) Code() string {
	b, _ := hex.DecodeString(i.company)
	b = append(b, i.secret...)
	for _, n := range []uint64{uint64(i.ends.Unix()), i.least[0], i.least[1]} {
		b = binary.BigEndian.AppendUint64(b, n)
	}
	return "fleet-" + string(i.For) + "-" + b64.EncodeToString(b)
}

// Join is the newcomer's side of one invitation.
type Join struct {
	For     Joiner
	company string
	secret  []byte
	ends    time.Time
	least   [2]uint64
	key     ssh.Signer
	name    string
}

// Answer reads an invitation's code on the Mac or device whose key is given. name is what the admin will see.
func Answer(text string, key ssh.Signer, name string, now time.Time) (*Join, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(text), "fleet-")
	what, body, ok2 := strings.Cut(rest, "-")
	raw, err := b64.Strict().DecodeString(body)
	if !ok || !ok2 || err != nil || len(raw) != inviteSize || !isJoiner(Joiner(what)) {
		return nil, refuse("that isn't an invitation")
	}
	n := raw[sha256.Size+secretSize:]
	ends := binary.BigEndian.Uint64(n)
	if uint64(now.Unix()) >= ends || ends-uint64(now.Unix()) > uint64((inviteLife+Backdate)/time.Second) {
		return nil, refuse("this invitation has ended")
	}
	if err := plainKey(key.PublicKey()); err != nil {
		return nil, err
	}
	if !plainName(name) {
		return nil, refuse("a name must be short printable text")
	}
	return &Join{Joiner(what), hex.EncodeToString(raw[:sha256.Size]), raw[sha256.Size : sha256.Size+secretSize], time.Unix(int64(ends), 0),
		[2]uint64{binary.BigEndian.Uint64(n[8:]), binary.BigEndian.Uint64(n[16:])}, key, name}, nil
}

// Company is the code of the company that sent the invitation, to compare with the one the owner gave out. The admin who
// brings the invitation isn't enough: they could have made a company of their own.
func (j *Join) Company() string { return CompanyCode(j.company) }

// Accept starts trusting the company, once the person here has compared its code and passes the one they had. What it
// gives back lets nobody in until the owner's list comes.
func (j *Join) Accept(compared string, now time.Time) (*Trust, error) {
	if !now.Before(j.ends) {
		j.ends = time.Time{} // for good, even if the clock is set back
		return nil, refuse("this invitation has ended")
	}
	if compared != j.Company() {
		return nil, refuse("the codes are different: this isn't the company you mean")
	}
	return newTrust(j.company, j.least), nil
}

// Request is the newcomer's message to the admin. Its signature shows that it holds the key.
func (j *Join) Request() ([]byte, error) {
	raw, err := requestKind.seal(joinRequest{j.For, j.company, keyText(j.key.PublicKey()), j.name}, j.key)
	if err != nil {
		return nil, err
	}
	return marshal(tagged{raw, tag(j.secret, raw)}), nil
}

// Compare is a key's code, for people to see on both screens.
func Compare(k ssh.PublicKey) string { return code("fleet compare v1\n", k.Marshal()) }

// Compare is the newcomer's code, to show while it waits.
func (j *Join) Compare() string { return Compare(j.key.PublicKey()) }

// Newcomer is who answered an invitation, for the admin to look at. Name is only what it calls itself.
type Newcomer struct {
	For     Joiner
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
	var t tagged
	if len(raw) > 2*requestKind.max || exact(raw, &t) != nil {
		return nil, refuse("it can't be read")
	}
	if !hmac.Equal(t.Tag, tag(i.secret, t.Signed)) {
		return nil, refuse("it doesn't come from this invitation")
	}
	var r joinRequest
	_, by, err := requestKind.open(t.Signed, &r)
	if err != nil {
		return nil, err
	}
	if r.Company != i.company || r.For != i.For {
		return nil, refuse("it answers a different invitation")
	}
	if keyText(by) != r.Key {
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
	return &Newcomer{i.For, by, r.Name, Compare(by)}, nil
}

func (i *Invite) open(now time.Time) error {
	if i.contested {
		return refuse("two different answers came to this invitation, so someone else has seen it: make a new one")
	}
	if i.used {
		return refuse("this invitation was used")
	}
	if !now.Before(i.ends) {
		i.ends = time.Time{} // for good, even if the clock is set back
		return refuse("this invitation has ended")
	}
	return nil
}

// Approve uses the invitation up and says whose key it was, once the admin has compared the codes and passes the one they
// saw at the newcomer. Only then is there anything to sign for that key.
func (i *Invite) Approve(compared string, now time.Time) (*Newcomer, error) {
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
	i.used = true
	return &Newcomer{i.For, k, i.request.Name, compared}, nil
}
