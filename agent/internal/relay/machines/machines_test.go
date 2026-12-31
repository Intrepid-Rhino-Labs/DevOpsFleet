package machines

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// keyFor is a well-formed, distinct ed25519 key line for n.
func keyFor(n int) string {
	s := fmt.Sprintf("%043d", n)
	b := []byte(s)
	for i := range b { // digits and letters only, as base64 allows
		b[i] = "ABCDEFGHIJ"[b[i]-'0']
	}
	return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + string(b)
}

type fixture struct {
	t     *testing.T
	r     *Registry
	now   time.Time
	codes map[string]string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC), codes: map[string]string{}}
	f.r = &Registry{Dir: store.Dir(t.TempDir()), Now: func() time.Time { return f.now }}
	// The fleet already has one Mac, at index 0.
	at := int64(1)
	if err := f.r.save([]*Machine{{ID: "mbp", Label: "First Mac", Index: 0, Pubkey: keyFor(999),
		Status: "active", EnrolledAt: &at, AgentKey: NewKey()}}); err != nil {
		t.Fatal(err)
	}
	if err := f.r.saveOwners(&Owners{Macs: map[string]*owned{"mbp": {Pubkey: keyFor(999), Owner: "p-owner"}}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) join(n int, ip string, over func(*JoinRequest)) (*Started, error) {
	req := JoinRequest{Hostname: "Ada’s Mac Studio", Model: "Mac14,13", Arch: "arm64", OS: "macOS 26.1",
		MacUser: "ada", Pubkey: keyFor(n)}
	if over != nil {
		over(&req)
	}
	s, err := f.r.Join(req, ip)
	if err == nil {
		f.codes[s.Request] = s.PairingCode
	}
	return s, err
}

func (f *fixture) approve(request string, a Approval) (*Approved, error) {
	if a.Code == "" {
		a.Code = f.codes[request]
	}
	return f.r.Approve(request, a, By{"p-owner", "owner"})
}

func code(err error) int {
	if err == nil {
		return 0
	}
	if e, ok := AsError(err); ok {
		return e.Code
	}
	return -1
}

func TestJoinPollApprove(t *testing.T) {
	f := newFixture(t)
	s, err := f.join(1, "198.51.100.7", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[ACDEFGHJKLMNPQRTUVWXY34679]{3}-[ACDEFGHJKLMNPQRTUVWXY34679]{3}$`).MatchString(s.PairingCode) {
		t.Fatalf("pairing code %q", s.PairingCode)
	}
	if !RequestID.MatchString(s.Request) || len(s.Token) != 43 {
		t.Fatalf("request %q token %q", s.Request, s.Token)
	}
	if st, _, err := f.r.Poll(s.Request, s.Token); st != "pending" || err != nil {
		t.Fatalf("poll = %q, %v", st, err)
	}
	for _, tok := range []string{"wrong", ""} {
		if _, _, err := f.r.Poll(s.Request, tok); code(err) != 404 {
			t.Fatalf("poll with %q: %v", tok, err)
		}
	}
	pending, _ := f.r.Pending()
	if len(pending) != 1 || pending[0].SuggestedID != "ada-s-mac-studio" ||
		pending[0].IP != "198.51.100.7" || pending[0].Fingerprint[:7] != "SHA256:" {
		t.Fatalf("pending = %+v", pending)
	}
	if shown, _ := json.Marshal(pending); strings.Contains(string(shown), s.PairingCode) {
		t.Fatal("the pairing code is given away: whoever reads it could own this Mac")
	}
	a, err := f.approve(s.Request, Approval{ID: "studio", Label: "Studio"})
	if err != nil || a.Machine.Index != 1 || a.Replaced {
		t.Fatalf("approve = %+v, %v", a, err)
	}
	st, m, err := f.r.Poll(s.Request, s.Token)
	if st != "approved" || err != nil || m.ID != "studio" || m.Label != "Studio" || m.ModeOf() != ModeNative {
		t.Fatalf("poll after approval = %q %+v %v", st, m, err)
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(m.AgentKey) || m.Pubkey != keyFor(1) ||
		m.ApprovedBy != "owner" || m.Detail != "Mac14,13 · arm64" {
		t.Fatalf("machine = %+v", m)
	}
	if got := ModePorts(m.ModeOf(), m.Index); fmt.Sprint(got) != fmt.Sprint(map[string]int{"ssh": 2223, "web": 7682, "vnc": 5902}) {
		t.Fatalf("ports = %v", got)
	}
	if pending, _ := f.r.Pending(); len(pending) != 0 {
		t.Fatalf("still pending: %+v", pending)
	}
	if info, _ := os.Stat(f.r.machinesPath()); info.Mode().Perm() != 0o600 {
		t.Fatalf("machines.json mode %v", info.Mode())
	}
}

func TestBadJoins(t *testing.T) {
	f := newFixture(t)
	for i, over := range []func(*JoinRequest){
		func(r *JoinRequest) { r.Pubkey = "ssh-rsa AAAA" },
		func(r *JoinRequest) { r.Pubkey = keyFor(1) + " comment" },
		func(r *JoinRequest) { r.Arch = "ppc" },
		func(r *JoinRequest) { r.MacUser = "Root;rm" },
		func(r *JoinRequest) { r.Hostname = "a\nb" },
		func(r *JoinRequest) { r.Hostname = string(make([]byte, 65)) },
		func(r *JoinRequest) { r.Mode = "vm" },
	} {
		if _, err := f.join(1, fmt.Sprintf("203.0.113.%d", i), over); code(err) != 400 {
			t.Errorf("case %d: %v", i, err)
		}
	}
	if _, err := f.join(999, "203.0.113.50", nil); code(err) != 409 { // the first Mac's key
		t.Fatalf("an enrolled key: %v", err)
	}
	if _, err := f.join(2, "203.0.113.51", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.join(2, "203.0.113.52", nil); code(err) != 409 {
		t.Fatalf("already waiting: %v", err)
	}
}

func TestLimits(t *testing.T) {
	f := newFixture(t)
	for n := range 5 {
		if _, err := f.join(n+1, fmt.Sprintf("203.0.113.%d", n), nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.join(9, "203.0.113.99", nil); code(err) != 429 {
		t.Fatalf("a sixth waiting: %v", err)
	}
	f.r.hits = nil
	os.Remove(f.r.enrollmentsPath())
	for range 10 {
		f.join(20, "192.0.2.1", nil) // repeats of one key: one join, then refusals, all counted
	}
	if _, err := f.join(21, "192.0.2.1", nil); code(err) != 429 {
		t.Fatalf("an eleventh call in the hour: %v", err)
	}
}

func TestPendingPerNetwork(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct {
		n    int
		ip   string
		want int
	}{{1, "2001:db8:1:2::10", 0}, {2, "2001:db8:1:2:ffff::1", 0}, {3, "2001:db8:1:2::99", 429}, {4, "2001:db8:1:3::1", 0}} {
		if _, err := f.join(c.n, c.ip, nil); code(err) != c.want {
			t.Fatalf("%s: %v", c.ip, err)
		}
	}
	if got := NetBucket("::ffff:198.51.100.7"); got != "198.51.100.7" {
		t.Fatalf("mapped address bucket = %q", got)
	}
}

func TestIDsReplaceAndReject(t *testing.T) {
	f := newFixture(t)
	s, _ := f.join(1, "198.51.100.7", nil)
	for _, id := range []string{"api", "Bad Id", "machines", "enrollments", "vault", "layouts", "passkey", "auth"} {
		if _, err := f.approve(s.Request, Approval{ID: id}); code(err) != 400 {
			t.Fatalf("id %q: %v", id, err)
		}
	}
	if _, err := f.approve(s.Request, Approval{ID: "mbp"}); code(err) != 409 {
		t.Fatalf("taken id: %v", err)
	}
	old, _ := f.r.Get("mbp")
	a, err := f.approve(s.Request, Approval{ID: "mbp", Replace: true})
	if err != nil || a.Machine.Index != 0 || !a.Replaced {
		t.Fatalf("replace = %+v, %v", a, err)
	}
	all, _ := f.r.All()
	if len(all) != 1 || all[0].Pubkey != keyFor(1) || all[0].AgentKey == old.AgentKey {
		t.Fatalf("after replace: %+v; the replaced Mac's agent key must stop working", all)
	}
	s2, _ := f.join(2, "198.51.100.8", nil)
	if err := f.r.Reject(s2.Request, "owner"); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := f.r.Poll(s2.Request, s2.Token); st != "rejected" {
		t.Fatalf("rejected poll = %q", st)
	}
	if _, err := f.approve(s2.Request, Approval{ID: "y"}); code(err) != 404 {
		t.Fatalf("approving a rejected request: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	f := newFixture(t)
	s, _ := f.join(1, "198.51.100.7", nil)
	if _, err := f.approve(s.Request, Approval{ID: "studio"}); err != nil {
		t.Fatal(err)
	}
	if err := f.r.Revoke("studio", "owner"); err != nil {
		t.Fatal(err)
	}
	if m, _ := f.r.Get("studio"); m != nil {
		t.Fatal("revoked machine still active")
	}
	if st, _, _ := f.r.Poll(s.Request, s.Token); st != "rejected" {
		t.Fatalf("a revoked machine's request still hands out config: %q", st)
	}
	if err := f.r.Revoke("studio", "owner"); code(err) != 404 {
		t.Fatalf("revoking twice: %v", err)
	}
	s3, _ := f.join(3, "198.51.100.9", nil)
	if a, err := f.approve(s3.Request, Approval{ID: "next"}); err != nil || a.Machine.Index != 1 {
		t.Fatalf("the freed index is used again: %+v %v", a, err)
	}
}

func TestExpiry(t *testing.T) {
	f := newFixture(t)
	s, _ := f.join(1, "198.51.100.7", nil)
	f.now = f.now.Add(PendingTTL + time.Second)
	if _, _, err := f.r.Poll(s.Request, s.Token); code(err) != 404 {
		t.Fatalf("expired request: %v", err)
	}
}

func TestApproveNeedsTheCodeFromTheMac(t *testing.T) {
	f := newFixture(t)
	s, _ := f.join(1, "198.51.100.7", nil)
	if _, err := f.r.Approve(s.Request, Approval{ID: "studio", Code: "AAA-AAA"}, By{"p-owner", "owner"}); code(err) != 403 {
		t.Fatalf("wrong code: %v", err)
	}
	f.codes[s.Request] = "" // what an empty field sends
	if _, err := f.r.Approve(s.Request, Approval{ID: "studio"}, By{"p-owner", "owner"}); code(err) != 403 {
		t.Fatalf("empty code: %v", err)
	}
	typed := ""
	for _, c := range s.PairingCode { // case and separators don't matter
		if c == '-' {
			typed += " "
		} else {
			typed += string(c | 0x20)
		}
	}
	if _, err := f.r.Approve(s.Request, Approval{ID: "studio", Code: typed}, By{"p-owner", "owner"}); err != nil {
		t.Fatalf("typed %q: %v", typed, err)
	}
}

func TestLookalikeTextIsRefused(t *testing.T) {
	f := newFixture(t)
	for i, host := range []string{"Mac\u202eoiduts", "Ada\u200b’s Mac", "Mac\u0085", " padded ", "Mac\ue000"} {
		if _, err := f.join(i+1, fmt.Sprintf("203.0.113.%d", i), func(r *JoinRequest) { r.Hostname = host }); code(err) != 400 {
			t.Errorf("%q: %v", host, err)
		}
	}
	if _, err := f.join(9, "203.0.113.9", func(r *JoinRequest) { r.Hostname = "Ada’s Mac Studio — 2" }); err != nil {
		t.Fatal(err)
	}
}

func TestContainerModesNeedAnAgentsServer(t *testing.T) {
	f := newFixture(t)
	set := false
	f.r.AgentsKeySet = func() bool { return set }
	if got := f.r.ModesOffered(); len(got) != 2 || got[1] != ModeTerminals {
		t.Fatalf("modes = %v", got)
	}
	if _, err := f.join(1, "203.0.113.1", func(r *JoinRequest) { r.Mode = ModeContainer }); code(err) != 400 {
		t.Fatalf("container without an agents server: %v", err)
	}
	set = true
	s, err := f.join(2, "203.0.113.2", func(r *JoinRequest) { r.Mode = ModeContainer })
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.approve(s.Request, Approval{ID: "lender"})
	if err != nil || a.Machine.ModeOf() != ModeContainer || RelayUser(a.Machine.ModeOf()) != "boxhost" {
		t.Fatalf("approve = %+v, %v", a, err)
	}
	if got := ModePorts(ModeContainer, 1); fmt.Sprint(got) != fmt.Sprint(map[string]int{"web": 7682, "vmssh": 3223}) {
		t.Fatalf("container ports = %v", got)
	}
}

func TestEntriesWithoutAnAgentKeyGetOneSaved(t *testing.T) {
	f := newFixture(t)
	all, _ := f.r.All()
	all[0].AgentKey = ""
	f.r.save(all)
	first, _ := f.r.Active()
	again, _ := f.r.Active()
	if first[0].AgentKey == "" || first[0].AgentKey != again[0].AgentKey {
		t.Fatalf("keys %q then %q: given once and saved", first[0].AgentKey, again[0].AgentKey)
	}
}

// The Python relay's files load as they are: a seeded entry with a null enrolled_at, fractional timestamps.
func TestReadsThePythonRelaysFiles(t *testing.T) {
	f := newFixture(t)
	os.WriteFile(f.r.machinesPath(), []byte(`[{"id": "mbp", "label": "JB", "detail": "", "index": 0,
 "pubkey": "`+keyFor(5)+`", "mac_user": "j", "status": "active", "enrolled_at": null, "agent_key": "k"}]`), 0o600)
	created := float64(f.now.Unix()) - 10.25
	os.WriteFile(f.r.enrollmentsPath(), []byte(fmt.Sprintf(`[{"hostname": "h", "model": "m", "arch": "arm64",
 "os": "o", "mac_user": "u", "pubkey": "%s", "mode": "native", "request": "AAAAAAAAAAAAAAAAAAAAAA",
 "token": "%s", "pairing_code": "ACD-EFG", "ip": "192.0.2.1", "created": %f, "status": "pending"}]`,
		keyFor(6), TokenHash("t"), created)), 0o600)
	m, err := f.r.Get("mbp")
	if err != nil || m == nil || m.AgentKey != "k" || m.EnrolledAt != nil {
		t.Fatalf("machine = %+v, %v", m, err)
	}
	if st, _, err := f.r.Poll("AAAAAAAAAAAAAAAAAAAAAA", "t"); st != "pending" || err != nil {
		t.Fatalf("poll = %q, %v", st, err)
	}
	if p, _ := f.r.Pending(); len(p) != 1 || p[0].Age != 10 {
		t.Fatalf("pending = %+v", p)
	}
}
