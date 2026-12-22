package adminaccess

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

var t0 = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func at(d time.Duration) *time.Time { t := t0.Add(d); return &t }

func TestParseIP(t *testing.T) {
	for _, ok := range []string{"153.66.141.208", " 146.168.192.171 ", "2001:db8::1", "::ffff:1.2.3.4"} {
		if _, err := ParseIP(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	if a, _ := ParseIP("::ffff:1.2.3.4"); a.String() != "1.2.3.4" {
		t.Errorf("mapped address = %s", a)
	}
	for _, bad := range []string{"", "fleet.example.com", "1.2.3.0/24", "0.0.0.0/0", "0.0.0.0", "::", "127.0.0.1", "::1",
		"224.0.0.1", "169.254.1.1", "fe80::1", "fe80::1%en0", "255.255.255.255", "1.2.3.4; drop", "1.2.3.4 timeout 1s"} {
		if _, err := ParseIP(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestLiveKeepsTheLongerOfTwo(t *testing.T) {
	got := Live([]Entry{
		{IP: "1.1.1.1"},                         // always
		{IP: "1.1.1.1", Expires: at(time.Hour)}, // a later timed one doesn't cut it short
		{IP: "2.2.2.2", Expires: at(time.Hour)},
		{IP: "2.2.2.2", Expires: at(6 * time.Hour)},
		{IP: "3.3.3.3", Expires: at(-time.Second)}, // expired
		{IP: "not an address"},
	}, t0)
	if len(got) != 2 || got[0].Expires != nil || !got[1].Expires.Equal(*at(6 * time.Hour)) {
		t.Fatalf("%+v", got)
	}
}

func TestScript(t *testing.T) {
	s, err := Script(2200, []Entry{
		{IP: "146.168.192.171"},
		{IP: "153.66.141.208", Expires: at(time.Hour)},
		{IP: "2001:db8::1", Expires: at(90 * time.Second)},
		{IP: "9.9.9.9", Expires: at(-time.Minute)},
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table inet fleet_admin\ndelete table inet fleet_admin\ntable inet fleet_admin {",
		"elements = { 146.168.192.171, 153.66.141.208 timeout 3601s }",
		"elements = { 2001:db8::1 timeout 91s }",
		"tcp dport 2200 ct state established,related accept",
		"tcp dport 2200 iifname \"lo\" accept",
		"tcp dport 2200 ip saddr @allow4 accept",
		"tcp dport 2200 ip6 saddr @allow6 accept",
		"tcp dport 2200 drop",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "9.9.9.9") {
		t.Error("an expired entry is in the script")
	}
	if _, err := Script(0, nil, t0); err == nil {
		t.Error("port 0 accepted")
	}
}

func TestStore(t *testing.T) {
	now := t0
	s := &Store{Dir: store.Dir(t.TempDir()), Now: func() time.Time { return now }}
	if _, err := s.Add("153.66.141.208", "café\nlaptop", "Juddson", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add("146.168.192.171", "home", "Juddson", 0); err != nil {
		t.Fatal(err)
	}
	e, _ := s.Add("153.66.141.208", "café", "Juddson", 6*time.Hour) // renews in place
	if !e.Expires.Equal(t0.Add(6 * time.Hour)) {
		t.Fatalf("renewed = %+v", e)
	}
	got, _ := s.Read()
	if len(got) != 2 || got[0].IP != "146.168.192.171" || got[1].Label != "café" {
		t.Fatalf("read = %+v", got)
	}
	if _, err := s.Add("10.0.0.0/8", "", "x", 0); err == nil {
		t.Fatal("a range was added")
	}
	if found, _ := s.Remove("146.168.192.171"); !found {
		t.Fatal("remove didn't find it")
	}
	if found, _ := s.Remove("146.168.192.171"); found {
		t.Fatal("removed twice")
	}
	now = t0.Add(7 * time.Hour)
	if err := s.Prune(); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Read(); len(got) != 0 {
		t.Fatalf("after expiry = %+v", got)
	}
	if lbl := CleanLabel("a\x00b" + strings.Repeat("x", 100)); len([]rune(lbl)) != maxLabel || strings.ContainsRune(lbl, 0) {
		t.Fatalf("label = %q", lbl)
	}
}

func TestApplyScript(t *testing.T) {
	dir := store.Dir(t.TempDir())
	host := &Host{Port: 2200, Entries: []Entry{{IP: "146.168.192.171", By: "install"}}}
	s, err := ApplyScript(host, dir, t0) // no relay file yet: root's entries alone
	if err != nil || !strings.Contains(s, "146.168.192.171") {
		t.Fatalf("%v\n%s", err, s)
	}
	os.WriteFile(dir.Path(FileName), []byte(`{"entries":[{"ip":"153.66.141.208","expires":"2026-12-22T13:00:00Z"},{"ip":"1.2.3.4; flush ruleset"}]}`), 0o600)
	s, err = ApplyScript(host, dir, t0)
	if err != nil || !strings.Contains(s, "153.66.141.208 timeout 3601s") || strings.Contains(s, "flush") {
		t.Fatalf("%v\n%s", err, s)
	}
	// A link in the relay's folder is refused, not followed.
	os.Remove(dir.Path(FileName))
	os.Symlink("/etc/hosts", dir.Path(FileName))
	if _, err := ApplyScript(host, dir, t0); err == nil {
		t.Fatal("followed a link")
	}
	// Nothing allowed at all: refused, rather than shutting everyone out.
	os.Remove(dir.Path(FileName))
	if _, err := ApplyScript(&Host{Port: 2200}, dir, t0); err == nil {
		t.Fatal("an empty list was applied")
	}
}
