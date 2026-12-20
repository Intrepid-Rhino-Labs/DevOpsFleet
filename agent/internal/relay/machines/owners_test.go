package machines

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func anyone(string) bool { return true }

// add puts a Mac in the fleet for person.
func (f *fixture) add(t *testing.T, id, person string, replace bool) (*Approved, error) {
	t.Helper()
	n := len(f.codes) + 1
	s, err := f.join(n, fmt.Sprintf("198.51.100.%d", n), nil)
	if err != nil {
		t.Fatal(err)
	}
	return f.r.Approve(s.Request, Approval{ID: id, Code: f.codes[s.Request], Replace: replace}, By{person, person})
}

func TestWhoeverAddsAMacOwnsItAndSaysWhoMayUseIt(t *testing.T) {
	f := newFixture(t)
	if _, err := f.add(t, "studio", "ann", false); err != nil {
		t.Fatal(err)
	}
	m, _ := f.r.Get("studio")
	o, _ := f.r.Owners()
	if !o.Owns("ann", m) || len(o.Allowed("ann", m)) != 3 || len(o.Allowed("bob", m)) != 0 || len(o.Allowed("", m)) != 0 {
		t.Fatalf("%+v", o.Macs["studio"])
	}
	set := func(by string, a Access) error { return f.r.SetAccess("studio", by, a, anyone) }
	if err := set("ann", Access{Everyone: []string{Screen, Terminal}, People: map[string][]string{"bob": {}, "cy": {Offload}, "ann": {}}}); err != nil {
		t.Fatal(err)
	}
	o, _ = f.r.Owners()
	for person, want := range map[string][]string{"ann": Uses, "bob": {}, "cy": {Offload}, "dee": {Terminal, Screen}} {
		if got := o.Allowed(person, m); !slices.Equal(got, want) {
			t.Errorf("%s may %v, want %v", person, got, want)
		}
	}
	if err := set("cy", Access{}); code(err) != 403 {
		t.Fatal(err)
	}
	if err := set("ann", Access{Everyone: []string{"root"}}); code(err) != 400 {
		t.Fatal(err)
	}
	if err := f.r.SetAccess("studio", "ann", Access{People: map[string][]string{"gone": {Screen}}}, func(string) bool { return false }); code(err) != 400 {
		t.Fatal(err)
	}
	if err := f.r.SetAccess("nope", "ann", Access{}, anyone); code(err) != 404 {
		t.Fatal(err)
	}
}

func TestOnlyItsOwnerGivesAMacAwayOrReplacesIt(t *testing.T) {
	f := newFixture(t)
	f.add(t, "studio", "ann", false)
	if err := f.r.Give("studio", "bob", "bob", anyone); code(err) != 403 {
		t.Fatal(err)
	}
	if _, err := f.add(t, "studio", "bob", true); code(err) != 403 || !strings.Contains(err.Error(), "belongs to someone else") {
		t.Fatal(err)
	}
	f.r.SetAccess("studio", "ann", Access{Everyone: []string{Screen}}, anyone)
	old, _ := f.r.Get("studio")
	if a, err := f.add(t, "studio", "ann", true); err != nil || !a.Replaced {
		t.Fatal(err)
	}
	m, _ := f.r.Get("studio")
	o, _ := f.r.Owners()
	if !o.Owns("ann", m) || !o.May("cy", m, Screen) || (m.Pubkey != old.Pubkey && o.Owns("ann", old)) {
		t.Fatal("a replaced Mac keeps its owner and permissions, and the old one has none")
	}
	for _, to := range []string{"ann", "gone"} {
		if err := f.r.Give("studio", "ann", to, func(id string) bool { return id != "gone" }); code(err) != 400 {
			t.Fatal(to, err)
		}
	}
	if err := f.r.Give("studio", "ann", "bob", anyone); err != nil {
		t.Fatal(err)
	}
	o, _ = f.r.Owners()
	if !o.Owns("bob", m) || len(o.Allowed("ann", m)) != 0 || len(o.Allowed("cy", m)) != 0 {
		t.Fatal("the new owner starts with nobody else allowed")
	}
	if err := f.r.Give("studio", "ann", "ann", anyone); code(err) != 403 {
		t.Fatal("the last owner took it back:", err)
	}
}

func TestADeletedMacHasNoOwnerAndAnUnreadableFileAllowsNobody(t *testing.T) {
	f := newFixture(t)
	f.add(t, "studio", "ann", false)
	m, _ := f.r.Get("studio")
	f.r.Revoke("studio", "admin")
	o, _ := f.r.Owners()
	if o.Owns("ann", m) {
		t.Fatal("still owned")
	}
	if a, err := f.add(t, "studio", "bob", false); err != nil || a.Replaced {
		t.Fatal("after a delete it joins again as anyone's:", err)
	}
	m, _ = f.r.Get("studio")
	os.WriteFile(f.r.ownersPath(), []byte("{broken"), 0o600)
	o, err := f.r.Owners()
	if err == nil || o.May("bob", m, Terminal) || o.Owner(m) != "" {
		t.Fatal("an unreadable file allowed someone")
	}
	if err := f.r.Give("studio", "bob", "cy", anyone); err == nil {
		t.Fatal("changed over a file it can't read")
	}
}

func TestMacsFromBeforeOwnersGetTheirApproverOnce(t *testing.T) {
	f := newFixture(t)
	os.Remove(f.r.ownersPath())
	os.WriteFile(f.r.machinesPath(), []byte(`[
		{"id":"studio","status":"active","index":1,"pubkey":"k1","approved_by":"ann"},
		{"id":"lost","status":"active","index":2,"pubkey":"k2","approved_by":"someone"},
		{"id":"old","status":"revoked","index":3,"pubkey":"k3","approved_by":"ann"}]`), 0o600)
	find := func(name string) string { return map[string]string{"ann": "p-ann"}[name] }
	given, left, err := f.r.AssignOwners(find)
	if err != nil || !slices.Equal(given, []string{"studio"}) || !slices.Equal(left, []string{"lost"}) {
		t.Fatal(given, left, err)
	}
	m, _ := f.r.Get("studio")
	if err := f.r.Give("studio", "p-ann", "p-bob", anyone); err != nil {
		t.Fatal(err)
	}
	// Later starts change nothing: not what was given away, nor a Mac an older relay added after a rollback.
	given, left, err = f.r.AssignOwners(func(string) string { return "p-ann" })
	o, _ := f.r.Owners()
	lost, _ := f.r.Get("lost")
	if err != nil || len(given)+len(left) != 0 || !o.Owns("p-bob", m) || o.Owner(lost) != "" {
		t.Fatal(given, left, err)
	}
}

func TestSomeoneWhoOwnsMacsCantBeRemoved(t *testing.T) {
	f := newFixture(t)
	f.add(t, "studio", "ann", false)
	f.r.SetAccess("studio", "ann", Access{People: map[string][]string{"bob": {Screen}}}, anyone)
	removed := ""
	remove := func(id string) func() error { return func() error { removed = id; return nil } }
	if err := f.r.RemovePerson("ann", remove("ann")); code(err) != 409 || removed != "" || !strings.Contains(err.Error(), "they own") {
		t.Fatal(err, removed)
	}
	no := errors.New("no")
	if err := f.r.RemovePerson("bob", func() error { return no }); err != no {
		t.Fatal(err)
	}
	if err := f.r.RemovePerson("bob", remove("bob")); err != nil || removed != "bob" {
		t.Fatal(err)
	}
	o, _ := f.r.Owners()
	if len(o.Macs["studio"].Access.People) != 0 {
		t.Fatal("a person who left is still listed")
	}
}

func TestWrongCodesAreLimitedPerPerson(t *testing.T) {
	f := newFixture(t)
	s, err := f.join(1, "198.51.100.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	try := func(person, c string) error {
		_, err := f.r.Approve(s.Request, Approval{ID: "studio", Code: c}, By{person, person})
		return err
	}
	for range wrongCodesPerHour {
		if err := try("eve", "AAA-AAA"); code(err) != 403 {
			t.Fatal(err)
		}
	}
	if err := try("eve", f.codes[s.Request]); code(err) != 429 {
		t.Fatal("guessing isn't limited:", err)
	}
	if err := try("ann", f.codes[s.Request]); err != nil {
		t.Fatal("someone else is held up:", err)
	}
}
