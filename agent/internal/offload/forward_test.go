package offload

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPairWithNoPortsHasTodaysExactLine(t *testing.T) {
	h := "/Users/someone"
	want := fmt.Sprintf(`restrict,command="/usr/bin/python3 -I %s/offload/entry.py" %s`, h, pairKey)
	if got := AuthorizedLine(h, pairKey, nil); got != want {
		t.Fatalf("got %q", got)
	}
	if got := AuthorizedLine(h, pairKey, []int{}); got != want {
		t.Fatalf("got %q", got)
	}
}

func TestPortsOnlyLetTheKeyListenOnThoseLoopbackPorts(t *testing.T) {
	h := "/Users/someone"
	got := AuthorizedLine(h, pairKey, []int{5432, 54329})
	want := fmt.Sprintf(`restrict,port-forwarding,permitopen="0.0.0.0:1",permitlisten="127.0.0.1:5432",`+
		`permitlisten="127.0.0.1:54329",command="/usr/bin/python3 -I %s/offload/entry.py" %s`, h, pairKey)
	if got != want || AuthorizedLine(h, pairKey, []int{54329, 5432}) != want {
		t.Fatalf("got %q", got)
	}
}

func TestOnlyPlainPortListsAreAllowed(t *testing.T) {
	for _, ok := range [][]int{nil, {1024}, {54329}, {65535}, {5432, 54329}} {
		if err := CheckForwards(ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]int{{0}, {22}, {1023}, {65536}, {-1}, {54329, 54329}, {1, 2, 3, 4, 5, 6, 7, 8, 9}} {
		if CheckForwards(bad) == nil {
			t.Errorf("%v was allowed", bad)
		}
	}
	if _, err := AllowPairKey(home(t), pairKey, []int{22}); err == nil {
		t.Error("a port below 1024 was written")
	}
}

func TestOnlyLinesFleetWroteAreFleets(t *testing.T) {
	h := "/Users/someone"
	for _, ports := range [][]int{nil, {54329}, {5432, 54329}} {
		line := AuthorizedLine(h, pairKey, ports)
		for _, l := range []string{line, line + " lead"} {
			got, ok := fleetPorts(h, pairKey, l)
			if !ok || !samePorts(got, ports) {
				t.Errorf("%q: %v %v", l, got, ok)
			}
		}
	}
	entry := h + "/offload/entry.py"
	for _, bad := range []string{
		pairKey,
		`command="/usr/bin/python3 -I ` + entry + `" ` + pairKey,
		`restrict,port-forwarding,command="/usr/bin/python3 -I ` + entry + `" ` + pairKey,
		`restrict,port-forwarding,permitopen="none",command="/usr/bin/python3 -I ` + entry + `" ` + pairKey,
		`restrict,port-forwarding,permitopen="none",permitlisten="127.0.0.1:22",command="/usr/bin/python3 -I ` + entry + `" ` + pairKey,
		`restrict,port-forwarding,permitopen="none",permitlisten="0.0.0.0:54329",command="/usr/bin/python3 -I ` + entry + `" ` + pairKey,
		`restrict,port-forwarding,permitopen="none",permitlisten="127.0.0.1:054329",command="/usr/bin/python3 -I ` + entry + `" ` + pairKey,
		`restrict,port-forwarding,permitopen="none",permitlisten="127.0.0.1:54329",permitopen="x:1",command="/usr/bin/python3 -I ` + entry + `" ` + pairKey,
		`restrict,port-forwarding,permitlisten="127.0.0.1:54329",command="/usr/bin/python3 -I ` + entry + `" ` + pairKey,
		AuthorizedLine(h, otherKey, nil),
		AuthorizedLine("/Users/other", pairKey, nil),
	} {
		if _, ok := fleetPorts(h, pairKey, bad); ok {
			t.Errorf("%q counted as Fleet's", bad)
		}
	}
}

func TestTheFollowerCheckWantsThePairsPorts(t *testing.T) {
	h := followerHome(t)
	tk := task()
	tk.Forwards = []int{54329}
	if err := (&Checks{Home: h}).Follower(tk); err == nil || !strings.Contains(err.Error(), "54329") {
		t.Fatalf("a line without the pair's ports passed: %v", err)
	}
	put(t, filepath.Join(h, ".ssh", "authorized_keys"), otherKey+" laptop\n"+AuthorizedLine(h, pairKey, []int{54329})+" lead\n", 0o600)
	if err := (&Checks{Home: h}).Follower(tk); err != nil {
		t.Fatal(err)
	}
	if err := (&Checks{Home: h}).Follower(task()); err == nil {
		t.Fatal("a line with ports passed for a pair without them")
	}
}

func updateTask(ports []int) Task {
	tk := task()
	tk.Kind, tk.Role, tk.Run, tk.Forwards = "update", "follower", "0123456789abcdef", ports
	return tk
}

func TestAnUpdateChangesThePortsOnlyOnALineFleetWrote(t *testing.T) {
	h := followerHome(t)
	keys := filepath.Join(h, ".ssh", "authorized_keys")
	if s, err := keyLineStep(h, updateTask(nil)); s != nil || err != nil {
		t.Fatalf("no change asked for: %v %v", s, err)
	}
	s, err := keyLineStep(h, updateTask([]int{54329}))
	if err != nil || s == nil || s.Name != "update_pair_key" || !s.Asks || s.Input["line"] != AuthorizedLine(h, pairKey, []int{54329}) {
		t.Fatalf("%+v %v", s, err)
	}
	if !strings.Contains(s.Why, "anything on this Mac can reach that port on the leader") {
		t.Errorf("the step doesn't say what it opens: %s", s.Why)
	}
	msg, err := ReplacePairKey(h, pairKey, []int{54329}, s.Input["backup"])
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(keys)
	if string(data) != otherKey+" laptop\n"+AuthorizedLine(h, pairKey, []int{54329})+" lead\n" {
		t.Fatalf("%s\n%s", msg, data)
	}
	before, _ := os.ReadFile(expand(h, s.Input["backup"]))
	if !strings.Contains(string(before), AuthorizedLine(h, pairKey, nil)+" lead") {
		t.Fatalf("no backup of the old line: %s", before)
	}
	if s, err := keyLineStep(h, updateTask([]int{54329})); s != nil || err != nil {
		t.Fatalf("already done: %v %v", s, err)
	}
	if s, err := keyLineStep(h, updateTask(nil)); err != nil || s == nil || !strings.Contains(s.Why, "Takes away") {
		t.Fatalf("taking the ports away: %+v %v", s, err)
	}

	hand := `restrict,port-forwarding,command="/usr/bin/python3 -I ` + h + `/offload/entry.py" ` + pairKey
	put(t, keys, hand+"\n", 0o600)
	if _, err := keyLineStep(h, updateTask([]int{54329})); err == nil || !strings.Contains(err.Error(), "form Fleet wrote") {
		t.Fatalf("a line a person wrote would be changed: %v", err)
	}
	if _, err := ReplacePairKey(h, pairKey, []int{54329}, "~/.ssh/authorized_keys.before-fleet-x"); err == nil {
		t.Fatal("a line a person wrote was replaced")
	}
	if data, _ := os.ReadFile(keys); string(data) != hand+"\n" {
		t.Fatalf("changed: %s", data)
	}
}

func TestAnUpdateWithPortsNeedsTheKeyLine(t *testing.T) {
	h := followerHome(t)
	put(t, filepath.Join(h, ".ssh", "authorized_keys"), otherKey+"\n", 0o600)
	if _, err := keyLineStep(h, updateTask([]int{54329})); err == nil {
		t.Fatal("ports were planned without the pair's key line")
	}
	p := UpdatePlan(h, updateTask([]int{54329}))
	if len(p.Problems) == 0 {
		t.Fatal("the update didn't say the ports can't be set")
	}
}

func TestRemovingAPairTakesOutItsLineWithPorts(t *testing.T) {
	h := followerHome(t)
	keys := filepath.Join(h, ".ssh", "authorized_keys")
	another := AuthorizedLine(h, otherKey, []int{54329}) // a line Fleet wrote for some other key
	put(t, keys, another+"\n"+AuthorizedLine(h, pairKey, []int{54329})+"\n", 0o600)
	if _, err := RemovePairKey(h, pairKey, "~/.ssh/authorized_keys.before-fleet-0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(keys); string(data) != another+"\n" {
		t.Fatalf("left: %s", data)
	}
	// Changing ports never touches another key's line either.
	put(t, keys, another+"\n"+AuthorizedLine(h, pairKey, nil)+"\n", 0o600)
	if _, err := ReplacePairKey(h, pairKey, []int{5432}, "~/.ssh/authorized_keys.before-fleet-1123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(keys); string(data) != another+"\n"+AuthorizedLine(h, pairKey, []int{5432})+"\n" {
		t.Fatalf("got: %s", data)
	}
}
