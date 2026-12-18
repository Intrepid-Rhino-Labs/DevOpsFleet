package offload

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// One leader, many followers: each follower has its own key and files, and removing one leaves the rest.

const legacyConfig = `{"machine": "mini", "connection": {"key": "~/.ssh/fleet_offload_ed25519", "relay_user": "offload",
 "entry": true, "known_hosts": "~/.config/offload/known_hosts", "hosts": "~/.config/offload/hosts"},
 "names": {"follower": "mini", "leader": "lead"}, "tops": ["projects"], "exceptions": ["a/b.pem"]}`

func followerTask(name string) Task {
	tk := task()
	tk.Follower = name
	return tk
}

func followersIn(t *testing.T, text string) map[string]any {
	t.Helper()
	var c map[string]any
	if err := json.Unmarshal([]byte(text), &c); err != nil {
		t.Fatal(err, text)
	}
	if c["machine"] != nil || c["connection"] != nil {
		t.Fatalf("the old layout is still there: %s", text)
	}
	f, _ := c["followers"].(map[string]any)
	return f
}

func TestTheOldLayoutMovesIntoFollowersUnchanged(t *testing.T) {
	h := home(t)
	put(t, filepath.Join(h, settingsDir, "config.json"), legacyConfig, 0o600)
	out, err := mergedConfig(h, followerTask("third"))
	if err != nil {
		t.Fatal(err)
	}
	f := followersIn(t, out)
	old, _ := f["mini"].(map[string]any)
	if len(f) != 2 || old["key"] != legacyKeyHome || old["known_hosts"] != "~/.config/offload/known_hosts" || old["entry"] != true {
		t.Fatal(out)
	}
	neu, _ := f["third"].(map[string]any)
	if neu["key"] != "~/.ssh/fleet_offload_third_ed25519" || neu["known_hosts"] != "~/.config/offload/third.known_hosts" ||
		neu["hosts"] != "~/.config/offload/third.hosts" || neu["relay_user"] != RelayLogin {
		t.Fatal(out)
	}
	if !strings.Contains(out, "a/b.pem") {
		t.Fatal("other settings were lost:", out)
	}
}

func TestASecondFollowerKeepsTheFirst(t *testing.T) {
	h := home(t)
	first, err := mergedConfig(h, followerTask("one"))
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(h, settingsDir, "config.json"), first, 0o600)
	both, err := mergedConfig(h, followerTask("two"))
	if err != nil {
		t.Fatal(err)
	}
	if f := followersIn(t, both); len(f) != 2 || f["one"] == nil || f["two"] == nil {
		t.Fatal(both)
	}
}

func TestBadFollowersAreRefused(t *testing.T) {
	h := home(t)
	for _, give := range []string{`{"followers": []}`, `{"followers": {"../x": {}}}`, `{"followers": {"a": 1}}`,
		`{"machine": "a b", "connection": {"key": "~/.ssh/fleet_offload_ed25519", "relay_user": "offload"}}`} {
		put(t, filepath.Join(h, settingsDir, "config.json"), give, 0o600)
		if _, err := mergedConfig(h, followerTask("two")); err == nil {
			t.Fatal("accepted", give)
		}
	}
	if p := PlanFor(h, "", followerTask("a/b"), "relay.example", relayKey); len(p.Problems) == 0 {
		t.Fatal("a follower name with a slash was used in a path")
	}
}

func TestRemovingOneFollowerKeepsTheOthers(t *testing.T) {
	h := home(t)
	put(t, filepath.Join(h, settingsDir, "config.json"), legacyConfig, 0o600)
	both, _ := mergedConfig(h, followerTask("third"))
	put(t, filepath.Join(h, settingsDir, "config.json"), both, 0o600)

	out, err := unpairedConfig(h, "mini")
	if err != nil {
		t.Fatal(err)
	}
	if f := followersIn(t, out); len(f) != 1 || f["third"] == nil {
		t.Fatal(out)
	}
	if out, err := unpairedConfig(h, "nobody"); err != nil || out != "" {
		t.Fatal("changed the config for a follower it doesn't list:", out, err)
	}
	// The old layout on its own: its one follower is removed and nothing else changes.
	put(t, filepath.Join(h, settingsDir, "config.json"), legacyConfig, 0o600)
	if out, err := unpairedConfig(h, "mini"); err != nil || len(followersIn(t, out)) != 0 || !strings.Contains(out, "a/b.pem") {
		t.Fatal(out, err)
	}
}

func TestOnlyThisFollowersKeyIsDeleted(t *testing.T) {
	h, f := home(t), newFake()
	c := &Checks{Exec: f.exec}
	put(t, PairKeyPath(h, "one"), "private", 0o600)
	put(t, PairKeyPath(h, "two"), "private", 0o600)
	if got, err := DeletePairKey(context.Background(), c, h, "one", pairKey); err != nil || !strings.Contains(got, "Deleted") {
		t.Fatal(got, err)
	}
	if _, err := os.Stat(PairKeyPath(h, "one")); err == nil {
		t.Fatal("this follower's key is still there")
	}
	if _, err := os.Stat(PairKeyPath(h, "two")); err != nil {
		t.Fatal("another follower's key was deleted")
	}
	// A pair from before has the one old key, which is deleted only if it's this pair's.
	legacy := expand(h, legacyKeyHome)
	put(t, legacy, "private", 0o600)
	f.keygen = otherKey
	if got, _ := DeletePairKey(context.Background(), c, h, "mini", pairKey); !strings.Contains(got, "kept") {
		t.Fatal(got)
	}
	f.keygen = pairKey
	if got, err := DeletePairKey(context.Background(), c, h, "mini", pairKey); err != nil || !strings.Contains(got, "Deleted") {
		t.Fatal(got, err)
	}
	if _, err := DeletePairKey(context.Background(), c, h, "../x", pairKey); err == nil {
		t.Fatal("a follower name with a slash was used in a path")
	}
}

func TestTheRemovalCheckLooksAtThisFollowerOnly(t *testing.T) {
	h, f := home(t), newFake()
	c := &Checks{Exec: f.exec}
	put(t, filepath.Join(h, settingsDir, "config.json"), `{"followers": {"two": {"key": "~/.ssh/fleet_offload_two_ed25519"}}}`, 0o600)
	if err := LeaderRemoved(context.Background(), c, h, "one", ""); err != nil {
		t.Fatal(err)
	}
	if err := LeaderRemoved(context.Background(), c, h, "two", ""); err == nil {
		t.Fatal("passed with the follower still listed")
	}
	put(t, PairKeyPath(h, "one"), "private", 0o600)
	if err := LeaderRemoved(context.Background(), c, h, "one", pairKey); err == nil {
		t.Fatal("passed with the key still there")
	}
}
