package offload

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Offload installs the same Claude builds on a follower for remote agents, so its pins must be Fleet's.
func TestOffloadPinsTheSameClaudeBuildsAsFleet(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "offload", "tools.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tools struct {
		Archives []struct {
			Name, Version string
			Chips         map[string]struct{ URL, SHA256 string }
		}
	}
	if err := json.Unmarshal(data, &tools); err != nil {
		t.Fatal(err)
	}
	chips := map[string]string{"x86_64": "x64", "arm64": "arm64"}
	seen := 0
	for _, a := range tools.Archives {
		if a.Name != "claude" {
			continue
		}
		seen++
		builds, ok := pinned[a.Version]
		if !ok {
			t.Fatalf("offload pins Claude %s, which Fleet doesn't", a.Version)
		}
		if len(a.Chips) != len(chips) {
			t.Fatalf("Claude %s: chips %v", a.Version, a.Chips)
		}
		for chip, b := range a.Chips {
			name := chips[chip]
			want := releases + "/" + a.Version + "/darwin-" + name + "/claude"
			if b.URL != want || b.SHA256 != builds[name].SHA {
				t.Fatalf("Claude %s on %s: got %s %s, want %s %s", a.Version, chip, b.URL, b.SHA256, want, builds[name].SHA)
			}
		}
	}
	if seen != 1 {
		t.Fatalf("offload pins Claude %d times", seen)
	}
}
