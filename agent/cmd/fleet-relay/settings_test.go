package main

import (
	"os"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

func TestTheRelaysOldName(t *testing.T) {
	dir := store.Dir(t.TempDir())
	for text, ok := range map[string]bool{
		`{"host": "new.example", "https": true}`:                                                  true,
		`{"host": "new.example", "https": true, "old_host": "old.example"}`:                       true,
		`{"host": "new.example", "https": true, "old_host": "old.example", "redirect_old": true}`: true,
		`{"host": "new.example", "https": true, "old_host": "new.example"}`:                       false,
		`{"host": "new.example", "https": true, "old_host": "Old.example"}`:                       false,
		`{"host": "new.example", "https": true, "old_host": "old.example; script-src *"}`:         false,
		`{"host": "new.example", "https": true, "old_host": "192.0.2.1"}`:                         false,
		`{"host": "new.example", "https": true, "redirect_old": true}`:                            false,
	} {
		os.WriteFile(dir.Path("relay.json"), []byte(text), 0o600)
		if _, err := loadSettings(dir); (err == nil) != ok {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func TestEachNameHasItsOwnSignIn(t *testing.T) {
	set := &Settings{HTTPS: true, GitHubID: "a", GitHubSecret: "b", GitHubCallback: "/oauth2/callback", GoogleID: "c", GoogleSecret: "d"}
	for _, host := range []string{"new.example", "old.example"} {
		s, err := site(set, host)
		if err != nil {
			t.Fatal(err)
		}
		if s.Origin != "https://"+host || s.WebAuthn.Config.RPID != host || s.GitHub.RedirectURL != "https://"+host+"/oauth2/callback" ||
			s.Google.RedirectURL != "https://"+host+"/auth/google/callback" {
			t.Errorf("%s: %+v", host, s)
		}
	}
	if s, _ := site(&Settings{Listen: "x"}, "127.0.0.1:8080"); s.WebAuthn != nil || s.Origin != "http://127.0.0.1:8080" || s.Host != "127.0.0.1" {
		t.Errorf("by address: %+v", s)
	}
}
