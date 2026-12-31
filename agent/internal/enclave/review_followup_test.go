package enclave

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestFollowupLoadRejectsInvalidNonemptyHandle(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key")
	b, err := json.Marshal(kept{Handle: "not base64!", Public: base64.StdEncoding.EncodeToString(elliptic.Marshal(elliptic.P256(), k.X, k.Y))})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("unused", path); err == nil {
		t.Fatal("Load reported success for a nonempty handle that the helper cannot even decode")
	}
}
