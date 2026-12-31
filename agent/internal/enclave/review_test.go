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

// A key file with a lost handle is unusable regardless of the valid public key.
// No real Enclave or helper is needed to check the loader rejects it.
func TestReviewLoadRejectsMissingHandle(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := elliptic.Marshal(elliptic.P256(), k.X, k.Y)
	path := filepath.Join(t.TempDir(), "key")
	raw, err := json.Marshal(kept{Public: base64.StdEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("unused", path); err == nil {
		t.Fatal("Load reported success for a valid public key with no Enclave handle")
	}
}
