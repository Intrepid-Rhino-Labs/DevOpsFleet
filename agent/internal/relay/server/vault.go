package server

import (
	"encoding/base64"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// The vault keeps saved screen sign-ins as ciphertext only, encrypted in the browser with a key from the
// person's passkey (WebAuthn PRF). The relay never sees the key or the password.

const passkeyIDMax = 1024

var (
	b64urlRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// decoded byte lengths, min and max
	vaultFields = map[string][2]int{"salt": {32, 32}, "iv": {12, 12}, "ct": {17, 4096}}
)

// b64urlLen is the decoded length of unpadded base64url, or -1.
func b64urlLen(v any) int {
	s, ok := v.(string)
	if !ok || !b64urlRE.MatchString(s) || len(s)%4 == 1 {
		return -1
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return -1
	}
	return len(b)
}

type vaultBlob struct {
	Passkey string `json:"passkey"`
	Salt    string `json:"salt"`
	IV      string `json:"iv"`
	CT      string `json:"ct"`
	SavedAt int64  `json:"saved_at"`
}

type vaultFile struct {
	Passkey *struct {
		ID string `json:"id"`
	} `json:"passkey"`
	Saved map[string]*vaultBlob `json:"saved"`
}

// Vaults are vault/p-<person id>.json, one per person.
type Vaults struct {
	Dir store.Dir
	mu  sync.Mutex
}

// path is the person's vault file. A vault the old relay kept under a GitHub login moves to it on first use.
func (v *Vaults) path(p *auth.Person) string {
	path := v.Dir.Path("vault", "p-"+p.ID+".json")
	if p.VaultName != "" {
		legacy := v.Dir.Path("vault", strings.ToLower(p.VaultName)+".json")
		if _, err := os.Stat(path); os.IsNotExist(err) {
			os.Rename(legacy, path)
		}
	}
	return path
}

func (v *Vaults) load(p *auth.Person) (*vaultFile, error) {
	f := &vaultFile{}
	if _, err := store.Load(v.path(p), f); err != nil {
		return nil, err
	}
	if f.Saved == nil {
		f.Saved = map[string]*vaultBlob{}
	}
	return f, nil
}

func (v *Vaults) save(p *auth.Person, f *vaultFile) error {
	if err := os.MkdirAll(v.Dir.Path("vault"), 0o700); err != nil {
		return err
	}
	return store.Save(v.path(p), f, 0o600)
}

func (s *Server) vaultIndex(w http.ResponseWriter, r *http.Request) {
	p := s.person(r)
	s.Vaults.mu.Lock()
	defer s.Vaults.mu.Unlock()
	f, err := s.Vaults.load(p)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	saved := map[string]any{}
	for id, b := range f.Saved {
		saved[id] = map[string]int64{"saved_at": b.SavedAt}
	}
	httpx.Reply(w, 200, map[string]any{"passkey": f.Passkey, "saved": saved})
}

// vaultPasskey registers the passkey the vault's blobs are sealed with. A different one empties the vault:
// blobs from another passkey can't be opened.
func (s *Server) vaultPasskey(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID any `json:"id"`
	}
	if err := httpx.ReadJSON(r, httpx.MaxBody, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	id, _ := b.ID.(string)
	if b64urlLen(id) < 0 || len(id) > passkeyIDMax {
		httpx.Error(w, httpx.Fail(400, "id must be base64url"))
		return
	}
	p := s.person(r)
	s.Vaults.mu.Lock()
	defer s.Vaults.mu.Unlock()
	f, err := s.Vaults.load(p)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	if f.Passkey == nil || f.Passkey.ID != id {
		f = &vaultFile{Saved: map[string]*vaultBlob{}}
		f.Passkey = &struct {
			ID string `json:"id"`
		}{id}
		if err := s.Vaults.save(p, f); err != nil {
			httpx.Error(w, err)
			return
		}
	}
	httpx.Reply(w, 200, map[string]any{"passkey": f.Passkey})
}

func (s *Server) vaultMachine(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if m, _ := s.Registry.Get(id); m == nil || m.Status != "active" {
		httpx.Error(w, httpx.Fail(404, "unknown machine"))
		return
	}
	p := s.person(r)
	var put map[string]any
	if r.Method == http.MethodPut {
		if err := httpx.ReadJSON(r, httpx.MaxBody, &put); err != nil {
			httpx.Error(w, err)
			return
		}
	}
	s.Vaults.mu.Lock()
	defer s.Vaults.mu.Unlock()
	f, err := s.Vaults.load(p)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if b := f.Saved[id]; b != nil {
			httpx.Reply(w, 200, b)
		} else {
			httpx.Error(w, httpx.Fail(404, "nothing saved"))
		}
	case http.MethodDelete:
		if f.Saved[id] != nil {
			delete(f.Saved, id)
			if err := s.Vaults.save(p, f); err != nil {
				httpx.Error(w, err)
				return
			}
		}
		httpx.Reply(w, 204, nil)
	case http.MethodPut:
		if f.Passkey == nil || put["passkey"] != f.Passkey.ID {
			httpx.Error(w, httpx.Fail(409, "register this passkey first"))
			return
		}
		for _, k := range []string{"salt", "iv", "ct"} {
			lim := vaultFields[k]
			if n := b64urlLen(put[k]); n < lim[0] || n > lim[1] {
				httpx.Error(w, httpx.Fail(400, k+" must be base64url of the right length"))
				return
			}
		}
		f.Saved[id] = &vaultBlob{Passkey: f.Passkey.ID, Salt: put["salt"].(string), IV: put["iv"].(string),
			CT: put["ct"].(string), SavedAt: time.Now().Unix()}
		if err := s.Vaults.save(p, f); err != nil {
			httpx.Error(w, err)
			return
		}
		httpx.Reply(w, 204, nil)
	default:
		httpx.Error(w, httpx.Fail(405, "method not allowed"))
	}
}
