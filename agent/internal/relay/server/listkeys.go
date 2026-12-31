package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// List keys, on a relay for Fleet Terminal only: a person makes one for a Fleet dashboard elsewhere, which then lists
// their Macs with a link to each (connected.go is that side). A key says which Macs are its person's own, and whether they
// are connected. It is good for nothing else: not for the names of sessions, nor for a Mac that is shared with them.

const (
	listKeyPrefix   = "ftlist_"
	maxListKeys     = 10 // of one person
	listAnswersMost = 200
)

type listKey struct {
	ID     string `json:"id"`
	Hash   string `json:"hash"`
	Person string `json:"person"`
	Name   string `json:"name"`
	At     int64  `json:"at"`
}

// listed is what a key is answered with.
type listed struct {
	Macs []listedMac `json:"macs"`
}

type listedMac struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Online bool   `json:"online"`
}

func (s *Server) listKeysPath() string { return s.Dir.Path("list_keys.json") }

func (s *Server) loadListKeys() ([]listKey, error) {
	var ks []listKey
	_, err := store.Load(s.listKeysPath(), &ks)
	return ks, err
}

// changeListKeys rewrites them, without those of people who are gone.
func (s *Server) changeListKeys(f func([]listKey) ([]listKey, error)) error {
	s.listMu.Lock()
	defer s.listMu.Unlock()
	ks, err := s.loadListKeys()
	if err != nil {
		return err
	}
	kept := []listKey{}
	for _, k := range ks {
		if s.exists(k.Person) {
			kept = append(kept, k)
		}
	}
	if kept, err = f(kept); err != nil {
		return err
	}
	return store.Save(s.listKeysPath(), kept, 0o600)
}

func (s *Server) myListKeys(w http.ResponseWriter, r *http.Request) {
	ks, err := s.loadListKeys()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	out := []map[string]any{}
	for _, k := range ks {
		if k.Person == s.person(r).ID {
			out = append(out, map[string]any{"id": k.ID, "name": k.Name, "at": k.At})
		}
	}
	httpx.Reply(w, 200, out)
}

func (s *Server) makeListKey(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name string `json:"name"`
	}
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || utf8.RuneCountInString(b.Name) > 64 {
		httpx.Error(w, httpx.Fail(400, "give the key a name of up to 64 characters"))
		return
	}
	p, raw, id := s.person(r), make([]byte, 32), make([]byte, 8)
	rand.Read(raw)
	rand.Read(id)
	key := listKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
	k := listKey{ID: hex.EncodeToString(id), Hash: machines.TokenHash(key), Person: p.ID, Name: b.Name, At: time.Now().Unix()}
	err := s.changeListKeys(func(ks []listKey) ([]listKey, error) {
		n := 0
		for _, have := range ks {
			if have.Person == p.ID {
				n++
			}
		}
		if n >= maxListKeys {
			return nil, httpx.Fail(409, "you have ten keys already: remove one first")
		}
		return append(ks, k), nil
	})
	if err != nil {
		httpx.Error(w, err)
		return
	}
	s.logf("list key: %s (%s) made %s", p.Name, p.ID, k.ID)
	httpx.Reply(w, 200, map[string]any{"id": k.ID, "name": k.Name, "key": key})
}

func (s *Server) dropListKey(w http.ResponseWriter, r *http.Request) {
	p, id := s.person(r), r.PathValue("id")
	err := s.changeListKeys(func(ks []listKey) ([]listKey, error) {
		for i, k := range ks {
			if k.ID == id && k.Person == p.ID {
				return append(ks[:i], ks[i+1:]...), nil
			}
		}
		return nil, httpx.Fail(404, "there is no such key")
	})
	if err != nil {
		httpx.Error(w, err)
		return
	}
	s.logf("list key: %s (%s) removed %s", p.Name, p.ID, id)
	httpx.Reply(w, 200, map[string]any{"ok": true})
}

// list answers a key. It is asked by another relay, not by a browser, and so has no session.
func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	key, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	ks, err := s.loadListKeys()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	person := ""
	if bearer && strings.HasPrefix(key, listKeyPrefix) {
		hash := machines.TokenHash(key)
		for _, k := range ks {
			if k.Hash == hash && s.exists(k.Person) {
				person = k.Person
			}
		}
	}
	if person == "" {
		httpx.Error(w, httpx.Fail(401, "that key isn't valid here"))
		return
	}
	ms, err := s.Registry.Active()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	o, out := s.owners(), listed{Macs: []listedMac{}}
	for _, m := range ms {
		if o.Owns(person, m) && len(out.Macs) < listAnswersMost {
			out.Macs = append(out.Macs, listedMac{ID: m.ID, Label: m.Label, Online: s.Gateway.Online(m.Ports().Web)})
		}
	}
	httpx.Reply(w, 200, out)
}
