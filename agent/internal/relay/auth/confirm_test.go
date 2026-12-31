package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
)

// confirmHarness adds two routes that confirm "test" changes, as the admin-access API does.
func confirmHarness(t *testing.T) *harness {
	h := newHarness(t)
	mux := http.NewServeMux()
	h.s.Routes(mux)
	mux.HandleFunc("POST /t/begin", func(w http.ResponseWriter, r *http.Request) {
		opts, err := h.s.BeginConfirm(w, r, h.s.Person(r), "test", r.URL.Query().Get("what"))
		if err != nil {
			httpx.Error(w, err)
			return
		}
		httpx.Reply(w, 200, opts)
	})
	mux.HandleFunc("POST /t/finish", func(w http.ResponseWriter, r *http.Request) {
		detail, err := h.s.FinishConfirm(w, r, h.s.Person(r), "test")
		if err != nil {
			httpx.Error(w, err)
			return
		}
		httpx.Reply(w, 200, map[string]string{"detail": detail})
	})
	h.srv.Close()
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	return h
}

// signedUp is a browser signed in as a new person with one passkey.
func signedUp(t *testing.T, h *harness, owner *http.Client, role string) (*http.Client, *authenticator) {
	t.Helper()
	b := h.browser()
	if owner == nil {
		code, _ := h.s.People.NewSetupCode()
		h.call(b, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"})
	} else {
		_, inv := h.call(owner, "POST", "/api/people/invites", map[string]string{"role": role})
		tok := strings.TrimPrefix(inv["link"].(string), "/invite#")
		h.call(b, "POST", "/api/auth/invite", map[string]string{"token": tok, "name": "Ada"})
	}
	a := &authenticator{}
	_, opts := h.call(b, "POST", "/api/auth/passkey/register/begin", nil)
	if c, r := h.call(b, "POST", "/api/auth/passkey/register/finish", a.create(t, opts)); c != 200 {
		t.Fatalf("register = %d %v", c, r)
	}
	return b, a
}

func TestConfirmWithAPasskey(t *testing.T) {
	h := confirmHarness(t)
	owner, key := signedUp(t, h, nil, "")

	c, opts := h.call(owner, "POST", "/t/begin?what=allow+1.2.3.4", nil)
	pk, _ := opts["publicKey"].(map[string]any)
	if c != 200 || pk["userVerification"] != "required" || len(pk["allowCredentials"].([]any)) != 1 {
		t.Fatalf("begin = %d %v", c, opts)
	}
	answer := key.get(t, opts)
	if c, r := h.call(owner, "POST", "/t/finish", answer); c != 200 || r["detail"] != "allow 1.2.3.4" {
		t.Fatalf("finish = %d %v", c, r)
	}
	// Once only.
	if c, _ := h.call(owner, "POST", "/t/finish", answer); c != 400 {
		t.Fatalf("a replay = %d", c)
	}
}

func TestConfirmRefusesTheWrongAnswers(t *testing.T) {
	h := confirmHarness(t)
	owner, key := signedUp(t, h, nil, "")
	ada, adaKey := signedUp(t, h, owner, "admin")

	// Someone else's passkey, for the owner's ceremony.
	_, opts := h.call(owner, "POST", "/t/begin?what=x", nil)
	if c, _ := h.call(owner, "POST", "/t/finish", adaKey.get(t, opts)); c != 401 {
		t.Fatalf("another person's passkey = %d", c)
	}
	// Presence without verification.
	_, opts = h.call(owner, "POST", "/t/begin?what=x", nil)
	key.noUV = true
	if c, _ := h.call(owner, "POST", "/t/finish", key.get(t, opts)); c != 401 {
		t.Fatalf("no user verification = %d", c)
	}
	key.noUV = false
	// A ceremony begun in one session can't be finished in another: Ada has no ceremony of her own.
	_, opts = h.call(owner, "POST", "/t/begin?what=x", nil)
	if c, _ := h.call(ada, "POST", "/t/finish", key.get(t, opts)); c != 400 {
		t.Fatalf("finished from another session = %d", c)
	}
	// Signed out, nothing starts.
	if c, _ := h.call(h.browser(), "POST", "/t/begin?what=x", nil); c != 401 {
		t.Fatalf("begin signed out = %d", c)
	}
}

func TestConfirmNeedsAPasskey(t *testing.T) {
	h := confirmHarness(t)
	b := h.browser()
	code, _ := h.s.People.NewSetupCode()
	h.call(b, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"})
	if c, r := h.call(b, "POST", "/t/begin?what=x", nil); c != 409 {
		t.Fatalf("begin with no passkey = %d %v", c, r)
	}
}
