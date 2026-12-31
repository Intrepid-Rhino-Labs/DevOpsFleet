package auth

import (
	"log"
	"net/http"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Confirming a change with a passkey, for changes a session alone shouldn't make: the signed-in person
// proves it's them, now, with one of their own passkeys and user verification (Touch ID, a PIN).
//
// detail is what they're confirming. It stays on the relay with the ceremony, so what FinishConfirm hands
// back is exactly what BeginConfirm was asked, whatever the browser sends with the passkey's answer.

// BeginConfirm starts one; its answer is the options for navigator.credentials.get.
func (s *Service) BeginConfirm(w http.ResponseWriter, r *http.Request, p *Person, purpose, detail string) (any, error) {
	wa := s.at(r).WebAuthn
	if wa == nil {
		return nil, fail(404, "passkeys need the relay reached by a DNS name, not an IP address")
	}
	if p == nil {
		return nil, fail(401, "not signed in")
	}
	if len(p.WebAuthnCredentials()) == 0 {
		return nil, fail(409, "this needs a passkey: add one under How you sign in")
	}
	opts, data, err := wa.BeginLogin(p, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	s.remember(w, r, ceremony{kind: "confirm:" + purpose, person: p.ID, data: *data, detail: detail})
	return opts, nil
}

// FinishConfirm checks the passkey's answer in r's body: one of p's passkeys, verified, for the ceremony
// p began for purpose. It returns that ceremony's detail. A ceremony is used once.
func (s *Service) FinishConfirm(w http.ResponseWriter, r *http.Request, p *Person, purpose string) (string, error) {
	wa := s.at(r).WebAuthn
	if wa == nil {
		return "", fail(404, "passkeys need the relay reached by a DNS name, not an IP address")
	}
	c, ok := s.recall(w, r, "confirm:"+purpose)
	if !ok || p == nil || c.person != p.ID {
		return "", fail(400, "start again")
	}
	r.Body = http.MaxBytesReader(w, r.Body, httpx.MaxBody)
	cred, err := wa.FinishLogin(p, c.data, r)
	if err != nil {
		log.Printf("auth: %s: passkey check for %s refused: %v", purpose, p.ID, protocolDetail(err))
		return "", fail(401, "that passkey didn't confirm it")
	}
	s.People.UsedPasskey(p.ID, cred)
	return c.detail, nil
}
