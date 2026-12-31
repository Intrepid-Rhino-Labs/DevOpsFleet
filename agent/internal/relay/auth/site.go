package auth

import (
	"net"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/oauth2"
)

// Site is one name the relay is reached by. A passkey belongs to the name it was made at, and GitHub and Google send
// people back to one address, so each name has its own.
type Site struct {
	Host     string // the name alone, without a port
	Origin   string
	WebAuthn *webauthn.WebAuthn
	GitHub   *oauth2.Config
	Google   *oauth2.Config
}

// at is the name r came to: the old one, or else the relay's own.
func (s *Service) at(r *http.Request) Site {
	if s.Old != nil && Hostname(r.Host) == s.Old.Host {
		return *s.Old
	}
	return Site{Origin: s.Origin, WebAuthn: s.WebAuthn, GitHub: s.GitHub, Google: s.Google}
}

// Hostname is a Host header's name alone: no port, in lowercase.
func Hostname(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(host)
}
