package server

import (
	"net/http"
	"strings"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
)

// A relay that took a new name goes on answering to its old one. Macs that joined there and tools set up with it never
// notice, and people move when they like: a passkey made at one name doesn't work at the other.

func (s *Server) atOld(r *http.Request) bool {
	return s.OldHost != "" && auth.Hostname(r.Host) == s.OldHost
}

// named answers only to the relay's names, once it has two, and sends people on from the old one when that's on.
func (s *Server) named(next http.Handler) http.Handler {
	if s.OldHost == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case s.atOld(r):
			if s.RedirectOld && r.Method == http.MethodGet && isPage(r.URL.Path) {
				scheme := "https://"
				if s.Plain {
					scheme = "http://"
				}
				http.Redirect(w, r, scheme+s.Host+r.URL.RequestURI(), http.StatusFound)
				return
			}
		case auth.Hostname(r.Host) != auth.Hostname(s.Host):
			http.Error(w, "this relay has another name", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isPage: a page a person opens, not what a page, a Mac or a tool asks for. Only what is listed here is ever redirected.
func isPage(p string) bool {
	if _, ok := pages[p]; ok {
		return true
	}
	id, tail, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if !machines.MachineID.MatchString(id) || machines.ReservedIDs[id] {
		return false
	}
	return tail == "" || tail == "screen" || tail == "ft" || tail == "ft/"
}
