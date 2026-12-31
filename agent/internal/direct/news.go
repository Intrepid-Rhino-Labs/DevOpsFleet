//go:build darwin

package direct

import (
	"io"
	"net/http"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

// TakeNews takes in what n has that is good, and gives back the Mac's receipt for all it knows. Connections that are no
// longer permitted end at once. The new certificate comes last, since the admin who signed it may be new too.
func (s *Server) TakeNews(n permit.News) (receipt []byte, err error) {
	if err := s.Trust.Take(n); err != nil {
		s.logf("direct: left out some news: %v", err)
	}
	if len(n.Cert) > 0 {
		if err := s.takeCertificate(n.Cert); err != nil {
			s.logf("direct: left out a certificate: %v", err)
		}
	}
	var shows *ssh.Certificate
	if h := s.host.Load(); h != nil {
		shows, _ = (*h).PublicKey().(*ssh.Certificate)
	}
	return s.Trust.Receipt(s.Key, shows, s.now())
}

func (s *Server) takeCertificate(raw []byte) error {
	k, err := ssh.ParsePublicKey(raw)
	if err != nil { // backstop: then k isn't a certificate
		return err
	}
	c, ok := k.(*ssh.Certificate)
	if !ok {
		return errNoCertificate
	}
	return s.UseCertificate(c)
}

// News answers the service, through the Mac's tunnel: it posts News and gets the Mac's receipt. It asks for no
// password, because nothing in it is believed without an admin's signature.
func (s *Server) News() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		defer s.posts.Add(-1)
		if s.posts.Add(1) > maxPosts {
			http.Error(w, "too many at once", http.StatusServiceUnavailable)
			return
		}
		receipt, err := s.read(http.MaxBytesReader(w, r.Body, permit.MaxNews))
		if err != nil {
			s.logf("direct: no receipt: %v", err)
			http.Error(w, "no receipt", http.StatusBadRequest)
			return
		}
		w.Write(receipt)
	})
}

func (s *Server) read(from io.Reader) (receipt []byte, err error) {
	raw, err := io.ReadAll(io.LimitReader(from, permit.MaxNews+1))
	if err != nil { // backstop: a part of it can't be read as News
		return nil, err
	}
	n, err := permit.ReadNews(raw)
	if err != nil {
		return nil, err
	}
	return s.TakeNews(n)
}

// hear takes in news that a person's device brings inside its own session, where a relay that keeps removals back can't
// see that it does. The device gets the receipt.
func (s *Server) hear(nc ssh.NewChannel) {
	c, reqs, err := nc.Accept()
	if err != nil { // backstop: the connection is gone
		return
	}
	defer c.Close()
	go ssh.DiscardRequests(reqs)
	receipt, err := s.read(c)
	if err != nil { // backstop: then there is nothing to write
		s.logf("direct: no receipt: %v", err)
		return
	}
	c.Write(receipt)
}
