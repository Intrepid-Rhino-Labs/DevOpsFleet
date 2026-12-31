//go:build darwin

package direct

import (
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

var newsTime = 10 * time.Second // for one upload

// TakeNews takes in what n has that is good, and gives back the Mac's receipt for all it knows. Connections that are no
// longer permitted have ended when it returns.
func (s *Server) TakeNews(n permit.News) (receipt []byte, err error) {
	if err := s.Trust.Take(n, s.now()); err != nil {
		s.logf("direct: left out some news: %v", err)
	}
	return s.Trust.Receipt(s.Key, n.Ask, s.now())
}

// line is who is waiting to be heard. When there are too many the one that came first goes, not the new one, so that
// uploads which never end can't keep out one that does.
type line struct {
	mu sync.Mutex
	in []chan struct{}
}

func (l *line) join(most int) (out chan struct{}, leave func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out = make(chan struct{})
	if l.in = append(l.in, out); len(l.in) > most {
		close(l.in[0])
		l.in = l.in[1:]
	}
	return out, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		for i, x := range l.in {
			if x == out {
				l.in = append(l.in[:i:i], l.in[i+1:]...)
				return
			}
		}
	}
}

// News answers the service, through the Mac's tunnel: it posts News and gets the Mac's receipt. It asks for no
// password, because nothing in it is believed without a signature.
func (s *Server) News() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		out, leave := s.posts.join(maxPosts)
		defer leave()
		var u upload
		type read struct {
			n   permit.News
			err error
		}
		got := make(chan read, 1)
		go func() {
			n, err := u.read(r.Body)
			got <- read{n, err}
		}()
		late := time.NewTimer(newsTime)
		defer late.Stop()
		var in read
		select {
		case in = <-got:
		case <-out:
			select {
			case in = <-got: // both at the same moment
			default:
				in.err = errors.New("others came after it, and it wasn't finished")
			}
		case <-late.C:
			in.err = errors.New("it took too long")
		}
		if in.err == nil {
			s.once.Do(func() { s.work, s.answers = make(chan struct{}, maxPosts), make(chan struct{}, maxPosts) })
			select {
			case s.work <- struct{}{}: // tried first, or one that is finished could be left out by chance
				leave()
			default:
				select {
				case s.work <- struct{}{}:
					leave()
				case <-out:
					in.err = errors.New("others came after it, while too many were being taken in")
				case <-late.C:
					in.err = errors.New("too many are being taken in")
				}
			}
		}
		if in.err != nil {
			s.logf("direct: news that wasn't read: %v", in.err)
			// A stream in the tunnel has no deadlines, so its read can go on until the relay closes it. It keeps no news.
			u.drop()
			rc := http.NewResponseController(w)
			rc.EnableFullDuplex()
			rc.SetReadDeadline(time.Now())
			w.Header().Set("Connection", "close")
			http.Error(w, "no receipt", http.StatusBadRequest)
			return
		}
		receipt, err := s.TakeNews(in.n)
		<-s.work
		if err != nil {
			s.logf("direct: no receipt: %v", err)
			http.Error(w, "no receipt", http.StatusInternalServerError)
			return
		}
		// The news counts even if there's no room for the answer: answers that nobody reads must neither pile up nor keep
		// the next news out.
		select {
		case s.answers <- struct{}{}:
			defer func() { <-s.answers }()
			w.Write(receipt)
		default:
			http.Error(w, "too many receipts are waiting to be read: ask again", http.StatusServiceUnavailable)
		}
	})
}

// upload is news on its way in. Dropping it frees what has come, even while a read is still waiting for more.
type upload struct {
	mu      sync.Mutex
	b       []byte
	dropped bool
}

func (u *upload) drop() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.b, u.dropped = nil, true
}

func (u *upload) add(b []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.dropped || len(u.b)+len(b) > permit.MaxNews {
		u.b = nil
		return errors.New("it's too long, or took too long")
	}
	u.b = append(u.b, b...)
	return nil
}

func (u *upload) read(from io.Reader) (permit.News, error) {
	b := make([]byte, 32<<10)
	for {
		n, err := from.Read(b)
		if err := u.add(b[:n]); err != nil {
			return permit.News{}, err
		}
		if err == io.EOF {
			u.mu.Lock()
			defer u.mu.Unlock()
			return permit.ReadNews(u.b)
		}
		if err != nil {
			return permit.News{}, err
		}
	}
}

// hear takes in news that a person's device brings inside its own session, where a relay that keeps removals back can't
// see that it does. The device gets the receipt.
func (g *guest) hear(nc ssh.NewChannel) {
	c, reqs, err := nc.Accept()
	if err != nil { // backstop: the connection is gone
		return
	}
	defer g.shut(c, discard(reqs))
	var u upload
	type read struct {
		n   permit.News
		err error
	}
	got := make(chan read, 1)
	go func() {
		n, err := u.read(c)
		got <- read{n, err}
	}()
	late := time.NewTimer(newsTime)
	defer late.Stop()
	var in read
	select {
	case in = <-got:
	case <-late.C:
		in.err = errors.New("it took too long")
	}
	if in.err != nil {
		g.s.logf("direct: news that wasn't read: %v", in.err)
		u.drop()
		return
	}
	receipt, err := g.s.TakeNews(in.n)
	if err != nil { // backstop: the device gets nothing either way
		g.s.logf("direct: no receipt: %v", err)
		return
	}
	c.Write(receipt)
}
